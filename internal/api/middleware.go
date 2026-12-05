package api

import (
	"net"
	"net/http"
	"net/url"
	"runtime/debug"
	"strconv"
	"strings"
	"time"
)

// recovery converts handler panics into a 500 envelope instead of a dropped
// connection, logging the stack.
func (s *Server) recovery(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				s.cfg.Logger.Error("handler panic",
					"method", r.Method, "path", r.URL.Path,
					"panic", rec, "stack", string(debug.Stack()))
				// Best effort: if the handler already wrote headers this is a
				// no-op write on a broken response, which is all we can do.
				writeError(w, http.StatusInternalServerError, "internal", "internal server error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// statusRecorder captures the response status for the request log.
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(status int) {
	r.status = status
	r.ResponseWriter.WriteHeader(status)
}

// logging emits one slog line per request.
func (s *Server) logging(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		s.cfg.Logger.Info("http request",
			"method", r.Method,
			"path", r.URL.Path,
			"status", rec.status,
			"remote", r.RemoteAddr,
			"duration_ms", time.Since(start).Milliseconds())
	})
}

// cors handles cross-origin requests for the configured UI dev-server origin.
// Same-origin traffic is unaffected (browsers do not gate it on these
// headers). Preflight OPTIONS requests are answered here, before auth,
// because preflights never carry Authorization headers.
func (s *Server) cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" && s.cfg.CORSOrigin != "" && origin == s.cfg.CORSOrigin {
			h := w.Header()
			h.Set("Access-Control-Allow-Origin", origin)
			h.Set("Vary", "Origin")
			h.Set("Access-Control-Allow-Methods", "GET, POST, PATCH, DELETE, OPTIONS")
			h.Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
			h.Set("Access-Control-Max-Age", "300")
		}
		if r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") != "" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// auth enforces bearer-token authentication on protected routes. While zero
// tokens exist, firstRunDenial checks whether a request qualifies for local
// access without a token.
func (s *Server) auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" || r.URL.Path == "/api/v1/healthz" {
			next.ServeHTTP(w, r)
			return
		}

		n, err := s.cfg.Store.CountTokens(r.Context())
		if err != nil {
			s.cfg.Logger.Error("token count failed", "error", err)
			writeError(w, http.StatusInternalServerError, "internal", "auth check failed")
			return
		}
		if n == 0 {
			if reason := s.firstRunDenial(r); reason != "" {
				writeError(w, http.StatusUnauthorized, "unauthorized", reason)
				return
			}
			next.ServeHTTP(w, r)
			return
		}

		token := bearerToken(r)
		if token == "" {
			writeError(w, http.StatusUnauthorized, "unauthorized", "missing bearer token")
			return
		}
		ok, err := s.cfg.Store.ValidateToken(r.Context(), token)
		if err != nil {
			s.cfg.Logger.Error("token validation failed", "error", err)
			writeError(w, http.StatusInternalServerError, "internal", "auth check failed")
			return
		}
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized", "invalid token")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// firstRunDenial returns the reason a tokenless request must be rejected.
func (s *Server) firstRunDenial(r *http.Request) string {
	for _, name := range []string{"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Real-Ip", "Forwarded", "Via"} {
		if _, present := r.Header[name]; present {
			return "proxied access requires an API token (cutsheet token create)"
		}
	}
	if !remoteIsLoopback(r.RemoteAddr) {
		return "no API tokens exist; only localhost may connect until one is created (cutsheet token create)"
	}
	if !localHostHeader(r.Host) {
		return "first-run access requires a localhost Host; create an API token with cutsheet token create"
	}
	// Fetch metadata is sent by current browsers on every request. A
	// cross-site value means another site's page made this request, whatever
	// its Origin header says (or lacks).
	if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
		return "first-run access refuses cross-site browser requests; create an API token with cutsheet token create"
	}
	if origins, present := r.Header["Origin"]; present {
		if len(origins) != 1 || !s.firstRunOriginAllowed(origins[0], r.Host) {
			return "first-run access requires a matching or configured Origin; create an API token with cutsheet token create"
		}
	}
	return ""
}

// localHostHeader reports whether a Host header names this machine:
// "localhost" or a loopback IP literal, with an optional canonical decimal port.
func localHostHeader(hostport string) bool {
	host, port, err := net.SplitHostPort(hostport)
	if err == nil {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
			return false
		}
	} else {
		host = hostport
		if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
			host = host[1 : len(host)-1]
		}
	}
	return strings.EqualFold(host, "localhost") || net.ParseIP(host).IsLoopback()
}

func (s *Server) firstRunOriginAllowed(origin, host string) bool {
	if origin == "" || origin == "null" {
		return false
	}
	if origin == s.cfg.CORSOrigin {
		return true
	}
	u, err := url.Parse(origin)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") &&
		u.User == nil && u.Path == "" && u.RawQuery == "" && !u.ForceQuery &&
		u.Fragment == "" && strings.EqualFold(u.Host, host)
}

// remoteIsLoopback reports whether addr (an http.Request.RemoteAddr,
// host:port) is a loopback IP. Unparsable addresses are not loopback.
func remoteIsLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
