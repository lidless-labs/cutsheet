package configdiff

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// Credential prefixes consume the command. The value may start with a type
// qualifier and may be quoted with spaces and escapes.
const quotedCredential = `(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')`
const credentialWord = `(?:` + quotedCredential + `|[^\s;]+)`

var credentialToken = regexp.MustCompile(`^` + credentialWord)
var credentialSpace = regexp.MustCompile(`^\s*`)

type cliCredentialSyntax struct {
	prefix *regexp.Regexp
	types  []string
}

var ciscoCredentialPrefix = regexp.MustCompile(`(?i)^(?:no\s+)?(?:` +
	`enable\s+(?:secret|password)(?:\s+level\s+\d+)?|username\s+` + credentialWord + `(?:\s+privilege\s+\d+)?\s+(?:secret|password)|` +
	`(?:ip\s+ftp\s+|ip\s+http\s+client\s+|l2tp\s+tunnel\s+|isis\s+|neighbor\s+\S+\s+|ppp\s+(?:chap\s+|pap\s+sent-username\s+` + credentialWord + `\s+))?password|` +
	`(?:server-private\s+\S+(?:\s+(?:auth-port|acct-port)\s+\d+)*|group\s+\S+)\s+key|` +
	`key\s+config-key\s+password-encrypt|(?:pac\s+|failover\s+)?key|(?:tacacs-server|radius-server)\s+.*?\bkey|crypto\s+isakmp\s+key|` +
	`(?:client\s+\S+\s+)?server-key|ntp\s+authentication-key\s+\d+\s+md5|` +
	`(?:ip\s+ospf\s+|area\s+\S+\s+virtual-link\s+\S+\s+(?:` + credentialWord + `\s+)*?)?(?:message-digest-key\s+\d+\s+md5|authentication-key)|` +
	`(?:ipv6\s+ospf|ospfv3|area\s+\S+)\s+authentication\s+ipsec\s+spi\s+\d+\s+\S+|` +
	`mpls\s+ldp\s+(?:neighbor\s+\S+\s+password|password\s+(?:fallback|option\s+\d+\s+for\s+\S+))|` +
	`authentication\s+mode\s+hmac-sha-256|(?:lsp|hello)-password\s+(?:hmac-md5|text)|` +
	`(?:bind\s+authenticate\s+root-dn\s+|ldap-server\s+host\s+\S+\s+rootDN\s+)` + credentialWord + `\s+password|` +
	`set\s+aggressive-mode\s+password|` +
	`(?:(?:standby|vrrp|glbp)\s+\d+\s+)?authentication\s+(?:md5\s+key-string|text|(?:remote|local)\s+pre-share\s+key)|` +
	`standby\s+\d+\s+authentication|(?:wpa-psk|security\s+wpa\s+psk\s+set-key)\s+(?:ascii|hex)|` +
	`(?:area|domain)-password|pre-shared-key\s+(?:address|hostname)\s+\S+\s+key` +
	`)\s+`)

var ciscoPreSharedKey = regexp.MustCompile(`(?i)^(?:no\s+)?(?:(?:ikev[12](?:\s+(?:local|remote)-authentication)?|isakmp)\s+)?pre-shared-key\s+(?:(?:local|remote)\s+)?(?:(?:ascii-text|hexadecimal)(?:\s+|$))?`)

var ospfEncryption = regexp.MustCompile(`(?i)^(?:no\s+)?(?:ipv6\s+ospf|ospfv3)\s+encryption\s+ipsec\s+spi\s+\d+\s+esp\s+\S+\s+\d+\s+`)
var ospfIntegrity = regexp.MustCompile(`(?i)^\s+(?:md5|sha-?(?:1|256|384|512))\s+`)

var cliCredentialPatterns = []cliCredentialSyntax{
	{regexp.MustCompile(`(?i)^(?:no\s+)?key-string\s+`), []string{"password"}},
	{regexp.MustCompile(`(?i)^(?:no\s+)?enable\s+algorithm-type\s+\S+\s+secret\s+`), nil},
	{regexp.MustCompile(`(?i)^(?:no\s+)?(?:ip\s+nhrp\s+authentication|passwd)\s+`), nil},
	{regexp.MustCompile(`(?i)^(?:set|delete)\s+(?:password|passwd|ha-password|psksecret(?:-remote)?|auth-pwd|priv-pwd|private-key|secret|radius-secret|tacacs-secret|passphrase|sae-password|authentication-key|key-string)\s+`), []string{"enc"}},
	{regexp.MustCompile(`(?i)^(?:set|delete)\s+system\s+ntp\s+authentication-key\s+\d+(?:\s+type\s+\S+)?(?:\s+value(?:\s+|$)|$)`), nil},
	{regexp.MustCompile(`(?i)^(?:set|delete)\s+protocols\s+ospf\s+area\s+\S+\s+interface\s+\S+\s+authentication\s+(?:md5\s+\d+\s+key|simple-password)\s+`), nil},
	{regexp.MustCompile(`(?i)^(?:set|delete)\s+snmp\s+v3\s+usm\s+(?:local|remote)-engine\s+(?:\S+\s+)?user\s+` + credentialWord + `\s+privacy-[\w-]+\s+privacy-key\s+`), nil},
	{regexp.MustCompile(`(?i)^(?:set|delete)\s+(?:interfaces\s+ethernet\s+\S+\s+pppoe\s+\d+|vpn\s+l2tp\s+remote-access\s+authentication\s+local-users\s+username\s+` + credentialWord + `|service\s+dns\s+dynamic\s+interface\s+\S+\s+service\s+` + credentialWord + `)\s+password\s+`), nil},
	{regexp.MustCompile(`(?i)^(?:set|delete)\s+.*?\s+pre-shared-key\s+`), []string{"ascii-text", "hexadecimal", "key"}},
	{regexp.MustCompile(`(?i)^(?:(?:set|delete)\s+.*?\s+)?(?:encrypted-key|plaintext-key|encrypted-password|plaintext-password|plain-text-password|authentication-key|pre-shared-secret|preshared-key|passphrase|phash|bind-password|snmp-community-string|authpwd|privpwd)\s+`), nil},
	{regexp.MustCompile(`(?i)^(?:(?:set|delete)\s+(?:(?:shared|vsys\s+\S+)\s+server-profile\s+|system\s+(?:radius-server|tacplus-server|accounting\s+destination\s+radius\s+server)\s+|access\s+radius-server\s+).+?\s+)?secret\s+`), nil},
	{regexp.MustCompile(`(?i)^(?:set|delete)\s+protocols\s+(?:bgp|ospf|rip)\s+.*?\s+(?:password|md5-key)\s+`), nil},
	{regexp.MustCompile(`(?i)^(?:set|delete)\s+interfaces\s+wireguard\s+\S+\s+private-key\s+`), nil},
	{regexp.MustCompile(`(?i)^(?:set|delete)\s+system\s+login\s+radius(?:-|\s+)server\s+\S+\s+(?:secret|key)\s+`), nil},
	{snmpCommunity, nil},
}

var snmpCommunity = regexp.MustCompile(`(?i)^(?:no\s+)?(?:snmp-server\s+community|(?:set|delete)\s+(?:service\s+)?snmp\s+(?:trap-target\s+\S+\s+)?community)\s+`)

var nonCredentialCommand = regexp.MustCompile(`(?i)^(?:no\s+)?(?:password\s+(?:encryption\s+aes|strength-check)\s*$|key\s+(?:chain(?:\s|$)|config-key\s+password-encrypt\s*$)|standby\s+\d+\s+authentication\s+md5\s+key-chain(?:\s|$))`)
var junosSecretData = regexp.MustCompile(`(?:^|\s)(` + quotedCredential + `)\s*;?\s*## SECRET-DATA\s*$`)
var junosCommunityBlock = regexp.MustCompile(`(?i)^community\s+(` + credentialWord + `)(?:\s+\{|\s*;)\s*$`)

var snmpHost = regexp.MustCompile(`(?i)^(?:no\s+)?snmp-server\s+host\s+\S+\s+(?:\S+\s+community\s+|(?:vrf\s+\S+\s+)?(?:(?:traps|informs)\s+)?(?:version\s+[12]c?\s+)?)`)
var snmpUser = regexp.MustCompile(`(?i)^(?:no\s+)?snmp-server\s+user\s+`)
var snmpUserKey = regexp.MustCompile(`(?i)(?:^|\s)(?:auth\s+(?:md5|sha(?:-?(?:1|224|256|384|512))?)|priv(?:\s+(?:aes(?:-\d+)?|des|3des)(?:\s+(?:128|192|256))?)?)\s+`)

var urlPassword = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://[^\s:/?#@"'<>]+:([^\s/?#@"'<>]+)@`)
var credentialWords = regexp.MustCompile(credentialWord)
var mikrotikCommand = regexp.MustCompile(`^(?:add\s+|set\s+\[\s*|(?:/?[-\w/]+\s+)+(?:add|set)\s+)`)
var mikrotikContinuation = regexp.MustCompile(`(?i)^\s*[a-z][a-z0-9_-]*=`)
var mikrotikSNMPCommunity = regexp.MustCompile(`^/?snmp\s+community\s+(?:add|set)\s+`)
var mikrotikArgument = regexp.MustCompile(`(?i)([a-z][a-z0-9_-]*)=(` + credentialWord + `)|` + credentialWord)
var mikrotikEventPassword = regexp.MustCompile(`(?i)(?:^|[\s;])password=(\\"(?:[^"\\]|\\[^"])*\\"|[^\s;"{}]+)`)
var jsonCredential = regexp.MustCompile(`"([a-zA-Z0-9_-]+)"\s*:\s*("(?:[^"\\]|\\.)*"|[0-9]+|true|false)`)
var controllerLeaf = regexp.MustCompile(`(?s)^(\S[^\n]*?)[ \t]+=[ \t](.*)$`)

func credentialTokenFor(value string) string {
	sum := sha256.Sum256([]byte(value))
	return "<redacted:" + hex.EncodeToString(sum[:6]) + ">"
}

func maskCredential(token string) string {
	if len(token) >= 2 && ((token[0] == '"' && token[len(token)-1] == '"') ||
		(token[0] == '\'' && token[len(token)-1] == '\'')) {
		value := token[1 : len(token)-1]
		if decoded, err := strconv.Unquote(token); err == nil {
			value = decoded
		}
		return token[:1] + credentialTokenFor(value) + token[len(token)-1:]
	}
	return credentialTokenFor(token)
}

func redactCredentialLine(line string) string {
	return redactCLI(line, false)
}

func redactCLI(line string, edgeOS bool) string {
	start := len(credentialSpace.FindString(line))
	body := redactCredentialCommand(line[start:], edgeOS)
	return redactCapturedCredentials(line[:start]+body, urlPassword)
}

func redactCredentialCommand(line string, edgeOS bool) string {
	if nonCredentialCommand.MatchString(line) {
		return line
	}
	for _, pattern := range []*regexp.Regexp{junosSecretData, junosCommunityBlock} {
		if match := pattern.FindStringSubmatchIndex(line); match != nil {
			return line[:match[2]] + maskCredential(line[match[2]:match[3]]) + line[match[3]:]
		}
	}
	if prefix := ospfEncryption.FindString(line); prefix != "" {
		start, end := credentialValueBounds(line, len(prefix), nil)
		if start == end {
			return line
		}
		if integrity := ospfIntegrity.FindString(line[end:]); integrity != "" {
			line = redactAfter(line, end+len(integrity), nil)
		}
		return line[:start] + maskCredential(line[start:end]) + line[end:]
	}
	if prefix := ciscoCredentialPrefix.FindString(line); prefix != "" {
		return redactAfter(line, len(prefix), nil)
	}
	if prefix := ciscoPreSharedKey.FindString(line); prefix != "" {
		return redactAfter(line, len(prefix), nil)
	}
	for _, syntax := range cliCredentialPatterns {
		if prefix := syntax.prefix.FindString(line); prefix != "" {
			if end, ok := numericCommunityEnd(line, len(prefix)); syntax.prefix == snmpCommunity && ok {
				return line[:len(prefix)] + maskCredential(line[len(prefix):end]) + line[end:]
			}
			return redactAfter(line, len(prefix), syntax.types)
		}
	}
	if edgeOS {
		if masked := redactEdgeOSPath(line); masked != line {
			return masked
		}
	}
	if prefix := snmpHost.FindString(line); prefix != "" {
		// SNMPv3 uses a named user instead of a community string.
		next := strings.ToLower(credentialToken.FindString(line[len(prefix):]))
		switch next {
		case "version", "traps", "informs", "vrf", "use-vrf", "filter-vrf", "source-interface":
			return line
		}
		return redactAfter(line, len(prefix), nil)
	}
	if prefix := snmpUser.FindString(line); prefix != "" {
		return redactSNMPUser(line, len(prefix))
	}
	if mikrotikCommand.MatchString(line) {
		return redactMikrotikLine(line, false)
	}
	if match := controllerLeaf.FindStringSubmatchIndex(line); match != nil {
		path := strings.ToLower(line[match[2]:match[3]])
		key := path[strings.LastIndex(path, ".")+1:]
		if isControllerCredential(key) || path == "setting[snmp].community" || path == "setting.snmp.community" {
			return line[:match[4]] + credentialTokenFor(line[match[4]:match[5]])
		}
	}
	if strings.HasPrefix(line, "{") || strings.HasPrefix(line, `"`) {
		return redactAssignedCredentials(line, 0, jsonCredential, isControllerCredential)
	}
	return line
}

func redactCapturedCredentials(line string, pattern *regexp.Regexp) string {
	matches := pattern.FindAllStringSubmatchIndex(line, -1)
	if len(matches) == 0 {
		return line
	}
	var out strings.Builder
	end := 0
	for _, match := range matches {
		start, stop := match[2], match[3]
		out.WriteString(line[end:start])
		out.WriteString(maskCredential(line[start:stop]))
		end = stop
	}
	out.WriteString(line[end:])
	return out.String()
}

var snmpCommunityFollowers = []string{"ro", "rw", "view", "group", "authorization", "client", "clients", "network", "context", "use-ipv4acl", "use-ipv6acl"}

// numericCommunityEnd reports where a short numeric SNMP community ends. In
// `snmp-server community 12 RO` the number is the community, not a type
// qualifier like the ASA `snmp-server community 8 VALUE`.
func numericCommunityEnd(line string, pos int) (int, bool) {
	token := credentialToken.FindString(line[pos:])
	if len(token) > 2 || !isNumericToken(token) {
		return 0, false
	}
	end := pos + len(token)
	next := end + len(credentialSpace.FindString(line[end:]))
	return end, slices.Contains(snmpCommunityFollowers, strings.ToLower(credentialToken.FindString(line[next:])))
}

func redactAfter(line string, pos int, types []string) string {
	start, end := credentialValueBounds(line, pos, types)
	if start == end {
		return line
	}
	return line[:start] + maskCredential(line[start:end]) + line[end:]
}

func credentialValueBounds(line string, pos int, types []string) (int, int) {
	token := credentialToken.FindString(line[pos:])
	lower := strings.ToLower(token)
	if slices.Contains(types, lower) {
		pos += len(token)
		pos += len(credentialSpace.FindString(line[pos:]))
		token = credentialToken.FindString(line[pos:])
		lower = strings.ToLower(token)
	}
	end := pos + len(token)
	numericType := len(token) <= 2 && isNumericToken(token)
	if numericType || lower == "encrypted" || lower == "clear" || lower == "hex" {
		next := end + len(credentialSpace.FindString(line[end:]))
		if value := credentialToken.FindString(line[next:]); value != "" {
			return next, next + len(value)
		}
		// Preserve incomplete Cisco commands while allowing standalone
		// numeric values in other syntaxes, such as an SNMP community.
		if prefix := ciscoCredentialPrefix.FindString(line); len(prefix) == pos {
			return pos, pos
		}
		if prefix := ciscoPreSharedKey.FindString(line); len(prefix) == pos {
			return pos, pos
		}
	}
	// A bare key number identifies a key-chain entry.
	if strings.EqualFold(strings.TrimSpace(line[:pos]), "key") && isNumericToken(token) &&
		strings.TrimSpace(line[end:]) == "" {
		return pos, pos
	}
	return pos, end
}

func redactSNMPUser(line string, pos int) string {
	var out strings.Builder
	out.WriteString(line[:pos])
	for {
		key := snmpUserKey.FindStringIndex(line[pos:])
		if key == nil {
			break
		}
		start, end := credentialValueBounds(line, pos+key[1], nil)
		out.WriteString(line[pos:start])
		if start != end {
			out.WriteString(maskCredential(line[start:end]))
		}
		pos = end
	}
	out.WriteString(line[pos:])
	return out.String()
}

func redactAssignedCredentials(line string, pos int, pattern *regexp.Regexp, sensitive func(string) bool) string {
	var out strings.Builder
	offset, end := pos, 0
	for _, match := range pattern.FindAllStringSubmatchIndex(line[offset:], -1) {
		if match[2] < 0 || !sensitive(line[offset+match[2]:offset+match[3]]) {
			continue
		}
		start, stop := offset+match[4], offset+match[5]
		out.WriteString(line[end:start])
		out.WriteString(maskCredential(line[start:stop]))
		end = stop
	}
	out.WriteString(line[end:])
	return out.String()
}

func redactMikrotikLine(line string, allowContinuation bool) string {
	command := mikrotikCommand.FindString(line)
	if command == "" && !(allowContinuation && mikrotikContinuation.MatchString(line)) {
		return line
	}
	snmpCommunity := mikrotikSNMPCommunity.MatchString(line)
	offset, end := len(command), 0
	var out strings.Builder
	for _, match := range mikrotikArgument.FindAllStringSubmatchIndex(line[offset:], -1) {
		if match[2] < 0 {
			continue
		}
		name := strings.ToLower(line[offset+match[2] : offset+match[3]])
		start, stop := offset+match[4], offset+match[5]
		value := line[start:stop]
		switch {
		case isMikrotikCredential(name), snmpCommunity && name == "name":
			value = maskCredential(value)
		case isMikrotikScript(name) && strings.HasPrefix(value, `"`) && strings.HasSuffix(value, `"`) && len(value) >= 2:
			value = `"` + redactCapturedCredentials(value[1:len(value)-1], mikrotikEventPassword) + `"`
		default:
			continue
		}
		out.WriteString(line[end:start])
		out.WriteString(value)
		end = stop
	}
	out.WriteString(line[end:])
	return out.String()
}

func isMikrotikScript(name string) bool {
	switch name {
	case "on-event", "source", "up-script", "down-script", "on-up", "on-down":
		return true
	}
	return false
}

func isMikrotikCredential(name string) bool {
	switch strings.ToLower(name) {
	case "password", "secret", "wpa-pre-shared-key", "wpa2-pre-shared-key", "wpa3-pre-shared-key", "passphrase",
		"private-key", "preshared-key", "authentication-key", "auth-key", "static-key-0", "management-protection-key",
		"authentication-password", "encryption-password", "privacy-password", "tcp-md5-key", "ipsec-secret", "trap-community":
		return true
	}
	return false
}

func isControllerCredential(name string) bool {
	key := strings.ToLower(name)
	if key == "x_shadow" {
		return true
	}
	key = strings.TrimPrefix(key, "x_")
	switch key {
	case "password", "passwd", "passphrase", "psk", "secret", "iapp_key", "private_key", "wep_key0", "wep_key1", "wep_key2", "wep_key3":
		return true
	}
	if !strings.HasPrefix(strings.ToLower(name), "x_") {
		return false
	}
	for _, suffix := range []string{"_password", "_passwd", "_passphrase", "_psk", "_secret", "_key", "_token", "_wep_key0", "_wep_key1", "_wep_key2", "_wep_key3"} {
		if strings.HasSuffix(key, suffix) {
			return true
		}
	}
	return false
}

// redactAnalysis is the output boundary. The analyzers retain raw config
// lines and IDs until all comparisons and findings are complete.
func redactAnalysis(analysis *Analysis, before, after parsedConfig) {
	lines := map[string]string{}
	ids := map[string]string{}
	for _, parsed := range []parsedConfig{before, after} {
		for _, block := range parsed.Blocks {
			for _, line := range block.Lines {
				masked := redactBlockLine(parsed.Detection.Parser, block, line)
				if masked == line {
					continue
				}
				lines[line] = masked
				if strings.HasPrefix(strings.ToLower(line), "set ") {
					lines["delete "+line[4:]] = "delete " + masked[4:]
				}
				if credentialInBlockID(parsed.Detection.Parser, block, line, masked) {
					kind, name, _ := strings.Cut(block.ID, ":")
					token := credentialTokenFor(block.ID)
					ids[block.ID] = kind + ":" + token
					ids[name] = token
				}
			}
			if masked := redactBlockLine(parsed.Detection.Parser, block, block.Header); masked != block.Header {
				lines[block.Header] = masked
			}
		}
	}
	if len(lines) == 0 {
		return
	}

	// Full lines also occur inside multi-line finding details and rollback
	// commands. Match longer lines first if two share a prefix.
	keys := make([]string, 0, len(lines))
	for line := range lines {
		keys = append(keys, line)
	}
	sort.Slice(keys, func(i, j int) bool {
		if len(keys[i]) == len(keys[j]) {
			return keys[i] < keys[j]
		}
		return len(keys[i]) > len(keys[j])
	})
	pairs := make([]string, 0, 2*len(keys))
	for _, line := range keys {
		pairs = append(pairs, line, lines[line])
	}
	replace := strings.NewReplacer(pairs...)
	redactStrings(reflect.ValueOf(analysis).Elem(), func(value string) string {
		if masked, ok := ids[value]; ok {
			return masked
		}
		return replace.Replace(value)
	})
	for i := range analysis.Rollback.Snippets {
		snippet := &analysis.Rollback.Snippets[i]
		for _, line := range snippet.Lines {
			if strings.Contains(line, "<redacted:") {
				snippet.ManualReviewRequired = true
				snippet.Note = "This snippet includes a credential fingerprint. Retrieve the credential from the original snapshot before applying rollback commands. " + snippet.Note
				break
			}
		}
	}
}

var fortiENC = regexp.MustCompile(`(?i)^\s*set\s+\S+\s+ENC\s+`)
var edgeOSRadiusKey = regexp.MustCompile(`(?i)^\s*(?:set|delete)\s+vpn\s+\S+\s+remote-access\s+authentication\s+radius-server\s+\S+\s+key\s+`)
var edgeOSUNMSKey = regexp.MustCompile(`(?i)^\s*(?:set|delete)\s+service\s+unms\s+connection\s+["']?[^\s+]+\+([^\s+]+)\+`)
var panosSNMPTrap = regexp.MustCompile(`(?i)^(?:set|delete)\s+shared\s+log-settings\s+snmptrap\s+` + credentialWord + `\s+version\s+v2c\s+server\s+` + credentialWord + `\s+community\s+`)
var junosHash = regexp.MustCompile(`^["']\$(?:9|1|5|6)\$`)
var fortiSNMPName = regexp.MustCompile(`(?i)^set\s+name\s+`)
var unifiSettingCommunity = regexp.MustCompile(`^(setting\.\d+)\.community = `)

func redactBlockLine(parser string, block configBlock, line string) string {
	if parser == "unifi-json" {
		// The flattened export uses array indices. The sibling key identifies
		// which entry holds the SNMP settings.
		if match := unifiSettingCommunity.FindStringSubmatchIndex(line); match != nil &&
			slices.Contains(block.Lines, line[match[2]:match[3]]+".key = snmp") {
			return line[:match[1]] + credentialTokenFor(line[match[1]:])
		}
	}
	if parser == "eero-json" {
		if path, raw, ok := strings.Cut(line, " = "); ok && eeroSensitivePath(path) {
			var value any
			if json.Unmarshal([]byte(raw), &value) == nil {
				if values, ok := value.([]any); ok {
					tokens := make([]string, len(values))
					for i, value := range values {
						tokens[i] = redactEeroScalar(value)
					}
					return path + " = [" + strings.Join(tokens, ",") + "]"
				}
				return path + " = " + redactEeroScalar(value)
			}
		}
	}
	switch parser {
	case "fortinet":
		prefix := fortiENC.FindString(line)
		if prefix == "" && strings.HasPrefix(strings.ToLower(block.Header), "config system snmp community ") {
			prefix = fortiSNMPName.FindString(line)
		}
		if prefix != "" {
			line = redactAfter(line, len(prefix), nil)
			return redactCapturedCredentials(line, urlPassword)
		}
	case "edgeos":
		// UNMS URLs can also have userinfo, which the CLI pass masks.
		return redactCLI(redactCapturedCredentials(line, edgeOSUNMSKey), true)
	case "generic":
		if masked := redactMikrotikLine(line, true); masked != line {
			return redactCapturedCredentials(masked, urlPassword)
		}
	}

	line = redactCredentialLine(line)
	switch parser {
	case "junos":
		return redactMarkedTokens(line, junosHash.MatchString)
	case "panos":
		if prefix := panosSNMPTrap.FindString(line); prefix != "" {
			line = redactAfter(line, len(prefix), nil)
		}
		return redactMarkedTokens(line, func(token string) bool {
			return strings.HasPrefix(strings.TrimLeft(token, `"'`), "-AQ==")
		})
	default:
		return line
	}
}

func redactEdgeOSPath(line string) string {
	if prefix := edgeOSRadiusKey.FindString(line); prefix != "" {
		return redactAfter(line, len(prefix), nil)
	}
	words := credentialWords.FindAllStringIndex(line, -1)
	if len(words) < 3 {
		return line
	}
	verb := strings.ToLower(line[words[0][0]:words[0][1]])
	if verb != "set" && verb != "delete" {
		return line
	}
	for _, word := range words[1 : len(words)-2] {
		switch strings.ToLower(line[word[0]:word[1]]) {
		case "description", "host-name", "hostname":
			return line
		}
	}
	leaf := words[len(words)-2]
	switch strings.ToLower(line[leaf[0]:leaf[1]]) {
	case "password", "md5-key", "secret":
		return redactAfter(line, words[len(words)-1][0], nil)
	default:
		return line
	}
}

func redactMarkedTokens(line string, marked func(string) bool) string {
	return credentialWords.ReplaceAllStringFunc(line, func(token string) string {
		if marked(token) {
			return maskCredential(token)
		}
		return token
	})
}

func redactEeroScalar(value any) string {
	if raw := eeroScalar(value); raw != "" {
		return credentialTokenFor(raw)
	}
	return "<redacted>"
}

func credentialInBlockID(parser string, block configBlock, line, masked string) bool {
	var originalID, maskedID string
	switch parser {
	case "unifi-json", "eero-json":
		// Valid controller exports key blocks on their resource identifiers.
		// A malformed export can still have generic line IDs.
		originalID, maskedID = "line:"+stableID(line), "line:"+stableID(masked)
	case "edgeos":
		_, originalID, _ = classifyEdgeOSSetLine(line)
		_, maskedID, _ = classifyEdgeOSSetLine(masked)
	case "junos":
		_, originalID, _ = classifyJunosSetLine(line)
		_, maskedID, _ = classifyJunosSetLine(masked)
	case "panos":
		_, originalID, _ = classifyPANOSSetLine(line)
		_, maskedID, _ = classifyPANOSSetLine(masked)
	default:
		_, originalID, _, _ = classifyLine(line)
		if originalID == "" {
			if parser == "fortinet" {
				return block.Header == line
			}
			originalID, maskedID = "line:"+stableID(line), "line:"+stableID(masked)
		} else {
			_, maskedID, _, _ = classifyLine(masked)
		}
	}
	return originalID == block.ID && originalID != maskedID
}

// Analysis is a tree of structs and slices with scalar fields. Walking its
// strings keeps new evidence fields on the same redaction path by default.
func redactStrings(v reflect.Value, redact func(string) string) {
	switch v.Kind() {
	case reflect.String:
		v.SetString(redact(v.String()))
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			redactStrings(v.Field(i), redact)
		}
	case reflect.Slice:
		for i := 0; i < v.Len(); i++ {
			redactStrings(v.Index(i), redact)
		}
	}
}

func redactPolicyFindings(parser string, findings []PolicyFinding) {
	for i := range findings {
		finding := &findings[i]
		requirement := finding.Requirement
		finding.Evidence = slices.Clone(finding.Evidence)
		finding.Requirement = redactBlockLine(parser, configBlock{}, requirement)
		for j, line := range finding.Evidence {
			if prefix, ok := strings.CutSuffix(line, " is absent"); ok && strings.HasSuffix(prefix, requirement) {
				finding.Evidence[j] = strings.TrimSuffix(prefix, requirement) + finding.Requirement + " is absent"
				continue
			}
			finding.Evidence[j] = redactBlockLine(parser, configBlock{}, line)
		}
	}
}
