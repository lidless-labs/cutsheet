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

// Credential patterns consume the command and any type qualifiers. The next
// token holds the credential. Quoted values can contain spaces and escapes.
const quotedCredential = `(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')`
const credentialWord = `(?:` + quotedCredential + `|[^\s;]+)`

var credentialToken = regexp.MustCompile(`^` + credentialWord)
var credentialSpace = regexp.MustCompile(`^\s*`)

type cliCredentialSyntax struct {
	prefix *regexp.Regexp
	types  []string
}

var cliCredentialPatterns = []cliCredentialSyntax{
	{regexp.MustCompile(`(?i)^(?:no\s+)?(?:enable\s+(?:secret|password)(?:\s+level\s+\d+)?|username\s+` + credentialWord + `(?:\s+privilege\s+\d+)?\s+(?:secret|password)|password|key-string|key|neighbor\s+\S+\s+password|(?:tacacs-server|radius-server)\s+.*?\bkey|crypto\s+isakmp\s+key)\s+`), []string{"0", "5", "6", "7", "8", "9"}},
	{regexp.MustCompile(`(?i)^(?:no\s+)?enable\s+algorithm-type\s+\S+\s+secret\s+`), nil},
	{regexp.MustCompile(`(?i)^(?:no\s+)?(?:client\s+\S+\s+)?server-key\s+`), []string{"0", "6", "7"}},
	{regexp.MustCompile(`(?i)^(?:no\s+)?(?:ntp\s+authentication-key\s+\d+\s+md5|ip\s+ospf\s+(?:message-digest-key\s+\d+\s+md5|authentication-key)|standby\s+\d+\s+authentication\s+md5\s+key-string|wpa-psk\s+(?:ascii|hex)|ppp\s+chap\s+password)\s+`), []string{"0", "6", "7"}},
	{regexp.MustCompile(`(?i)^(?:no\s+)?(?:vrrp\s+\d+\s+authentication\s+text|ip\s+nhrp\s+authentication|passwd)\s+`), nil},
	{regexp.MustCompile(`(?i)^(?:no\s+)?pre-shared-key\s+address\s+\S+\s+key\s+`), []string{"0", "6", "7"}},
	{regexp.MustCompile(`(?i)^(?:no\s+)?(?:(?:ikev[12]\s+(?:local|remote)-authentication|isakmp)\s+)?pre-shared-key\s+(?:(?:local|remote)\s+)?`), []string{"0", "6", "7", "ascii-text", "hexadecimal"}},
	{regexp.MustCompile(`(?i)^(?:set|delete)\s+(?:password|passwd|ha-password|psksecret(?:-remote)?|auth-pwd|priv-pwd|private-key|secret|radius-secret|tacacs-secret|passphrase|sae-password|authentication-key|key-string)\s+`), []string{"enc"}},
	{regexp.MustCompile(`(?i)^(?:set|delete)\s+system\s+ntp\s+authentication-key\s+\d+(?:\s+type\s+\S+)?(?:\s+value(?:\s+|$)|$)`), nil},
	{regexp.MustCompile(`(?i)^(?:set|delete)\s+protocols\s+ospf\s+area\s+\S+\s+interface\s+\S+\s+authentication\s+(?:md5\s+\d+\s+key|simple-password)\s+`), nil},
	{regexp.MustCompile(`(?i)^(?:set|delete)\s+snmp\s+v3\s+usm\s+local-engine\s+user\s+` + credentialWord + `\s+privacy-[\w-]+\s+privacy-key\s+`), nil},
	{regexp.MustCompile(`(?i)^(?:set|delete)\s+(?:interfaces\s+ethernet\s+\S+\s+pppoe\s+\d+|vpn\s+l2tp\s+remote-access\s+authentication\s+local-users\s+username\s+` + credentialWord + `|service\s+dns\s+dynamic\s+interface\s+\S+\s+service\s+` + credentialWord + `)\s+password\s+`), nil},
	{regexp.MustCompile(`(?i)^(?:set|delete)\s+.*?\s+pre-shared-key\s+`), []string{"ascii-text", "hexadecimal", "key"}},
	{regexp.MustCompile(`(?i)^(?:(?:set|delete)\s+.*?\s+)?(?:encrypted-password|plaintext-password|plain-text-password|authentication-key|pre-shared-secret|preshared-key|passphrase|phash|bind-password|snmp-community-string|authpwd|privpwd)\s+`), nil},
	{regexp.MustCompile(`(?i)^(?:(?:set|delete)\s+(?:(?:shared|vsys\s+\S+)\s+server-profile\s+|system\s+(?:radius-server|tacplus-server|accounting\s+destination\s+radius\s+server)\s+|access\s+radius-server\s+).+?\s+)?secret\s+`), nil},
	{regexp.MustCompile(`(?i)^(?:set|delete)\s+protocols\s+(?:bgp|ospf|rip)\s+.*?\s+(?:password|md5-key)\s+`), nil},
	{regexp.MustCompile(`(?i)^(?:set|delete)\s+interfaces\s+wireguard\s+\S+\s+private-key\s+`), nil},
	{regexp.MustCompile(`(?i)^(?:set|delete)\s+system\s+login\s+radius-server\s+\S+\s+key\s+`), nil},
	{regexp.MustCompile(`(?i)^(?:no\s+)?(?:snmp-server\s+community|(?:set|delete)\s+(?:service\s+)?snmp\s+community)\s+`), nil},
}

var nonCredentialCommand = regexp.MustCompile(`(?i)^(?:no\s+)?(?:password\s+(?:encryption\s+aes|strength-check)\s*$|key\s+chain\s+\S)`)
var junosSecretData = regexp.MustCompile(`(?:^|\s)(` + quotedCredential + `)\s*;?\s*## SECRET-DATA\s*$`)
var junosCommunityBlock = regexp.MustCompile(`(?i)^community\s+(` + credentialWord + `)\s+\{\s*$`)

var snmpHost = regexp.MustCompile(`(?i)^(?:no\s+)?snmp-server\s+host\s+\S+\s+(?:(?:traps|informs)\s+)?(?:version\s+[12]c?\s+)?`)
var snmpUser = regexp.MustCompile(`(?i)^(?:no\s+)?snmp-server\s+user\s+`)
var snmpUserKey = regexp.MustCompile(`(?i)(?:^|\s)(?:auth\s+(?:md5|sha(?:-?(?:1|224|256|384|512))?)|priv\s+(?:(?:aes(?:-\d+)?|des|3des)(?:\s+(?:128|192|256))?))\s+`)

var mikrotikCommand = regexp.MustCompile(`^(?:add\s+|set\s+\[\s*|(?:/?[-\w/]+\s+)+(?:add|set)\s+)`)
var mikrotikArgument = regexp.MustCompile(`(?i)([a-z][a-z0-9_-]*)=(` + credentialWord + `)|` + credentialWord)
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
	start := len(credentialSpace.FindString(line))
	body := line[start:]
	return line[:start] + redactCredentialCommand(body)
}

func redactCredentialCommand(line string) string {
	if nonCredentialCommand.MatchString(line) {
		return line
	}
	for _, pattern := range []*regexp.Regexp{junosSecretData, junosCommunityBlock} {
		if match := pattern.FindStringSubmatchIndex(line); match != nil {
			return line[:match[2]] + maskCredential(line[match[2]:match[3]]) + line[match[3]:]
		}
	}
	for _, syntax := range cliCredentialPatterns {
		if prefix := syntax.prefix.FindString(line); prefix != "" {
			return redactAfter(line, len(prefix), syntax.types)
		}
	}
	if prefix := snmpHost.FindString(line); prefix != "" {
		// SNMPv3 uses a named user instead of a community string.
		next := strings.ToLower(credentialToken.FindString(line[len(prefix):]))
		if next == "version" || next == "traps" || next == "informs" {
			return line
		}
		return redactAfter(line, len(prefix), nil)
	}
	if prefix := snmpUser.FindString(line); prefix != "" {
		return redactSNMPUser(line, len(prefix))
	}
	if prefix := mikrotikCommand.FindString(line); prefix != "" {
		return redactAssignedCredentials(line, len(prefix), mikrotikArgument, isMikrotikCredential)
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

func redactAfter(line string, pos int, types []string) string {
	token := credentialToken.FindString(line[pos:])
	if slices.Contains(types, strings.ToLower(token)) {
		pos += len(token)
		pos += len(credentialSpace.FindString(line[pos:]))
		token = credentialToken.FindString(line[pos:])
	}
	if token == "" {
		return line
	}
	// A bare key number identifies a key-chain entry.
	if strings.EqualFold(strings.TrimSpace(line[:pos]), "key") && isNumericToken(token) &&
		strings.TrimSpace(line[pos+len(token):]) == "" {
		return line
	}
	return line[:pos] + maskCredential(token) + line[pos+len(token):]
}

func redactSNMPUser(line string, pos int) string {
	var out strings.Builder
	out.WriteString(line[:pos])
	for {
		key := snmpUserKey.FindStringIndex(line[pos:])
		if key == nil {
			break
		}
		end := pos + key[1]
		token := credentialToken.FindString(line[end:])
		out.WriteString(line[pos:end])
		if token != "" {
			out.WriteString(maskCredential(token))
		}
		pos = end + len(token)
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

func isMikrotikCredential(name string) bool {
	switch strings.ToLower(name) {
	case "password", "secret", "wpa-pre-shared-key", "wpa2-pre-shared-key", "wpa3-pre-shared-key", "passphrase",
		"private-key", "preshared-key", "authentication-password", "encryption-password", "privacy-password", "tcp-md5-key", "ipsec-secret":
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
	if parser == "fortinet" && strings.HasPrefix(strings.ToLower(block.Header), "config system snmp community ") {
		if prefix := fortiSNMPName.FindString(line); prefix != "" {
			return redactAfter(line, len(prefix), nil)
		}
	}
	return redactCredentialLine(line)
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

func redactPolicyFindings(findings []PolicyFinding) {
	for i := range findings {
		finding := &findings[i]
		requirement := finding.Requirement
		finding.Evidence = slices.Clone(finding.Evidence)
		finding.Requirement = redactCredentialLine(requirement)
		for j, line := range finding.Evidence {
			if prefix, ok := strings.CutSuffix(line, " is absent"); ok && strings.HasSuffix(prefix, requirement) {
				finding.Evidence[j] = strings.TrimSuffix(prefix, requirement) + finding.Requirement + " is absent"
				continue
			}
			finding.Evidence[j] = redactCredentialLine(line)
		}
	}
}
