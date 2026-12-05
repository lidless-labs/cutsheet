package configdiff

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"html"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReportsRedactCredentials(t *testing.T) {
	const old = "example-psk-1"
	const rotated = "example-psk-2"
	before := "username admin secret 0 " + old + "\nsnmp-server community example-unchanged RO\n"
	after := strings.Replace(before, old, rotated, 1) + "snmp-server community EXAMPLE-COMMUNITY RO\n"
	dir := t.TempDir()
	opts := Options{
		BeforePath: filepath.Join(dir, "before.cfg"),
		AfterPath:  filepath.Join(dir, "after.cfg"),
		OutDir:     filepath.Join(dir, "reports"),
		Vendor:     "cisco-ios",
	}
	for path, config := range map[string]string{opts.BeforePath: before, opts.AfterPath: after} {
		if err := os.WriteFile(path, []byte(config), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	result, err := Explain(opts)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(result.Analysis)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(opts.OutDir)
	if err != nil {
		t.Fatal(err)
	}
	assertRedacted := func(name, output string) {
		t.Helper()
		for _, fixture := range []string{old, rotated, "example-unchanged", "example-community"} {
			if strings.Contains(strings.ToLower(output), fixture) {
				t.Errorf("%s leaked %q", name, fixture)
			}
		}
	}
	assertRedacted("marshaled Analysis", string(encoded))
	for _, entry := range entries {
		data, err := os.ReadFile(filepath.Join(opts.OutDir, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		output := string(data)
		assertRedacted(entry.Name(), output)
		if entry.Name() == "report.html" || entry.Name() == "risk-analysis.md" {
			for _, value := range []string{old, rotated} {
				if !strings.Contains(html.UnescapeString(output), testCredentialToken(value)) {
					t.Errorf("%s is missing the credential fingerprint for %q", entry.Name(), value)
				}
			}
		}
	}

	foundRotation := false
	for _, change := range result.Analysis.BlockChanges {
		if change.ID == "aaa:username-admin" {
			foundRotation = true
			if change.ChangeType != "changed" ||
				strings.Join(change.BeforeLines, "") != "username admin secret 0 "+testCredentialToken(old) ||
				strings.Join(change.AfterLines, "") != "username admin secret 0 "+testCredentialToken(rotated) {
				t.Errorf("incorrect secret rotation: %+v", change)
			}
		}
	}
	if !foundRotation {
		t.Error("changed credential was missing from the diff")
	}
	var authFinding *RiskFinding
	for i := range result.Analysis.RiskFindings {
		finding := &result.Analysis.RiskFindings[i]
		if finding.Category == "aaa_auth" {
			authFinding = finding
			break
		}
	}
	if authFinding == nil || !strings.Contains(strings.Join(authFinding.Evidence, "\n"), testCredentialToken(rotated)) ||
		!strings.Contains(strings.Join(authFinding.Details, "\n"), testCredentialToken(old)) {
		t.Errorf("authentication finding or redacted evidence missing: %+v", authFinding)
	}
}

func TestReportsRedactVendorCredentials(t *testing.T) {
	const old = "OLDfixtureValue"
	const rotated = "ROTATEDfixtureValue"
	tests := []struct {
		vendor, config string
	}{
		{"cisco-ios", `enable algorithm-type sha256 secret VALUE
aaa server radius dynamic-author
 client 192.0.2.9 server-key 7 VALUE
 server-key VALUE
ntp authentication-key 1 md5 VALUE 7
interface GigabitEthernet0/1
 ip ospf message-digest-key 1 md5 VALUE
 ip ospf authentication-key VALUE
 standby 1 authentication md5 key-string VALUE
 vrrp 1 authentication text VALUE
 wpa-psk ascii 0 VALUE
 wpa-psk hex 0 VALUE
 ppp chap password 0 VALUE
 ip nhrp authentication VALUE
key chain KC1
pre-shared-key address 192.0.2.8 key VALUE
passwd VALUE encrypted`},
		{"junos", `set system ntp authentication-key 1 type md5 value "VALUE"
set access radius-server 198.51.100.5 secret "VALUE"
set system tacplus-server 198.51.100.6 secret "VALUE"
set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 authentication md5 1 key "VALUE"
set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 authentication simple-password "VALUE"
set snmp v3 usm local-engine user demo privacy-aes128 privacy-key "VALUE"
set snmp v3 usm local-engine user demo authentication-sha authentication-key "VALUE"
system {
 radius-server {
  192.0.2.3 secret "VALUE"; ## SECRET-DATA
 }
}
authentication-key "VALUE"; ## SECRET-DATA
snmp {
 community VALUE {
  authorization read-only;
 }
}`},
		{"fortios", `config wireless-controller vap
 edit demo
  set passphrase ENC VALUE
  set sae-password ENC VALUE
  set authentication-key ENC VALUE
  set key-string ENC VALUE
 next
end
set authentication-key ENC VALUE`},
		{"edgeos", `set interfaces ethernet eth0 pppoe 0 password VALUE
set vpn l2tp remote-access authentication local-users username u1 password VALUE
set service dns dynamic interface eth0 service dyndns password VALUE`},
		{"generic", `/user
add name=demo password=VALUE
/ip ipsec identity
add secret="VALUE" peer=demo
/interface wireless
set [ find default-name=wlan1 ] wpa2-pre-shared-key=VALUE
/snmp community set 0 authentication-password=VALUE encryption-password=VALUE
/snmp community set 1 privacy-password=VALUE`},
	}
	for _, tt := range tests {
		t.Run(tt.vendor, func(t *testing.T) {
			dir := t.TempDir()
			opts := Options{
				BeforePath: filepath.Join(dir, "before.cfg"),
				AfterPath:  filepath.Join(dir, "after.cfg"),
				OutDir:     filepath.Join(dir, "reports"),
				Vendor:     tt.vendor,
			}
			for path, value := range map[string]string{opts.BeforePath: old, opts.AfterPath: rotated} {
				config := strings.ReplaceAll(tt.config, "VALUE", value)
				if err := os.WriteFile(path, []byte(config), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			result, err := Explain(opts)
			if err != nil {
				t.Fatal(err)
			}
			encoded, err := json.Marshal(result.Analysis)
			if err != nil {
				t.Fatal(err)
			}
			assertNoFixture := func(name, output string) {
				t.Helper()
				for _, value := range []string{old, rotated} {
					if strings.Contains(strings.ToLower(output), strings.ToLower(value)) {
						t.Errorf("%s leaked %q", name, value)
					}
				}
			}
			assertNoFixture("marshaled Analysis", string(encoded))
			for _, name := range []string{"report.html", "change-summary.md", "risk-analysis.md", "touched-objects.md", "rollback-plan.md", "validation-plan.md", "operator-checklist.md", "stakeholder-brief.md"} {
				data, err := os.ReadFile(filepath.Join(opts.OutDir, name))
				if err != nil {
					t.Fatal(err)
				}
				assertNoFixture(name, string(data))
			}
		})
	}
}

func TestAnalyzeContentPreservesKeyChainID(t *testing.T) {
	const line = "key chain KC1"
	analysis, err := AnalyzeContent("", line, "cisco-ios")
	if err != nil {
		t.Fatal(err)
	}
	changes := analysis.BlockChanges
	if len(changes) != 1 || changes[0].ID != "line:key-chain-kc1" ||
		strings.Join(changes[0].AfterLines, "") != line {
		t.Errorf("key chain name or ID was changed: %+v", changes)
	}
}

func TestPolicyMatchesCredentialBeforeRedactingEvidence(t *testing.T) {
	const fixture = "example-forbidden"
	line := "set system login user admin authentication plaintext-password " + fixture
	result, err := EvaluatePolicy(DesiredStatePolicy{
		Version:   "v1",
		Forbidden: PolicyFacts{AAA: []string{line}},
	}, PolicyEvaluationInput{CurrentContent: line, PredecessorContent: strings.Replace(line, fixture, "example-allowed", 1), Vendor: "edgeos"})
	if err != nil {
		t.Fatal(err)
	}
	findings := result.Current.Findings
	if len(findings) != 1 || findings[0].Status != "present" || len(result.Predecessor.Findings) != 0 ||
		len(result.Comparisons[0].IntroducedFindings) != 1 {
		t.Fatalf("unexpected policy findings: %+v", result)
	}
	want := strings.Replace(line, fixture, testCredentialToken(fixture), 1)
	if findings[0].Requirement != want || strings.Join(findings[0].Evidence, "") != want {
		t.Errorf("policy finding leaked its credential: %+v", findings[0])
	}
}

func testCredentialToken(value string) string {
	sum := sha256.Sum256([]byte(value))
	return fmt.Sprintf("<redacted:%x>", sum[:6])
}

func TestRedactCredentialLine(t *testing.T) {
	const fixture = "example-psk-1"
	const quoted = "example psk 1"
	tests := []struct {
		name, prefix, value, suffix string
	}{
		{"IOS enable secret", "enable secret 9 ", fixture, ""},
		{"IOS enable algorithm", "enable algorithm-type sha256 secret ", fixture, ""},
		{"IOS enable password", "enable password ", fixture, ""},
		{"IOS enable level", "enable secret level 5 8 ", fixture, ""},
		{"IOS username secret", "username demo privilege 15 secret 5 ", fixture, ""},
		{"NX-OS username password", "username demo password 5 ", fixture, " role network-admin"},
		{"IOS line password", "password 7 ", fixture, ""},
		{"IOS SNMP", "snmp-server community ", fixture, " RO"},
		{"NX-OS SNMP user", "snmp-server user demo network-admin auth sha ", fixture, " priv aes-128 example-other"},
		{"IOS SNMP privacy", "snmp-server user demo network-admin priv aes 128 ", fixture, ""},
		{"IOS SNMP host", "snmp-server host 192.0.2.1 version 2c ", fixture, " traps"},
		{"IOS keychain", "key-string 7 ", fixture, ""},
		{"IOS BGP", "neighbor 192.0.2.3 password 0 ", fixture, ""},
		{"IOS TACACS", "tacacs-server host 192.0.2.3 key 7 ", fixture, ""},
		{"IOS RADIUS", "radius-server host 192.0.2.3 auth-port 1812 key ", fixture, ""},
		{"IOS server key", "key 7 ", fixture, ""},
		{"IOS server plaintext key", "key 0 ", fixture, ""},
		{"IOS key matches type", "key 7 ", "7", ""},
		{"IOS bare server key", "key ", fixture, ""},
		{"IOS dynamic-author client key", " client 192.0.2.9 server-key 7 ", fixture, ""},
		{"IOS dynamic-author server key", " server-key ", fixture, ""},
		{"IOS crypto PSK", "pre-shared-key local 0 ", fixture, ""},
		{"IOS ISAKMP key", "crypto isakmp key 0 ", fixture, " address 192.0.2.1"},
		{"ASA pre-shared key", "ikev2 remote-authentication pre-shared-key ", fixture, ""},
		{"Junos encrypted password", `set system login user demo authentication encrypted-password "`, quoted, `";`},
		{"Junos accounting secret", `set system accounting destination radius server 192.0.2.3 secret "`, "$9$example-secret", `"`},
		{"Junos RADIUS secret", `set system radius-server 192.0.2.3 secret "`, "$9$example-secret", `"`},
		{"Junos access RADIUS secret", `set access radius-server 198.51.100.5 secret "`, fixture, `"`},
		{"Junos system TACACS+ secret", `set system tacplus-server 198.51.100.6 secret "`, fixture, `"`},
		{"Junos BGP authentication", `set protocols bgp group peer authentication-key "`, fixture, `"`},
		{"Junos IKE", `set security ike policy vpn pre-shared-key ascii-text "`, quoted, `"`},
		{"Junos IKE hex", "set security ike policy vpn pre-shared-key hexadecimal ", fixture, ""},
		{"Junos SNMP", "set snmp community ", fixture, " authorization read-only"},
		{"FortiOS encrypted password", "set password ENC ", fixture, ""},
		{"FortiOS PSK", `set psksecret ENC "`, fixture, `"`},
		{"FortiOS password alias", "set passwd ", fixture, ""},
		{"FortiOS SNMP auth", "set auth-pwd ENC ", fixture, ""},
		{"FortiOS SNMP privacy", "set priv-pwd ENC ", fixture, ""},
		{"FortiOS HA password", "set password ", fixture, ""},
		{"EdgeOS plaintext login", "set system login user demo authentication plaintext-password ", fixture, ""},
		{"EdgeOS encrypted login", "set system login user demo authentication encrypted-password ", fixture, ""},
		{"EdgeOS RADIUS key", "set system login radius-server 192.0.2.3 key ", fixture, ""},
		{"EdgeOS IPsec", "set vpn ipsec site-to-site peer 192.0.2.3 authentication pre-shared-secret ", fixture, ""},
		{"EdgeOS wireless PSK", "set interfaces wireless wlan0 security wpa passphrase ", fixture, ""},
		{"EdgeOS BGP password", "set protocols bgp 64512 neighbor 192.0.2.3 password ", fixture, ""},
		{"EdgeOS WireGuard PSK", "set interfaces wireguard wg0 peer example-peer preshared-key ", fixture, ""},
		{"EdgeOS SNMP", "set service snmp community ", fixture, " authorization ro"},
		{"PAN-OS admin password hash", "set mgt-config users demo phash ", fixture, ""},
		{"PAN-OS IKE", "set network ike gateway demo authentication pre-shared-key key ", fixture, ""},
		{"PAN-OS LDAP", "set shared server-profile ldap demo bind-password ", fixture, ""},
		{"PAN-OS RADIUS", "set shared server-profile radius demo server demo secret ", fixture, ""},
		{"PAN-OS SNMPv2", "set deviceconfig system snmp-setting access-setting version v2c snmp-community-string ", fixture, ""},
		{"PAN-OS SNMPv3", "set deviceconfig system snmp-setting access-setting version v3 users demo authpwd ", fixture, ""},
		{"MikroTik password", "/user add name=demo password=", fixture, " group=read"},
		{"MikroTik secret", `/ip ipsec identity add secret="`, quoted, `" peer=demo`},
		{"MikroTik PSK", "/interface wireless security-profiles add wpa2-pre-shared-key=", fixture, ""},
		{"UniFi passphrase", "wlanconf[demo].x_passphrase = ", quoted, ""},
		{"UniFi IAPP", "wlanconf[demo].x_iapp_key = ", quoted, ""},
		{"UniFi password", "wlanconf[demo].x_password = ", quoted, ""},
		{"UniFi RADIUS secret", "wlanconf[demo].x_radius_secret = ", quoted, ""},
		{"UniFi nested PSK", "networkconf[demo].x_site_to_site_psk = ", quoted, ""},
		{"IOS NTP", "ntp authentication-key 1 md5 ", fixture, " 7"},
		{"IOS OSPF MD5", "ip ospf message-digest-key 1 md5 ", fixture, ""},
		{"IOS OSPF simple", "ip ospf authentication-key ", fixture, ""},
		{"IOS HSRP", "standby 1 authentication md5 key-string ", fixture, ""},
		{"IOS VRRP", "vrrp 1 authentication text ", fixture, ""},
		{"IOS WPA", "wpa-psk ascii 0 ", fixture, ""},
		{"IOS WPA hex", "wpa-psk hex 0 ", fixture, ""},
		{"IOS crypto keyring", "pre-shared-key address 192.0.2.8 key ", fixture, ""},
		{"IOS PPP CHAP", "ppp chap password 0 ", fixture, ""},
		{"IOS NHRP", "ip nhrp authentication ", fixture, ""},
		{"ASA passwd", "passwd ", fixture, " encrypted"},
		{"Junos NTP", `set system ntp authentication-key 1 type md5 value "`, fixture, `"`},
		{"Junos OSPF MD5", `set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 authentication md5 1 key "`, fixture, `"`},
		{"Junos OSPF simple", `set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 authentication simple-password "`, fixture, `"`},
		{"Junos SNMPv3 privacy", `set snmp v3 usm local-engine user demo privacy-aes128 privacy-key "`, fixture, `"`},
		{"Junos SNMPv3 auth", `set snmp v3 usm local-engine user demo authentication-sha authentication-key "`, fixture, `"`},
		{"FortiOS ENC passphrase", "set passphrase ENC ", fixture, ""},
		{"FortiOS ENC SAE", "set sae-password ENC ", fixture, ""},
		{"FortiOS ENC auth key", "set authentication-key ENC ", fixture, ""},
		{"FortiOS ENC key string", "set key-string ENC ", fixture, ""},
		{"EdgeOS PPPoE password", "set interfaces ethernet eth0 pppoe 0 password ", fixture, ""},
		{"EdgeOS L2TP password", "set vpn l2tp remote-access authentication local-users username u1 password ", fixture, ""},
		{"EdgeOS dynamic DNS password", "set service dns dynamic interface eth0 service dyndns password ", fixture, ""},
		{"MikroTik bare add", "add name=demo password=", fixture, " group=read"},
		{"MikroTik bare quoted secret", `add secret="`, quoted, `" peer=demo`},
		{"MikroTik bare set", "set [ find default-name=wlan1 ] wpa2-pre-shared-key=", fixture, ""},
		{"MikroTik private key", "add private-key=", fixture, ""},
		{"MikroTik preshared key", "add preshared-key=", fixture, ""},
		{"MikroTik auth password", "add authentication-password=", fixture, ""},
		{"MikroTik encryption password", "add encryption-password=", fixture, ""},
		{"MikroTik SNMP auth password", "/snmp community set 0 authentication-password=", fixture, ""},
		{"MikroTik SNMP encryption password", "/snmp community set 0 encryption-password=", fixture, ""},
		{"MikroTik SNMP privacy password", "/snmp community set 0 privacy-password=", fixture, ""},
		{"MikroTik TCP MD5", "add tcp-md5-key=", fixture, ""},
		{"MikroTik IPsec", "add ipsec-secret=", fixture, ""},
		{"Junos brace RADIUS", `192.0.2.3 secret "`, fixture, `"; ## SECRET-DATA`},
		{"Junos brace authentication", `authentication-key "`, fixture, `"; ## SECRET-DATA`},
		{"Junos other marked value", `unrecognized "`, quoted, `"; ## SECRET-DATA`},
		{"Junos brace SNMP", "community ", fixture, " {"},
		{"UniFi shadow hash", "admin[demo].x_shadow = ", fixture, ""},
		{"UniFi SNMP community", "setting[snmp].community = ", fixture, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			want := tt.prefix + testCredentialToken(tt.value) + tt.suffix
			if tt.name == "NX-OS SNMP user" {
				want = strings.Replace(want, "example-other", testCredentialToken("example-other"), 1)
			}
			if got := redactCredentialLine(tt.prefix + tt.value + tt.suffix); got != want {
				t.Errorf("got %q, want %q", got, want)
			}
		})
	}
	for _, line := range []string{
		"key 1", "password 7", "pre-shared-key ascii-text", "no neighbor 192.0.2.1 password",
		"set system root-authentication plain-text-password", "set mgt-config users demo permissions role-based superuser",
		"wlanconf[demo].x_passphrase_changed = true", "wlanconf[demo].x_radius_ip = 192.0.2.1",
		`description "Use password=example-doc in this example"`,
		"password encryption aes", "password strength-check", "key chain KC1",
		"set system ntp authentication-key 1 type md5",
		`set interfaces ethernet eth0 description "this mentions password example-doc"`,
		`set interfaces ethernet eth0 description "password=example-doc"`,
		"setting[other].community = example-doc",
		"unrecognized no-quoted-value; ## SECRET-DATA",
	} {
		if got := redactCredentialLine(line); got != line {
			t.Errorf("redacted non-credential line %q as %q", line, got)
		}
	}
}

func TestAnalyzeContentRedactsControllerCredentials(t *testing.T) {
	const fixture = "example-controller-sensitive"
	tests := []struct {
		vendor, config string
	}{
		{"unifi", `{"wlanconf":[{"name":"example = other","x_passphrase":"` + fixture + `\nline two"}]}`},
		{"unifi", `{"admin":[{"name":"demo","x_shadow":"` + fixture + `"}],"setting":[{"key":"snmp","community":"` + fixture + `"}]}`},
		{"eero", `{"network":{"password":"` + fixture + `","guest_network":{"password":["` + fixture + `",null]}},"profiles":[{"password":"` + fixture + `"}]}`},
		{"fortios", "config system snmp community\n edit 1\n  set name " + fixture + "\n next\nend\n"},
	}
	for _, tt := range tests {
		t.Run(tt.vendor, func(t *testing.T) {
			analysis, err := AnalyzeContent("", tt.config, tt.vendor)
			if err != nil {
				t.Fatal(err)
			}
			data, err := json.Marshal(analysis)
			if err != nil {
				t.Fatal(err)
			}
			value := fixture
			if strings.Contains(tt.config, "x_passphrase") {
				value += "\nline two"
			}
			if strings.Contains(string(data), fixture) || !strings.Contains(string(data), strings.Trim(testCredentialToken(value), "<>")) {
				t.Errorf("missing or incomplete redaction: %s", data)
			}
		})
	}
}

func TestEeroPasswordIsRawDuringParsing(t *testing.T) {
	const fixture = "example-eero-sensitive"
	const config = `{"network":{"password":"` + fixture + `"}}`
	parsed := eeroJSONParser{}.Parse(config, "eero")
	for _, block := range parsed.Blocks {
		for _, line := range block.Lines {
			if strings.Contains(line, fixture) {
				return
			}
		}
	}
	t.Fatal("parser masked credential before analysis")
}

func TestEeroCredentialPathPreservesDelimiter(t *testing.T) {
	const fixture = "example-eero-delimiter"
	const config = `{"profiles":[{"name":"example = profile","nested = object":{"password":"` + fixture + `"}}]}`
	analysis, err := AnalyzeContent("", config, "eero")
	if err != nil {
		t.Fatal(err)
	}
	want := `profile[example \u003d profile].nested \u003d object.password = ` + testCredentialToken(fixture)
	for _, change := range analysis.BlockChanges {
		for _, line := range change.AfterLines {
			if strings.Contains(line, fixture) {
				t.Errorf("credential leaked through path delimiter: %q", line)
			}
			if line == want {
				return
			}
		}
	}
	t.Errorf("missing masked line %q in %+v", want, analysis.BlockChanges)
}

func TestEeroNamelessObjectRollbackHasNoCredentialWarning(t *testing.T) {
	analysis, err := AnalyzeContent(`{"profiles":[{"paused":true}]}`, "", "eero")
	if err != nil {
		t.Fatal(err)
	}
	snippets := analysis.Rollback.Snippets
	if len(snippets) != 1 {
		t.Fatalf("got %d rollback snippets, want 1", len(snippets))
	}
	snippet := snippets[0]
	if strings.Contains(snippet.Note, "credential fingerprint") ||
		strings.Contains(snippet.ChangeID, "<redacted:") ||
		strings.Contains(strings.Join(snippet.ExactReapply, "\n"), "<redacted:") {
		t.Errorf("nameless object looked like a credential: %+v", snippet)
	}
}
