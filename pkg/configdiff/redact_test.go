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
snmp-server host 192.0.2.6 vrf Mgmt-intf version 2c VALUE
interface GigabitEthernet0/1
 ip ospf message-digest-key 1 md5 VALUE
 ip ospf authentication-key VALUE
 standby 1 authentication md5 key-string VALUE
 vrrp 1 authentication text VALUE
 password 3 VALUE
 wpa-psk ascii 0 VALUE
 wpa-psk hex 0 VALUE
 ppp chap password 0 VALUE
 ip nhrp authentication VALUE
key chain KC1
pre-shared-key address 192.0.2.8 key VALUE
username xr-user
 secret 10 $6$VALUE
aaa group server radius RAD
 server-private 192.0.2.1 key 7 VALUE
mpls ldp neighbor 192.0.2.1 password 7 VALUE
router ospf 1
 message-digest-key 1 md5 encrypted VALUE
passwd VALUE encrypted`},
		{"junos", `set system ntp authentication-key 1 type md5 value "VALUE"
set access radius-server 198.51.100.5 secret "VALUE"
set access profile P1 radius-server 192.0.2.55 secret "$9$VALUE"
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
  set secondary-key ENC VALUE
  set passphrase ENC VALUE
  set sae-password ENC VALUE
  set authentication-key ENC VALUE
  set key-string ENC VALUE
 next
end
set authentication-key ENC VALUE`},
		{"edgeos", `set interfaces ethernet eth0 pppoe 0 password VALUE
set interfaces ethernet eth1 vif 201 pppoe 0 password VALUE
set vpn l2tp remote-access authentication local-users username u1 password VALUE
set service dns dynamic interface eth0 service dyndns password VALUE
set service snmp trap-target 192.0.2.1 community VALUE`},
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
			entries, err := os.ReadDir(opts.OutDir)
			if err != nil {
				t.Fatal(err)
			}
			seen := make(map[string]bool, len(entries))
			for _, entry := range entries {
				name := entry.Name()
				if name != "report.html" && filepath.Ext(name) != ".md" {
					continue
				}
				data, err := os.ReadFile(filepath.Join(opts.OutDir, name))
				if err != nil {
					t.Fatal(err)
				}
				seen[name] = true
				assertNoFixture(name, string(data))
			}
			for _, name := range []string{"report.html", "change-summary.md", "risk-analysis.md", "touched-objects.md", "rollback-plan.md", "validation-plan.md", "operator-checklist.md", "stakeholder-brief.md"} {
				if !seen[name] {
					t.Errorf("missing report %s", name)
				}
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

func TestRedactCredentialPatternsRound3(t *testing.T) {
	const fixture = "example-rotation-value"
	tests := []struct {
		name, parser, prefix, valuePrefix, suffix string
	}{
		{"1-neighbor", "", " password 3 ", "", ""},
		{"1-ospf", "", "ip ospf authentication-key 3 ", "", ""},
		{"1-ospf-md5", "", "ip ospf message-digest-key 1 md5 3 ", "", ""},
		{"1-key-string", "", "key-string 3 ", "", ""},
		{"1-hsrp", "", "standby 1 authentication md5 key-string 3 ", "", ""},
		{"1-xr-secret", "", "username admin secret 10 ", "$6$", ""},
		{"1-xr-password", "", " password encrypted ", "", ""},
		{"1-clear", "", "password clear ", "", ""},
		{"1-ike-type", "", "ikev1 pre-shared-key 10 ", "", ""},
		{"2-snmp-vrf", "", "snmp-server host 192.0.2.6 vrf Mgmt-intf version 2c ", "", ""},
		{"2-snmp-use-vrf", "", "snmp-server host 192.0.2.7 traps version 2c ", "", " use-vrf management"},
		{"2-remote", "", "authentication remote pre-share key ", "", ""},
		{"2-local", "", "authentication local pre-share key ", "", ""},
		{"2-hsrp", "", "standby 1 authentication ", "", ""},
		{"2-hsrp-text", "", "standby 2 authentication text ", "", ""},
		{"2-vrrp", "", "vrrp 1 authentication md5 key-string ", "", ""},
		{"2-glbp-text", "", "glbp 1 authentication text ", "", ""},
		{"2-glbp-md5", "", "glbp 2 authentication md5 key-string ", "", ""},
		{"2-child-md5", "", " authentication md5 key-string ", "", ""},
		{"2-child-text", "", " authentication text ", "", ""},
		{"2-area", "", "area-password ", "", ""},
		{"2-domain", "", "domain-password ", "", ""},
		{"2-isis", "", " isis password ", "", ""},
		{"2-pap", "", "ppp pap sent-username u1 password 0 ", "", ""},
		{"2-url", "", " path scp://admin:", "", "@192.0.2.20/backups/"},
		{"2-wpa", "", " security wpa psk set-key ascii 0 ", "", ""},
		{"2-ftp", "", "ip ftp password 7 ", "", ""},
		{"2-http", "", "ip http client password 7 ", "", ""},
		{"2-l2tp", "", "l2tp tunnel password 7 ", "", ""},
		{"2-pac", "", " pac key 7 ", "", ""},
		{"2-virtual", "", "area 0 virtual-link 192.0.2.1 authentication-key ", "", ""},
		{"2-virtual-md5", "", "area 0 virtual-link 192.0.2.1 message-digest-key 1 md5 ", "", ""},
		{"2-ipv6-ospf", "", "ipv6 ospf authentication ipsec spi 500 sha1 ", "", ""},
		{"2-ospfv3", "", "ospfv3 authentication ipsec spi 501 sha1 ", "", ""},
		{"2-asa-ike", "", "ikev1 pre-shared-key ", "", ""},
		{"2-asa-snmp", "", "snmp-server host inside 192.0.2.42 community ", "", " version 2c"},
		{"2-asa-failover", "", "failover key ", "", ""},
		{"3-key", "fortinet", " set key ENC ", "", ""},
		{"3-secondary-secret", "fortinet", " set secondary-secret ENC ", "", ""},
		{"3-tertiary-secret", "fortinet", " set tertiary-secret ENC ", "", ""},
		{"3-secondary-key", "fortinet", " set secondary-key ENC ", "", ""},
		{"3-password2", "fortinet", " set password2 ENC ", "", ""},
		{"3-ddns-password", "fortinet", " set ddns-password ENC ", "", ""},
		{"3-ddns-key", "fortinet", " set ddns-key ENC ", "", ""},
		{"3-proxy-password", "fortinet", " set proxy-password ENC ", "", ""},
		{"3-secret-key", "fortinet", " set secret-key ENC ", "", ""},
		{"3-api-key", "fortinet", " set api-key ENC ", "", ""},
		{"3-auth-string", "fortinet", " set auth-string ENC ", "", ""},
		{"3-auth-password-l1", "fortinet", " set auth-password-l1 ENC ", "", ""},
		{"3-login-passwd", "fortinet", " set login-passwd ENC ", "", ""},
		{"3-md5-key", "fortinet", " set md5-key ENC ", "", ""},
		{"4-radius", "junos", "set access profile P1 radius-server 192.0.2.55 secret \"", "$9$", "\""},
		{"4-chap", "junos", "set access profile P1 client u4 chap-secret \"", "$9$", "\""},
		{"4-firewall", "junos", "set access profile P1 client u5 firewall-user password \"", "$9$", "\""},
		{"4-isis", "junos", "set protocols isis interface ge-0/0/2.0 level 2 hello-authentication-key \"", "$9$", "\""},
		{"4-remote", "junos", "set snmp v3 usm remote-engine 800005de0300 user u3 privacy-aes128 privacy-key \"", "$9$", "\""},
		{"4-local-engine", "junos", "set snmp v3 usm local-engine user u3 privacy-aes128 privacy-key \"", "", "\""},
		{"4-remote-clear", "junos", "set snmp v3 usm remote-engine 800005de0300 user u3 privacy-aes128 privacy-key \"", "", "\""},
		{"4-ppp-chap", "junos", "set interfaces pp0 unit 0 ppp-options chap default-chap-secret \"", "$9$", "\""},
		{"4-ppp-pap", "junos", "set interfaces pp0 unit 0 ppp-options pap local-password \"", "$9$", "\""},
		{"4-ipsec", "junos", "set security ipsec vpn V1 manual authentication algorithm hmac-sha1-96 key ascii-text \"", "$9$", "\""},
		{"4-hash-1", "junos", "set system login user u1 custom-token \"", "$1$", "\""},
		{"4-hash-5", "junos", "set system login user u1 custom-token \"", "$5$", "\""},
		{"4-hash-6", "junos", "set system login user u1 custom-token \"", "$6$", "\""},
		{"4-brace", "junos", "community ", "", ";"},
		{"5-vif", "edgeos", "set interfaces ethernet eth1 vif 201 pppoe 0 password ", "", ""},
		{"5-pppoe", "edgeos", "set interfaces pppoe pppoe0 authentication password ", "", ""},
		{"5-radius-single", "edgeos", "set system login radius-server 192.0.2.83 secret ", "", ""},
		{"5-radius-split", "edgeos", "set system login radius server 192.0.2.85 key ", "", ""},
		{"5-unms", "edgeos", "set service unms connection wss://uisp.example.com:443+", "", "+allowSelfSignedCertificate"},
		{"5-pptp", "edgeos", "set vpn pptp remote-access authentication local-users username u3 password ", "", ""},
		{"5-l2tp", "edgeos", "set vpn l2tp remote-access authentication radius-server 192.0.2.81 key ", "", ""},
		{"5-ospf", "edgeos", "set interfaces ethernet eth2 ip ospf authentication md5 key-id 1 md5-key ", "", ""},
		{"5-rip", "edgeos", "set interfaces ethernet eth3 ip rip authentication md5 1 password ", "", ""},
		{"5-vrrp", "edgeos", "set interfaces ethernet eth4 vrrp vrrp-group 1 authentication password ", "", ""},
		{"5-ha", "edgeos", "set high-availability vrrp group G1 authentication password ", "", ""},
		{"5-delete", "edgeos", "delete interfaces pppoe pppoe0 authentication password ", "", ""},
		{"6-wrapped", "generic", "add authentication-types=wpa2-psk mode=dynamic-keys name=prof1 \\\n    supplicant-identity=\"\" wpa2-pre-shared-key=", "", ""},
		{"6-authentication-key", "generic", "add authentication-key=", "", ""},
		{"6-auth-key", "generic", "add auth-key=", "", ""},
		{"6-static-key-0", "generic", "add static-key-0=", "", ""},
		{"6-management-protection-key", "generic", "add management-protection-key=", "", ""},
		{"6-event", "generic", "add name=demo on-event=\"/user add name=u1 password=", "", " group=read\""},
		{"6-event-last", "generic", "add on-event=\"/user set u1 password=", "", "\""},
		{"6-snmp-explicit", "generic", "/snmp community add name=", "", " addresses=192.0.2.0/24"},
		{"7-token", "panos", "set shared custom-field ", "-AQ==", ""},
		{"7-trap", "panos", "set shared log-settings snmptrap S1 version v2c server S2 community ", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			value := tt.valuePrefix + fixture
			line := tt.prefix + value + tt.suffix
			want := tt.prefix + testCredentialToken(value) + tt.suffix
			lines := strings.Split(line, "\n")
			for i := range lines {
				lines[i] = redactBlockLine(tt.parser, configBlock{}, lines[i])
			}
			if got := strings.Join(lines, "\n"); got != want {
				t.Errorf("got %q, want %q", got, want)
			}
		})
	}

	t.Run("2-snmp-bare-priv", func(t *testing.T) {
		const authValue = "0xAAAA"
		const privValue = "0xBBBB"
		const prefix = "snmp-server user admin network-admin auth md5 "
		const suffix = " localizedkey"
		line := prefix + authValue + " priv " + privValue + suffix
		want := prefix + testCredentialToken(authValue) + " priv " + testCredentialToken(privValue) + suffix
		if got := redactCredentialLine(line); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	})

	for _, tt := range []struct{ name, parser, line string }{
		{"8-config-key-without-value", "", "key config-key password-encrypt"},
		{"ntp-key-id", "", "ntp server 192.0.2.9 key 1"},
		{"ntp-trusted-key", "", "ntp trusted-key 1"},
		{"service-encryption", "", "service password-encryption"},
		{"minimum-length", "", "security passwords min-length 12"},
		{"hostname", "", "hostname password"},
		{"snmp-v3", "", "snmp-server host 192.0.2.7 version 3 priv demo"},
		{"fortinet-plain-attribute", "fortinet", "set api-key " + fixture},
		{"unscoped-enc", "generic", "set secondary-key ENC " + fixture},
		{"unscoped-hash", "generic", `set custom-token "$9$` + fixture + `"`},
		{"unscoped-pan-token", "generic", "set custom-token -AQ==" + fixture},
		{"edgeos-description", "edgeos", `set interfaces ethernet eth0 description "password ` + fixture + `"`},
		{"edgeos-hostname", "edgeos", "set system host-name password"},
		{"generic-description", "generic", "description password=" + fixture},
		{"routeros-comment", "generic", `add comment="example password=` + fixture + `"`},
		{"routeros-name", "generic", "set [ find default=yes ] name=" + fixture},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := redactBlockLine(tt.parser, configBlock{}, tt.line); got != tt.line {
				t.Errorf("got %q, want %q", got, tt.line)
			}
		})
	}
}

func TestPolicyRedactsSNMPHostVRFEvidence(t *testing.T) {
	const fixture = "example-snmp-value"
	const prefix = "snmp-server host 192.0.2.6 vrf Mgmt-intf version 2c "
	result, err := EvaluatePolicy(DesiredStatePolicy{
		Version:   "v1",
		Forbidden: PolicyFacts{ManagementServices: []string{"snmp"}},
	}, PolicyEvaluationInput{CurrentContent: prefix + fixture, Vendor: "cisco-ios"})
	if err != nil {
		t.Fatal(err)
	}
	findings := result.Current.Findings
	if len(findings) != 1 || strings.Join(findings[0].Evidence, "") != prefix+testCredentialToken(fixture) {
		t.Errorf("expected redacted SNMP evidence, got %+v", findings)
	}
}

func TestRedactTypedCredentialCommands(t *testing.T) {
	const fixture = "example-rotation-value"
	for _, tt := range []struct {
		name, parser, prefix, value, suffix string
	}{
		{"1-xr-secret-10", "cisco-ios", " secret 10 ", "$6$" + fixture, ""},
		{"1-xr-secret-5", "cisco-ios", " secret 5 ", "$1$" + fixture, ""},
		{"1-authentication-key-encrypted", "cisco-ios", "authentication-key encrypted ", fixture, ""},
		{"1-community-encrypted", "cisco-ios", "snmp-server community encrypted ", fixture, " RO"},
		{"1-community-clear", "cisco-ios", "snmp-server community clear ", fixture, " RO"},
		{"1-asa-failover-hex", "cisco-ios", "failover key hex ", fixture, ""},
		{"1-ikev2-hex", "cisco-ios", "ikev2 local-authentication pre-shared-key hex ", "0x" + fixture, ""},
		{"1-asa-host-community", "cisco-ios", "snmp-server host inside 192.0.2.1 community 0 ", fixture, ""},
		{"1-authentication-key-zero", "cisco-ios", "  authentication-key 0 ", fixture, ""},
		{"1-key-string-password", "cisco-ios", " key-string password ", "0822455D0A16", ""},
		{"1-snmp-user-qualifiers", "cisco-ios", "snmp-server user u1 network-admin auth md5 encrypted ", fixture, " localizedkey"},
		{"2-server-private", "cisco-ios", " server-private 192.0.2.1 key 7 ", fixture, ""},
		{"2-server-private-ports", "cisco-ios", " server-private 192.0.2.1 auth-port 1645 acct-port 1646 key 7 ", fixture, ""},
		{"3-ldp-neighbor", "cisco-ios", "mpls ldp neighbor 192.0.2.1 password 7 ", fixture, ""},
		{"3-ldp-fallback", "cisco-ios", "mpls ldp password fallback 7 ", fixture, ""},
		{"3-ldp-option", "cisco-ios", "mpls ldp password option 1 for ACL 7 ", fixture, ""},
		{"3-eigrp", "cisco-ios", "   authentication mode hmac-sha-256 7 ", fixture, ""},
		{"3-ospf-area", "cisco-ios", " area 0 authentication ipsec spi 256 sha1 ", fixture, ""},
		{"3-virtual-link", "cisco-ios", " area 1 virtual-link 192.0.2.1 hello-interval 5 authentication-key 7 ", fixture, ""},
		{"3-virtual-link-md5", "cisco-ios", " area 1 virtual-link 192.0.2.1 authentication message-digest message-digest-key 1 md5 ", fixture, ""},
		{"3-keyring-hostname", "cisco-ios", " pre-shared-key hostname peer.example.com key ", fixture, ""},
		{"3-bind", "cisco-ios", " bind authenticate root-dn CN=admin,DC=example,DC=com password 7 ", fixture, ""},
		{"3-vpn-group", "cisco-ios", " group G key 6 ", fixture, ""},
		{"3-aggressive-mode", "cisco-ios", " set aggressive-mode password ", fixture, ""},
		{"4-xr-ospf", "cisco-ios", " message-digest-key 1 md5 encrypted ", fixture, ""},
		{"4-xr-isis-lsp", "cisco-ios", " lsp-password hmac-md5 encrypted ", fixture, ""},
		{"4-xr-isis-hello", "cisco-ios", " hello-password hmac-md5 encrypted ", fixture, ""},
		{"4-xr-isis-text", "cisco-ios", " hello-password text ", fixture, ""},
		{"4-nxos-ldap", "cisco-ios", `ldap-server host 192.0.2.1 rootDN "cn=admin,dc=example,dc=com" password 7 `, fixture, " port 389"},
		{"5-vyos-snmp-trap", "edgeos", "set service snmp trap-target 192.0.2.1 community ", fixture, ""},
		{"5-vyos-snmp-auth", "edgeos", "set service snmp v3 user u1 auth encrypted-key ", "0x" + fixture, ""},
		{"5-vyos-snmp-privacy", "edgeos", "set service snmp v3 user u1 privacy plaintext-key ", fixture, ""},
		{"7-edgeos-user-named-secret", "edgeos", "set system login user secret authentication encrypted-password '", "$6$" + fixture, "'"},
		{"8-mikrotik-trap", "generic", "add trap-community=", fixture, " name=trap"},
		{"8-mikrotik-source", "generic", `add source="/user add name=u1 password=`, fixture, ` group=read"`},
		{"8-mikrotik-up-script", "generic", `add up-script="/user add name=u1 password=`, fixture, ` group=read"`},
		{"8-mikrotik-down-script", "generic", `add down-script="/user add name=u1 password=`, fixture, ` group=read"`},
		{"8-mikrotik-on-up", "generic", `add on-up="/user add name=u1 password=`, fixture, ` group=read"`},
		{"8-mikrotik-on-down", "generic", `add on-down="/user add name=u1 password=`, fixture, ` group=read"`},
		{"numeric-community-ios", "cisco-ios", "snmp-server community ", "12", " RO"},
		{"numeric-community-nxos", "cisco-ios", "snmp-server community ", "42", " group network-operator"},
		{"numeric-community-junos", "junos", "set snmp community ", "12", " authorization read-only"},
		{"numeric-community-edgeos", "edgeos", "set service snmp community ", "42", " authorization ro"},
		{"numeric-community-bare", "cisco-ios", "snmp-server community ", "12", ""},
		{"asa-community-type", "cisco-ios", "snmp-server community 8 ", fixture, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			line := tt.prefix + tt.value + tt.suffix
			want := tt.prefix + testCredentialToken(tt.value) + tt.suffix
			if got := redactBlockLine(tt.parser, configBlock{}, line); got != want {
				t.Errorf("got %q, want %q", got, want)
			}
		})
	}

	for _, protocol := range []string{"ospfv3", "ipv6 ospf"} {
		t.Run("3-encryption-"+protocol, func(t *testing.T) {
			const other = "example-integrity-value"
			prefix := " " + protocol + " encryption ipsec spi 256 esp aes-cbc 128 "
			line := prefix + fixture + " sha1 " + other
			want := prefix + testCredentialToken(fixture) + " sha1 " + testCredentialToken(other)
			if got := redactCredentialLine(line); got != want {
				t.Errorf("got %q, want %q", got, want)
			}
		})
	}

	for _, tt := range []struct{ parser, line string }{
		{"edgeos", "set firewall name password rule 10 action accept"},
		{"edgeos", "set service dhcp-server shared-network-name LAN subnet 192.0.2.0/24 static-mapping secret ip-address 192.0.2.10"},
		{"edgeos", "set system host-name password"},
		{"cisco-ios", "snmp-server host 192.0.2.1 filter-vrf v1"},
		{"cisco-ios", "snmp-server host 192.0.2.1 source-interface mgmt0"},
		{"cisco-ios", "username admin password 7"},
		{"cisco-ios", " password encrypted"},
		{"cisco-ios", " password clear"},
		{"cisco-ios", "key chain"},
		{"cisco-ios", "key 10"},
		{"cisco-ios", "standby 1 authentication md5 key-chain K"},
		{"cisco-ios", "isis authentication key-chain K"},
		{"cisco-ios", "mka pre-shared-key key-chain K"},
		{"cisco-ios", "tunnel key 100"},
		{"cisco-ios", "ip access-list extended password"},
		{"cisco-ios", "route-map secret permit 10"},
	} {
		t.Run(tt.line, func(t *testing.T) {
			if got := redactBlockLine(tt.parser, configBlock{}, tt.line); got != tt.line {
				t.Errorf("got %q, want %q", got, tt.line)
			}
		})
	}
}

func TestPolicyRedactsDetectedCredentialSyntax(t *testing.T) {
	const fixture = "example-policy-value"
	for _, tt := range []struct {
		name, vendor, before, value, after string
		service                            string
	}{
		{"3-eigrp", "cisco-ios", "authentication mode hmac-sha-256 7 ", fixture, "", ""},
		{"6-junos-isis", "junos", `set protocols isis interface ge-0/0/0.0 level 2 hello-authentication-key "`, "$9$" + fixture, `"`, ""},
		{"6-junos-community", "junos", `set snmp v3 snmp-community idx security-name sn community-name "`, "$9$" + fixture, `"`, "snmp"},
		{"6-junos-radius", "junos", `set access profile p radius-server 192.0.2.1 secret "`, "$9$" + fixture, `"`, ""},
		{"6-panos-trap", "panos", "set shared log-settings snmptrap p version v2c server s community ", fixture, "", "snmp"},
		{"6-fortios-enc", "fortios", "set ddns-key ENC ", fixture, "", ""},
		{"6-edgeos-path", "edgeos", "set interfaces ethernet eth0 ip ospf authentication md5 key-id 1 md5-key ", fixture, "", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			line := tt.before + tt.value + tt.after
			want := tt.before + testCredentialToken(tt.value) + tt.after
			policy := DesiredStatePolicy{Version: "v1"}
			switch {
			case tt.service != "":
				policy.Forbidden.ManagementServices = []string{tt.service}
			case tt.vendor == "fortios":
				// A required statement is cited in the finding for an empty snapshot.
				policy.Required.AAA = []string{line}
			default:
				policy.Forbidden.AAA = []string{line}
			}
			input := PolicyEvaluationInput{CurrentContent: line, Vendor: tt.vendor}
			result, err := EvaluatePolicy(policy, input)
			if err != nil {
				t.Fatal(err)
			}

			findings := result.Current.Findings
			if tt.vendor == "fortios" {
				findings = result.Predecessor.Findings
				want = "required aaa " + strings.ReplaceAll(strings.ToLower(line), tt.value, testCredentialToken(tt.value)) + " is absent"
			}
			if len(findings) != 1 || strings.Join(findings[0].Evidence, "") != want {
				t.Fatalf("evidence = %+v, want %q", findings, want)
			}
			encoded, err := json.Marshal(result)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(strings.ToLower(string(encoded)), fixture) {
				t.Errorf("policy results leaked %q: %s", fixture, encoded)
			}
		})
	}
}
