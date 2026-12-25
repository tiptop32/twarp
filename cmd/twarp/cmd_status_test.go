package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/tiptop32/twarp/internal/config"
	"github.com/tiptop32/twarp/internal/ipc"
	"github.com/tiptop32/twarp/internal/launchd"
	"github.com/tiptop32/twarp/internal/socksprobe"
	"github.com/tiptop32/twarp/internal/sysexec"
)

type statusFS struct {
	*cliFakeFS
	out string
}

func (fs statusFS) ReadFile(path string) ([]byte, error) {
	if path == launchd.SingBoxPlistPath {
		return launchd.SingBoxPlist(config.Paths{Out: fs.out, SingBox: "/test/sing-box"})
	}
	return fs.cliFakeFS.ReadFile(path)
}

func TestStatusDetectsInstalledSelectiveModeWithFullYAML(t *testing.T) {
	fixture := newStatusFixture(t, http.StatusOK)
	fixture.deps.FS = statusFS{&cliFakeFS{stats: map[string]error{launchd.GeoPlistPath: os.ErrNotExist}}, fixture.out}
	fixture.runner.Expect = []sysexec.ExpectedCall{{Call: printCall, Response: sysexec.Response{Output: []byte("state = running\n")}}}
	out, _, code := runCLIForTest([]string{"status"}, fixture.deps)
	if code != 1 || !strings.Contains(out, "mode differs") || !strings.Contains(out, "OK   service:") {
		t.Fatalf("status: %d %s", code, out)
	}
}

func TestStatusForeignHostRouteWithWorkingDNS(t *testing.T) {
	fixture := newStatusFixture(t, http.StatusOK)
	path := filepath.Join(fixture.home, "twarp.yaml")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(data, []byte("gateway_only: true\nvpn:\n  enabled: false\n")...), 0600); err != nil {
		t.Fatal(err)
	}
	fixture.deps.FS = statusFS{&cliFakeFS{stats: map[string]error{launchd.GeoPlistPath: os.ErrNotExist}}, fixture.out}
	fixture.runner.Expect = []sysexec.ExpectedCall{
		{Call: printCall, Response: sysexec.Response{Output: []byte("state = running\n")}},
		{Call: sysexec.Call{Name: "netstat", Args: []string{"-rn"}}, Response: sysexec.Response{Output: []byte("Internet:\ndefault link#1 UGSc en0\n172.20/30 link#9 UGSc utun9\n100.127/16 link#9 UGSc utun9\n100.64.10/24 link#9 UGSc utun9\n100.64.10.7 link#4 UH utun4\nInternet6:\nfdfe:dcba:9877:1::/64 link#9 UGSc utun9\n")}},
		{Call: sysexec.Call{Name: "ifconfig", Args: []string{"-a"}}, Response: sysexec.Response{Output: []byte("utun9: flags=8051\n inet 172.20.0.1\n inet6 fdfe:dcba:9877::1 prefixlen 126\n")}},
		{Call: sysexec.Call{Name: "scutil", Args: []string{"--dns"}}, Response: sysexec.Response{Output: []byte("DNS configuration\nresolver #1\n domain : intra.example\n nameserver[0] : 172.20.0.2\n")}},
	}
	calls := slices.Clone(fixture.runner.Expect)
	out, _, code := runCLIForTest([]string{"status"}, fixture.deps)
	if code != 1 || !strings.Contains(out, "100.64.10.7/32 on utun4") || !strings.Contains(out, "OK   gateway DNS:") {
		t.Fatalf("status %d: %s", code, out)
	}
	if err := os.Remove(filepath.Join(fixture.home, "gateway-ips.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(fixture.out, "rules"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fixture.out, "rules", "gateway-ip.json"), []byte(`{"version":2,"rules":[{"ip_cidr":["100.64.10.0/24"]}]}`), 0644); err != nil {
		t.Fatal(err)
	}
	fixture.deps.Runner = &sysexec.Fake{Expect: calls}
	out, _, code = runCLIForTest([]string{"status"}, fixture.deps)
	if code != 1 || !strings.Contains(out, "saved gateway CIDRs differ") {
		t.Fatalf("unapplied removal: %d %s", code, out)
	}
}

func TestRunStatusReportsAllChecksOK(t *testing.T) {
	for _, euid := range []int{501, 0} {
		t.Run(map[int]string{501: "user", 0: "root"}[euid], func(t *testing.T) {
			fixture := newStatusFixture(t, http.StatusOK)
			if euid == 0 {
				system := fixture.deps.Sys.(cliTestSys)
				system.euid = 0
				system.env["SUDO_USER"] = "alice"
				fixture.deps.Sys = system
			}
			stdout, stderr, code := runCLIForTest([]string{"status"}, fixture.deps)

			if code != 0 || stderr != "" {
				t.Fatalf("status = (%d, %q, %q), want success", code, stdout, stderr)
			}
			for _, want := range []string{
				"OK   sing-box: sing-box 1.14.2",
				"OK   gateway: 192.0.2.10:1080 is reachable",
				"OK   tunnel: utun9 172.19.0.1 holds the default route",
				"OK   gateway CIDRs: 1 CIDRs",
				"OK   geo: geoip-ru.srs is 1 days old",
				"OK   geo: geosite-category-ru.srs is 1 days old",
			} {
				if !strings.Contains(stdout, want) {
					t.Errorf("stdout = %q, want %q", stdout, want)
				}
			}
			if err := fixture.runner.Verify(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestRunStatusReportsSingBoxFailuresAndSecretMismatch(t *testing.T) {
	t.Run("not running", func(t *testing.T) {
		fixture := newStatusFixture(t, http.StatusOK)
		fixture.server.Close()
		stdout, _, code := runCLIForTest([]string{"status"}, fixture.deps)
		if code != 1 || !strings.Contains(stdout, "FAIL sing-box: not reachable at ") || !strings.Contains(stdout, "sudo twarp install") {
			t.Fatalf("status = (%d, %q), want sing-box failure", code, stdout)
		}
	})

	t.Run("secret mismatch", func(t *testing.T) {
		fixture := newStatusFixture(t, http.StatusUnauthorized)
		stdout, _, code := runCLIForTest([]string{"status"}, fixture.deps)
		if code != 0 || !strings.Contains(stdout, "WARN sing-box: running, but clash secret mismatch") {
			t.Fatalf("status = (%d, %q), want warning without failure", code, stdout)
		}
	})
}

func TestRunStatusReportsUnavailableGateway(t *testing.T) {
	fixture := newStatusFixture(t, http.StatusOK)
	fixture.deps.Dial = func(context.Context, string, string) (net.Conn, error) {
		return nil, fmt.Errorf("connection refused")
	}
	stdout, _, code := runCLIForTest([]string{"status"}, fixture.deps)
	if code != 1 || !strings.Contains(stdout, "FAIL gateway: 192.0.2.10:1080 is not reachable: connection refused") {
		t.Fatalf("status = (%d, %q), want gateway failure", code, stdout)
	}
}

func TestRunStatusReportsForeignTunnel(t *testing.T) {
	fixture := newStatusFixture(t, http.StatusOK)
	fixture.runner = &sysexec.Fake{Expect: []sysexec.ExpectedCall{
		{Call: sysexec.Call{Name: "route", Args: []string{"-n", "get", "1.1.1.1"}}, Response: sysexec.Response{Output: statusFixtureData(t, "route-utun-outline.txt")}},
		{Call: sysexec.Call{Name: "ifconfig", Args: []string{"utun7"}}, Response: sysexec.Response{Output: statusFixtureData(t, "ifconfig-utun-outline.txt")}},
	}}
	fixture.deps.Runner = fixture.runner
	stdout, _, code := runCLIForTest([]string{"status"}, fixture.deps)
	if code != 1 || !strings.Contains(stdout, "FAIL tunnel: utun7 10.8.0.2: another VPN") {
		t.Fatalf("status = (%d, %q), want foreign tunnel failure", code, stdout)
	}
	if err := fixture.runner.Verify(); err != nil {
		t.Fatal(err)
	}
}

func TestRunStatusWarnsWhenTunnelIsInactive(t *testing.T) {
	fixture := newStatusFixture(t, http.StatusOK)
	fixture.runner = &sysexec.Fake{Expect: []sysexec.ExpectedCall{
		{Call: sysexec.Call{Name: "route", Args: []string{"-n", "get", "1.1.1.1"}}, Response: sysexec.Response{Output: statusFixtureData(t, "route-en0.txt")}},
	}}
	fixture.deps.Runner = fixture.runner
	stdout, _, code := runCLIForTest([]string{"status"}, fixture.deps)
	if code != 0 || !strings.Contains(stdout, "WARN tunnel: default route via en0: twarp tunnel is not active") {
		t.Fatalf("status = (%d, %q), want inactive tunnel warning", code, stdout)
	}
	if err := fixture.runner.Verify(); err != nil {
		t.Fatal(err)
	}
}

func TestRunStatusReportsStaleOwnTunnel(t *testing.T) {
	for name, printResponse := range map[string]sysexec.Response{
		"service absent": {Err: errors.New("Could not find specified service")},
		"service stopped": {
			Output: []byte("dev.twarp.singbox => {\n\tstate = not running\n}\n"),
		},
	} {
		t.Run(name, func(t *testing.T) {
			fixture := newStatusFixture(t, http.StatusOK)
			fixture.runner = &sysexec.Fake{Expect: []sysexec.ExpectedCall{
				{Call: routeCall, Response: sysexec.Response{Output: statusFixtureData(t, "route-utun-own.txt")}},
				{Call: sysexec.Call{Name: "ifconfig", Args: []string{"utun9"}}, Response: sysexec.Response{Output: statusFixtureData(t, "ifconfig-utun-own.txt")}},
				{Call: printCall, Response: printResponse},
			}}
			fixture.deps.Runner = fixture.runner
			stdout, _, code := runCLIForTest([]string{"status"}, fixture.deps)
			if code != 1 || !strings.Contains(stdout, "FAIL tunnel: stale route: utun9 172.19.0.1 holds the default route, but the sing-box service is not running; run: twarp up") {
				t.Fatalf("status = (%d, %q), want stale own utun failure", code, stdout)
			}
			if err := fixture.runner.Verify(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// An unrecognized launchctl print failure must surface as an inspection
// failure, not as a stale-route verdict: the tunnel state is unknown.
func TestRunStatusFailsOnUnexpectedPrintError(t *testing.T) {
	fixture := newStatusFixture(t, http.StatusOK)
	fixture.runner = &sysexec.Fake{Expect: []sysexec.ExpectedCall{
		{Call: routeCall, Response: sysexec.Response{Output: statusFixtureData(t, "route-utun-own.txt")}},
		{Call: sysexec.Call{Name: "ifconfig", Args: []string{"utun9"}}, Response: sysexec.Response{Output: statusFixtureData(t, "ifconfig-utun-own.txt")}},
		{Call: printCall, Response: sysexec.Response{Err: errors.New("launchctl print: connect failed: Broken pipe")}},
	}}
	fixture.deps.Runner = fixture.runner
	stdout, _, code := runCLIForTest([]string{"status"}, fixture.deps)
	if code != 1 || !strings.Contains(stdout, "FAIL tunnel: inspect sing-box service") {
		t.Fatalf("status = (%d, %q), want tunnel inspection failure", code, stdout)
	}
	for _, unwanted := range []string{"stale route", "twarp up"} {
		if strings.Contains(stdout, unwanted) {
			t.Errorf("stdout = %q, want no %q", stdout, unwanted)
		}
	}
	if err := fixture.runner.Verify(); err != nil {
		t.Fatal(err)
	}
}

func TestRunStatusWarnsWhenGatewayCIDRsAreEmpty(t *testing.T) {
	fixture := newStatusFixture(t, http.StatusOK)
	if err := os.Remove(filepath.Join(fixture.home, "gateway-ips.json")); err != nil {
		t.Fatal(err)
	}
	stdout, _, code := runCLIForTest([]string{"status"}, fixture.deps)
	if code != 0 || !strings.Contains(stdout, "WARN gateway CIDRs: 0 CIDRs") {
		t.Fatalf("status = (%d, %q), want empty CIDR warning", code, stdout)
	}
}

func TestRunStatusWarnsAboutStaleGeo(t *testing.T) {
	fixture := newStatusFixture(t, http.StatusOK)
	now := fixture.deps.Now()
	path := filepath.Join(fixture.out, "geo", "geoip-ru.srs")
	if err := os.Chtimes(path, now.Add(-9*24*time.Hour), now.Add(-9*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	stdout, _, code := runCLIForTest([]string{"status"}, fixture.deps)
	if code != 0 || !strings.Contains(stdout, "WARN geo: geoip-ru.srs is 9 days old: twarp geo update") {
		t.Fatalf("status = (%d, %q), want stale geo warning", code, stdout)
	}
}

func TestRunStatusFailsWhenGeoFileIsMissing(t *testing.T) {
	fixture := newStatusFixture(t, http.StatusOK)
	if err := os.Remove(filepath.Join(fixture.out, "geo", "geoip-ru.srs")); err != nil {
		t.Fatal(err)
	}
	stdout, _, code := runCLIForTest([]string{"status"}, fixture.deps)
	if code != 1 || !strings.Contains(stdout, "FAIL geo: geoip-ru.srs is missing: twarp geo update") {
		t.Fatalf("status = (%d, %q), want missing geo failure", code, stdout)
	}
}

func TestRunStatusNetComparesEgressWithVPNServer(t *testing.T) {
	for _, test := range []struct {
		name     string
		serverIP string
		want     string
	}{
		{name: "same", serverIP: "203.0.113.9", want: "OK   egress: egress IP matches primary vpn server: 203.0.113.9"},
		{name: "different", serverIP: "198.51.100.7", want: "WARN egress: egress 203.0.113.9 differs from primary vpn server 198.51.100.7 (the probe may use another route)"},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newStatusFixture(t, http.StatusOK)
			fixture.deps.LookupIP = func(context.Context, string, string) ([]net.IP, error) {
				return []net.IP{net.ParseIP(test.serverIP)}, nil
			}
			stdout, _, code := runCLIForTest([]string{"status", "--net"}, fixture.deps)
			if code != 0 || !strings.Contains(stdout, test.want) {
				t.Fatalf("status --net = (%d, %q), want %q", code, stdout, test.want)
			}
		})
	}
}

func TestRunStatusNetSeparatesDNSFailureFromSOCKSSuccess(t *testing.T) {
	fixture := newStatusFixture(t, http.StatusOK)
	fixture.deps.LookupIP = func(context.Context, string, string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("203.0.113.9")}, nil
	}
	server := socksprobe.FakeServer{DNSReply: func(msg *dnsmessage.Message) {
		msg.RCode = dnsmessage.RCodeRefused
		want := dnsmessage.Question{Name: dnsmessage.MustNewName("intra.example."), Type: dnsmessage.TypeSOA, Class: dnsmessage.ClassINET}
		if len(msg.Questions) == 1 && msg.Questions[0] == want {
			msg.RCode = dnsmessage.RCodeServerFailure
		}
	}}
	fixture.deps.Dial = func(context.Context, string, string) (net.Conn, error) {
		return server.Dial(), nil
	}
	out, _, code := runCLIForTest([]string{"status", "--net"}, fixture.deps)
	if code != 1 || !strings.Contains(out, "OK   gateway:") || !strings.Contains(out, "FAIL DNS over SOCKS: 100.64.0.53:53: DNS server returned SERVFAIL") {
		t.Fatalf("status --net = (%d, %q), want successful CONNECT but failed DNS", code, out)
	}
}

func TestRunStatusMissingConfigDoesNotCreateHome(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "absent-home")
	stdout, stderr, code := runCLIForTest([]string{"status"}, cliDeps{Sys: cliTestSys{
		euid: 501,
		env:  map[string]string{"TWARP_HOME": home, "TWARP_OUT": filepath.Join(base, "out"), "TWARP_SINGBOX": "/test/sing-box"},
	}})
	if code != 1 || stderr != "" || stdout != "FAIL config: create ~/.config/twarp/twarp.yaml (see README)\n" {
		t.Fatalf("status = (%d, %q, %q), want missing config failure", code, stdout, stderr)
	}
	if _, err := os.Stat(home); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("status created home %q: %v", home, err)
	}
}

type statusFixture struct {
	deps   cliDeps
	runner *sysexec.Fake
	server *httptest.Server
	home   string
	out    string
}

func newStatusFixture(t *testing.T, clashStatus int) statusFixture {
	t.Helper()
	now := time.Date(2026, 10, 3, 12, 0, 0, 0, time.UTC)
	clash := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ip":
			_, _ = fmt.Fprint(w, "203.0.113.9\n")
		case "/version":
		default:
			http.NotFound(w, r)
			return
		}
		if r.URL.Path != "/version" {
			return
		}
		if clashStatus != http.StatusOK {
			w.WriteHeader(clashStatus)
			return
		}
		_, _ = fmt.Fprint(w, `{"version":"1.14.2"}`)
	}))
	t.Cleanup(clash.Close)
	target, err := url.Parse(clash.URL)
	if err != nil {
		t.Fatal(err)
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	client := &http.Client{Transport: statusRoundTripper(func(request *http.Request) (*http.Response, error) {
		if request.URL.Host == "ifconfig.me" {
			request = request.Clone(request.Context())
			copyURL := *request.URL
			copyURL.Scheme = target.Scheme
			copyURL.Host = target.Host
			request.URL = &copyURL
		}
		return transport.RoundTrip(request)
	})}

	base := t.TempDir()
	home := filepath.Join(base, "home")
	out := filepath.Join(base, "out")
	geoDir := filepath.Join(out, "geo")
	if err := os.MkdirAll(geoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	configText := fmt.Sprintf("gateway:\n  socks: 192.0.2.10:1080\n  domains: [intra.example]\n  dns: 100.64.0.53\n  allowed_ranges: [100.64.0.0/10]\nclash_api: %s\n", clash.Listener.Addr())
	if err := os.WriteFile(filepath.Join(home, "twarp.yaml"), []byte(configText), 0o600); err != nil {
		t.Fatal(err)
	}
	vpnURI, _, _ := syntheticVPNURI(t)
	if err := config.SaveSecrets(filepath.Join(home, "secrets.yaml"), config.Secrets{VPNURI: vpnURI, ClashSecret: "test-secret"}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "gateway-ips.json"), []byte(`{"version":1,"cidrs":[{"cidr":"100.64.10.0/24","comment":"test","added_by":"cli","added_at":"2026-10-03T00:00:00Z"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"geoip-ru.srs", "geosite-category-ru.srs"} {
		path := filepath.Join(geoDir, name)
		if err := os.WriteFile(path, []byte("SRS"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, now.Add(-24*time.Hour), now.Add(-24*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	runner := &sysexec.Fake{Expect: []sysexec.ExpectedCall{
		{Call: sysexec.Call{Name: "route", Args: []string{"-n", "get", "1.1.1.1"}}, Response: sysexec.Response{Output: statusFixtureData(t, "route-utun-own.txt")}},
		{Call: sysexec.Call{Name: "ifconfig", Args: []string{"utun9"}}, Response: sysexec.Response{Output: statusFixtureData(t, "ifconfig-utun-own.txt")}},
		{Call: printCall, Response: sysexec.Response{Output: []byte("state = running\n")}},
	}}
	return statusFixture{
		deps: cliDeps{
			Sys:        cliTestSys{euid: 501, env: map[string]string{"TWARP_HOME": home, "TWARP_OUT": out, "TWARP_SINGBOX": "/test/sing-box"}},
			Runner:     runner,
			HTTPClient: client,
			Now:        func() time.Time { return now },
			Dial: func(context.Context, string, string) (net.Conn, error) {
				return socksprobe.FakeServer{}.Dial(), nil
			},
		},
		runner: runner,
		server: clash,
		home:   home,
		out:    out,
	}
}

type statusRoundTripper func(*http.Request) (*http.Response, error)

func (roundTrip statusRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	return roundTrip(request)
}

func statusFixtureData(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "internal", "launchd", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// status is the command people run when setup is incomplete, so a missing
// secrets.yaml must be reported without hiding the remaining checks.
func TestRunStatusMissingSecretsKeepsOtherChecks(t *testing.T) {
	fixture := newStatusFixture(t, http.StatusUnauthorized)
	if err := os.Remove(filepath.Join(fixture.home, "secrets.yaml")); err != nil {
		t.Fatal(err)
	}

	stdout, _, code := runCLIForTest([]string{"status"}, fixture.deps)
	if code != 1 {
		t.Fatalf("status exit = %d, want 1 for missing secrets", code)
	}
	for _, want := range []string{
		"FAIL secrets: run twarp import < key.txt",
		"WARN sing-box: running, but clash secret mismatch",
		"OK   gateway: 192.0.2.10:1080 is reachable",
		"OK   tunnel: utun9 172.19.0.1 holds the default route",
		"OK   geo: geoip-ru.srs is 1 days old",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout = %q, want %q", stdout, want)
		}
	}
}

// A port that accepts and closes is not a SOCKS gateway: the probe must not
// report it as reachable.
func TestRunStatusRejectsNonSOCKSGateway(t *testing.T) {
	fixture := newStatusFixture(t, http.StatusOK)
	fixture.deps.Dial = func(context.Context, string, string) (net.Conn, error) {
		server, client := net.Pipe()
		_ = server.Close()
		return client, nil
	}
	stdout, _, code := runCLIForTest([]string{"status"}, fixture.deps)
	if code != 1 || !strings.Contains(stdout, "FAIL gateway: 192.0.2.10:1080: not a SOCKS5 server") {
		t.Fatalf("status = (%d, %q), want SOCKS failure", code, stdout)
	}
}

// The 2026-10-16 case end to end: the daemon reports the address sing-box
// runs on, and status must not call a stale twarp.yaml OK.
func TestRunStatusUsesTheDaemonsLiveAddress(t *testing.T) {
	fixture := newStatusFixture(t, http.StatusOK)
	var dialed string
	fixture.deps.Dial = func(_ context.Context, _, address string) (net.Conn, error) {
		dialed = address
		return socksprobe.FakeServer{}.Dial(), nil
	}
	daemon := &fakeDaemon{live: &ipc.LiveStatus{GatewayConfigured: "192.0.2.10:1080", GatewayLive: "192.0.2.105:1080", Stale: true}}
	fixture.deps.IPC = daemon.call
	stdout, _, code := runCLIForTest([]string{"status"}, fixture.deps)
	if code != 0 {
		t.Fatalf("status exit = %d, want warnings only\n%s", code, stdout)
	}
	for _, want := range []string{
		"WARN gateway: sing-box runs on 192.0.2.105:1080, but twarp.yaml has 192.0.2.10:1080; run: twarp apply",
		"WARN config: twarp.yaml or secrets.yaml changed after the last apply; run: twarp apply",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout = %q, want %q", stdout, want)
		}
	}
	if strings.Contains(stdout, "OK   gateway:") || dialed != "192.0.2.105:1080" || daemon.ops() != "status" {
		t.Fatalf("status must probe the live address and not report OK; dialed %q, ops %q\n%s", dialed, daemon.ops(), stdout)
	}
}
