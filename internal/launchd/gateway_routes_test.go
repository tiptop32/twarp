package launchd

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/tiptop32/twarp/internal/sysexec"
)

func TestGatewayRouteSnapshot(t *testing.T) {
	const base = `Routing tables
Internet:
Destination Gateway Flags Netif Expire
default link#1 UGSc en0
0/1 link#2 UGSc utun2
128/1 link#2 UGSc utun2
192.0.2.4 link#2 UHLWI en0
192.0.2/24 link#2 UCSI utun2
Internet6:
default link#1 UGSc en0
fe80::%en0/64 link#1 Uc en0
`
	const active = `172.20/30 link#4 UGSc utun4
100.127/16 link#4 UGSc utun4
192.0.2/24 link#4 UGSc utun4
Internet6:
fdfe:dcba:9877::1 link#4 UHL lo0
fdfe:dcba:9877:1::/64 link#4 UGSc utun4
`
	const tun = "utun4: flags=8051\n inet 172.20.0.1 --> 172.20.0.1 netmask 0xfffffffc\n inet6 fdfe:dcba:9877::1 prefixlen 126\n"
	for _, tt := range []struct {
		name, extra, want string
		live              bool
	}{
		{"foreign split default", "", "", false},
		{"repeat", active, "", true},
		{"excluded SOCKS", "192.0.2.7 link#2 UH utun2\n" + active, "", true},
		{"equal", "192.0.2/24 link#2 UGSc utun2\n", "192.0.2.0/24 on utun2", false},
		{"partial", "192.0.2.7 link#2 UH utun2\n" + active, "192.0.2.7/32 on utun2", true},
		{"lost half", strings.Replace(active, "192.0.2/24", "192.0.2/25", 1), "192.0.2.128 via utun2", true},
		{"foreign fakeip", "Internet6:\nfdfe:dcba:9877:1::/64 link#2 Uc utun2\n", "on utun2", false},
		{"loop", "198.51.100.1 link#4 UH utun4\n" + active, "loops", true},
		{"partial snapshot", "malformed\n", "incomplete", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			interfaces := "en0: flags=1\n inet 198.51.100.2\n"
			if tt.live {
				interfaces += tun
			}
			r := &sysexec.Fake{Expect: []sysexec.ExpectedCall{
				{Call: sysexec.Call{Name: "netstat", Args: []string{"-rn"}}, Response: sysexec.Response{Output: []byte(strings.Replace(base, "Internet6:", tt.extra+"Internet6:", 1))}},
				{Call: sysexec.Call{Name: "ifconfig", Args: []string{"-a"}}, Response: sysexec.Response{Output: []byte(interfaces)}},
			}}
			spec := GatewayRoutes{Socks: netip.MustParseAddr("198.51.100.1"), Prefixes: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, Installed: tt.live, Running: tt.live, RequireActive: tt.live}
			if tt.name == "excluded SOCKS" {
				spec.Socks = netip.MustParseAddr("192.0.2.7")
			}
			if tt.name == "equal" {
				spec.Prefixes = []netip.Prefix{netip.MustParsePrefix("192.0.2.128/25"), netip.MustParsePrefix("192.0.2.0/25")}
			}
			iface, err := CheckGatewayRoutes(t.Context(), r, spec)
			if tt.want != "" {
				if err == nil || !strings.Contains(err.Error(), tt.want) {
					t.Fatalf("want %s, got %v", tt.want, err)
				}
				return
			}
			if err != nil || (iface == "utun4") != tt.live {
				t.Fatalf("interface %q: %v", iface, err)
			}
		})
	}
	denied := errors.New("denied")
	runner := &sysexec.Fake{Expect: []sysexec.ExpectedCall{{Call: sysexec.Call{Name: "netstat", Args: []string{"-rn"}}, Response: sysexec.Response{Err: denied}}}}
	if _, err := CheckGatewayRoutes(t.Context(), runner, GatewayRoutes{Socks: netip.MustParseAddr("198.51.100.1")}); !errors.Is(err, denied) {
		t.Fatalf("unavailable routes: %v", err)
	}
}
