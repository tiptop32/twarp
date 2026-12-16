package launchd

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/tiptop32/twarp/internal/render"
	"github.com/tiptop32/twarp/internal/sysexec"
)

// GatewayRoutes describes the candidate routes, or the expected live routes
// when RequireActive is set. Installed refers to the selective mode only.
type GatewayRoutes struct {
	Prefixes                          []netip.Prefix
	Socks                             netip.Addr
	Installed, Running, RequireActive bool
}

type networkRoute struct {
	netip.Prefix
	iface string
}

var (
	tun4     = netip.MustParsePrefix(render.GatewayOnlyTUNAddress)
	tun6     = netip.MustParsePrefix(render.GatewayOnlyTUNIPv6)
	reserved = [...]netip.Prefix{tun4.Masked(), tun6.Masked(), netip.MustParsePrefix(render.GatewayFakeIPv4), netip.MustParsePrefix(render.GatewayFakeIPv6)}
)

// CheckGatewayRoutes checks an unscoped macOS snapshot without changing routes.
func CheckGatewayRoutes(ctx context.Context, runner sysexec.Runner, spec GatewayRoutes) (string, error) {
	if runner == nil || !spec.Socks.IsValid() {
		return "", errors.New("cannot verify gateway routes: missing runner or SOCKS address")
	}
	for _, network := range reserved {
		if network.Contains(spec.Socks) {
			return "", fmt.Errorf("gateway SOCKS is inside reserved network %s", network)
		}
		for _, p := range spec.Prefixes {
			if p.Overlaps(network) {
				return "", fmt.Errorf("gateway %s overlaps reserved network %s", p, network)
			}
		}
	}
	data, err := runner.Run(ctx, "netstat", "-rn")
	if err != nil {
		return "", fmt.Errorf("inspect gateway routes: %w", err)
	}
	routes, err := parseRoutes(string(data))
	if err != nil {
		return "", err
	}
	data, err = runner.Run(ctx, "ifconfig", "-a")
	if err != nil {
		return "", fmt.Errorf("inspect gateway interfaces: %w", err)
	}
	local, err := interfaceAddresses(string(data))
	if err != nil {
		return "", err
	}
	var own string
	if spec.Installed && spec.Running {
		for _, r := range local {
			if r.Addr() != tun4.Addr() || !strings.HasPrefix(r.iface, "utun") {
				continue
			}
			for _, v6 := range local {
				if v6.iface == r.iface && v6.Addr() == tun6.Addr() {
					if own != "" && own != r.iface {
						return "", errors.New("ambiguous gateway TUN ownership")
					}
					own = r.iface
				}
			}
		}
	}
	for _, r := range local {
		if r.iface != own {
			routes = append(routes, r)
		}
	}
	// An IPv6 address assigned to a utun also has a local host route on lo0.
	if own != "" {
		for i, r := range routes {
			if r.iface == "lo0" && r.IsSingleIP() && (r.Addr() == tun6.Addr() || r.Addr() == tun4.Addr()) {
				routes[i].iface = own
			}
		}
	}
	via, ok := bestRoute(routes, spec.Socks)
	if !ok {
		return own, fmt.Errorf("no route to gateway SOCKS %s", spec.Socks)
	}
	if via.iface == own {
		return own, fmt.Errorf("gateway SOCKS %s loops through %s", spec.Socks, own)
	}
	for _, group := range [][]netip.Prefix{reserved[:2], effectivePrefixes(spec.Prefixes, spec.Socks)} {
		for _, p := range group {
			for _, r := range routes {
				if r.iface == own || r.Bits() < p.Bits() || !p.Contains(r.Addr()) {
					continue
				}
				if r.IsSingleIP() && r.Addr() == spec.Socks && p != r.Prefix {
					continue
				}
				return own, fmt.Errorf("gateway route conflict: %s on %s overlaps %s", r.Prefix, r.iface, p)
			}
			if !spec.RequireActive || p == reserved[0] || p == reserved[1] {
				continue
			}
			if err := checkCoverage(routes, own, p, spec.Socks); err != nil {
				return own, err
			}
		}
	}
	if spec.RequireActive {
		dns := netip.MustParsePrefix(render.GatewayOnlyTUNDNS + "/32")
		return own, checkCoverage(routes, own, dns, spec.Socks)
	}
	return own, nil
}

// sing-box installs the union, not one route per entry. Two adjacent /25s
// can replace an existing /24 even though each alone would coexist with it.
func effectivePrefixes(prefixes []netip.Prefix, socks netip.Addr) []netip.Prefix {
	all := make([]netip.Prefix, 0, len(prefixes)+2)
	all = append(all, reserved[2:]...)
	for _, p := range prefixes {
		// Retain every sibling along the excluded host's path.
		for p.Contains(socks) && !p.IsSingleIP() {
			bits := p.Bits() + 1
			p = netip.PrefixFrom(socks, bits).Masked()
			other := p.Addr().As16()
			bit := socks.BitLen() - bits
			other[15-bit/8] ^= 1 << (bit % 8)
			addr := netip.AddrFrom16(other)
			if socks.Is4() {
				addr = addr.Unmap()
			}
			all = append(all, netip.PrefixFrom(addr, bits))
		}
		if !p.Contains(socks) {
			all = append(all, p)
		}
	}
	slices.SortFunc(all, func(a, b netip.Prefix) int {
		if n := a.Addr().Compare(b.Addr()); n != 0 {
			return n
		}
		return cmp.Compare(a.Bits(), b.Bits())
	})
	merged := all[:0]
	for _, p := range all {
		if len(merged) > 0 && merged[len(merged)-1].Contains(p.Addr()) {
			continue
		}
		for len(merged) > 0 && p.Bits() > 0 {
			prev := merged[len(merged)-1]
			if prev.Bits() != p.Bits() {
				break
			}
			parent := netip.PrefixFrom(p.Addr(), p.Bits()-1).Masked()
			if !parent.Contains(prev.Addr()) {
				break
			}
			merged = merged[:len(merged)-1]
			p = parent
		}
		merged = append(merged, p)
	}
	return merged
}

func bestRoute(routes []networkRoute, addr netip.Addr) (networkRoute, bool) {
	var best networkRoute
	for _, r := range routes {
		if r.Contains(addr) && r.Bits() > best.Bits() {
			best = r
		}
	}
	return best, best.IsValid()
}

// sing-box can aggregate neighbouring CIDRs or split them around an exclusion.
func checkCoverage(routes []networkRoute, own string, p netip.Prefix, socks netip.Addr) error {
	for addr := p.Masked().Addr(); p.Contains(addr); {
		if addr == socks {
			addr = addr.Next()
			continue
		}
		r, ok := bestRoute(routes, addr)
		if !ok {
			return fmt.Errorf("missing gateway route for %s in %s", addr, p)
		}
		if r.iface != own {
			return fmt.Errorf("gateway route %s via %s instead of selective TUN (%s)", addr, r.iface, p)
		}
		if r.Bits() <= p.Bits() {
			return nil
		}
		end := addr.As16()
		for bit := range addr.BitLen() - r.Bits() {
			end[15-bit/8] |= 1 << (bit % 8)
		}
		addr = netip.AddrFrom16(end).Unmap().Next()
	}
	return nil
}

func interfaceAddresses(text string) ([]networkRoute, error) {
	var addresses []networkRoute
	var iface string
	for line := range strings.SplitSeq(text, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		if strings.HasSuffix(f[0], ":") && strings.HasPrefix(f[1], "flags=") {
			iface = strings.TrimSuffix(f[0], ":")
		}
		if f[0] != "inet" && f[0] != "inet6" {
			continue
		}
		addr, err := netip.ParseAddr(f[1])
		if err != nil || iface == "" {
			return nil, errors.New("incomplete ifconfig address")
		}
		addresses = append(addresses, networkRoute{netip.PrefixFrom(addr.WithZone(""), addr.BitLen()), iface})
	}
	if len(addresses) == 0 {
		return nil, errors.New("no interface addresses in ifconfig")
	}
	return addresses, nil
}

func parseRoutes(text string) ([]networkRoute, error) {
	var routes []networkRoute
	var family int
	var seen [2]bool
	for line := range strings.SplitSeq(text, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		switch f[0] {
		case "Internet:":
			family = 1
			continue
		case "Internet6:":
			family = 2
			continue
		case "Destination", "Routing":
			continue
		}
		if family == 0 {
			continue
		}
		if len(f) < 4 {
			return nil, errors.New("incomplete netstat route")
		}
		// I = interface-scoped, W = cloned cache entry. Neither owns a prefix.
		if strings.ContainsAny(f[2], "IW") || !strings.Contains(f[2], "U") {
			continue
		}
		dest := f[0]
		if dest == "default" {
			dest = "0.0.0.0/0"
			if family == 2 {
				dest = "::/0"
			}
		}
		host, bits, mask := strings.Cut(dest, "/")
		host, _, _ = strings.Cut(host, "%")
		if family == 1 {
			missing := 3 - strings.Count(host, ".")
			if missing > 0 {
				host += strings.Repeat(".0", missing)
				if !mask {
					bits = fmt.Sprint(32 - 8*missing)
					mask = true
				}
			}
		}
		if !mask {
			bits = "32"
			if family == 2 {
				bits = "128"
			}
		}
		p, err := netip.ParsePrefix(host + "/" + bits)
		if err != nil || p.Addr().Is4() != (family == 1) {
			return nil, fmt.Errorf("cannot parse gateway route %q", dest)
		}
		seen[family-1] = true
		routes = append(routes, networkRoute{p.Masked(), f[3]})
	}
	if !seen[0] || !seen[1] {
		return nil, errors.New("incomplete IPv4/IPv6 routing table")
	}
	return routes, nil
}
