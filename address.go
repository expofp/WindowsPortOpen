package main

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// Narrowest ranges accepted from the web page / CLI. Anything wider is
// almost certainly a mistake (or an attempt to open the server to everyone).
const (
	minPrefixV4 = 24
	minPrefixV6 = 48
)

// NormalizeAddress validates user input (a single IP or a CIDR range) and
// returns it in canonical form: "1.2.3.4", "1.2.3.0/24", "2001:db8::/48".
func NormalizeAddress(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", errors.New("IP address is empty")
	}
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return "", fmt.Errorf("%q is not a valid IP address or CIDR range", s)
		}
		if p.Addr().Is4In6() {
			bits := p.Bits() - 96
			if bits < 0 {
				return "", fmt.Errorf("%q is not a valid IP address or CIDR range", s)
			}
			p = netip.PrefixFrom(p.Addr().Unmap(), bits)
		}
		p = p.Masked()
		if err := checkUsable(p.Addr()); err != nil {
			return "", err
		}
		min := minPrefixV4
		if p.Addr().Is6() {
			min = minPrefixV6
		}
		if p.Bits() < min {
			return "", fmt.Errorf("range %s is too wide: at most /%d for IPv4 or /%d for IPv6", p, minPrefixV4, minPrefixV6)
		}
		if p.IsSingleIP() {
			return p.Addr().String(), nil
		}
		return p.String(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return "", fmt.Errorf("%q is not a valid IP address", s)
	}
	a = a.Unmap()
	if err := checkUsable(a); err != nil {
		return "", err
	}
	return a.String(), nil
}

func checkUsable(a netip.Addr) error {
	switch {
	case !a.IsValid():
		return errors.New("invalid IP address")
	case a.IsUnspecified():
		return fmt.Errorf("%s is not allowed (it means \"any address\")", a)
	case a.IsLoopback():
		return fmt.Errorf("%s is a loopback address", a)
	case a.IsMulticast():
		return fmt.Errorf("%s is a multicast address", a)
	}
	return nil
}

// normalizeFirewallAddress converts an address as Windows Firewall reports it
// ("10.0.0.0/255.255.255.0", "1.2.3.4", "2001:db8::/48") to the form used in
// state.json. Values it does not understand (ranges, keywords) are returned
// unchanged so they are carried over as-is.
func normalizeFirewallAddress(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.Index(s, "/"); i > 0 {
		if m, err := netip.ParseAddr(s[i+1:]); err == nil && m.Is4() {
			if ones, bits := net.IPMask(m.AsSlice()).Size(); bits != 0 {
				s = s[:i] + "/" + strconv.Itoa(ones)
			}
		}
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		p = p.Masked()
		if p.IsSingleIP() {
			return p.Addr().Unmap().String()
		}
		return p.String()
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Unmap().String()
	}
	return s
}
