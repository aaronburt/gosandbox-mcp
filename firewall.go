package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

const firewallChain = "SANDBOX"

// blockInternet stops the sandbox user from sending traffic anywhere but
// localhost. Replies from the server itself are not affected, because the
// server runs as a different user.
func blockInternet(uid int) error {
	resolvConf, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		return err
	}
	servers := nameservers(string(resolvConf))

	if err := applyRules("iptables", uid, servers, false); err != nil {
		return err
	}
	// Without this file the kernel has no IPv6, so there is nothing to block.
	if _, err := os.Stat("/proc/net/if_inet6"); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return applyRules("ip6tables", uid, servers, true)
}

func applyRules(tool string, uid int, servers []string, ipv6 bool) error {
	do := func(args ...string) error {
		out, err := exec.Command(tool, append([]string{"-w"}, args...)...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("%s %s: %w: %s", tool, strings.Join(args, " "), err, out)
		}
		return nil
	}

	_ = do("-N", firewallChain) // fails if the chain is left over from before
	if err := do("-F", firewallChain); err != nil {
		return err
	}
	// Name servers first: Docker's sits on localhost and forwards lookups to
	// the outside, which would let a command send data out.
	for _, s := range servers {
		if strings.Contains(s, ":") != ipv6 {
			continue
		}
		if err := do("-A", firewallChain, "-d", s, "-j", "REJECT"); err != nil {
			return err
		}
	}
	if err := do("-A", firewallChain, "-o", "lo", "-j", "ACCEPT"); err != nil {
		return err
	}
	if err := do("-A", firewallChain, "-j", "REJECT"); err != nil {
		return err
	}

	jump := []string{"OUTPUT", "-m", "owner", "--uid-owner", strconv.Itoa(uid), "-j", firewallChain}
	if do(append([]string{"-C"}, jump...)...) == nil {
		return nil
	}
	return do(append([]string{"-A"}, jump...)...)
}

func nameservers(resolvConf string) []string {
	var out []string
	for _, line := range strings.Split(resolvConf, "\n") {
		if f := strings.Fields(line); len(f) >= 2 && f[0] == "nameserver" {
			address, _, _ := strings.Cut(f[1], "%") // drop an IPv6 zone
			out = append(out, address)
		}
	}
	return out
}
