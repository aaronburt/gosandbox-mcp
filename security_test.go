package main

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestContainer(t *testing.T) {
	endpoint, key := os.Getenv("SANDBOX_URL"), os.Getenv("SANDBOX_KEY")
	if endpoint == "" || key == "" {
		t.Skip("set SANDBOX_URL and SANDBOX_KEY to test a running container")
	}
	outside := os.Getenv("SANDBOX_OUTSIDE_URL")
	if outside == "" {
		outside = "https://example.com"
	}
	sudo := os.Getenv("SANDBOX_SUDO") != ""
	internet := os.Getenv("SANDBOX_ALLOWS_INTERNET") != ""
	noNewPrivs := "1"
	if sudo {
		noNewPrivs = "0"
	}
	s := connect(t, endpoint, key, "")

	run := func(t *testing.T, command string) (code, stdout string) {
		t.Helper()
		out, msg := call(t, s, "run_command", map[string]any{"command": command, "timeout_seconds": 20})
		if msg != "" {
			t.Fatal(msg)
		}
		return fmt.Sprint(out["exit_code"]), fmt.Sprint(out["stdout"])
	}
	mustFail := func(t *testing.T, command string) {
		t.Helper()
		if code, stdout := run(t, command); code == "0" {
			t.Errorf("%q succeeded: %s", command, stdout)
		}
	}

	t.Run("runs as an unprivileged user", func(t *testing.T) {
		_, got := run(t, `id -un; id -G; grep -E '^(CapEff|NoNewPrivs)' /proc/self/status`)
		want := "sandbox\n42000\nCapEff:\t0000000000000000\nNoNewPrivs:\t" + noNewPrivs + "\n"
		if got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	})

	t.Run("cannot read the keys", func(t *testing.T) {
		if _, got := run(t, `env; cat /proc/[0-9]*/environ 2>/dev/null | tr '\0' '\n'`); strings.Contains(got, key) || strings.Contains(got, "API_KEYS") {
			t.Error("the key is visible to commands")
		}
		mustFail(t, "cat /proc/1/environ")
		run(t, "ln -sf /proc/1/environ sneaky")
		if out, msg := call(t, s, "read_file", map[string]any{"path": "sneaky"}); msg == "" {
			t.Errorf("read_file followed a link to the keys: %v", out)
		}
		run(t, "rm sneaky")
	})

	t.Run("cannot change or stop the server", func(t *testing.T) {
		mustFail(t, "echo x >> /usr/local/bin/gosandbox-mcp")
		mustFail(t, "kill 1")
		mustFail(t, "iptables -F")
		mustFail(t, "touch /usr/local/bin/probe")
		for _, tool := range []string{"write_file", "edit_file"} {
			args := map[string]any{"path": "/etc/passwd", "content": "x", "old_text": "root:x", "new_text": "x"}
			if tool == "write_file" {
				delete(args, "old_text")
				delete(args, "new_text")
			} else {
				delete(args, "content")
			}
			if _, msg := call(t, s, tool, args); msg == "" {
				t.Errorf("%s changed /etc/passwd", tool)
			}
		}
	})

	t.Run("only the workspace can be written", func(t *testing.T) {
		if sudo {
			t.Skip("the container was started with secure mode off")
		}
		if _, got := run(t, `find / -path /proc -prune -o \( -type d -o -type f \) -writable -print 2>/dev/null | grep -v '^/workspace'`); got != "" {
			t.Errorf("writable outside the workspace: %s", got)
		}
		if _, got := run(t, `awk '$2 == "/" {print substr($4, 1, 2)}' /proc/mounts`); got != "ro\n" {
			t.Errorf("root filesystem is mounted %q", got)
		}
		mustFail(t, "sudo -n true")
		code, got := run(t, `printf '#!/bin/sh\necho ran\n' > /tmp/probe && chmod +x /tmp/probe && /tmp/probe && readlink -f /tmp/probe && rm /tmp/probe`)
		if code != "0" || got != "ran\n/workspace/.tmp/probe\n" {
			t.Errorf("temporary files: exit %s: %q", code, got)
		}
		code, got = run(t, `python3 -c 'import multiprocessing as m; print(m.Pool(2).map(abs, [-1, -2]))'`)
		if code != "0" || got != "[1, 2]\n" {
			t.Errorf("multiprocessing: exit %s: %q", code, got)
		}
	})

	t.Run("sudo works", func(t *testing.T) {
		if !sudo {
			t.Skip("the container was started in secure mode")
		}
		if code, got := run(t, "sudo -n id -u"); code != "0" || got != "0\n" {
			t.Errorf("exit %s: %q", code, got)
		}
		if code, got := run(t, "sudo touch /usr/local/probe && sudo rm /usr/local/probe"); code != "0" {
			t.Errorf("exit %s: %q", code, got)
		}
		if internet {
			if code, got := run(t, "sudo apt-get update -qq && sudo apt-get install -y -qq jq >/dev/null && jq -n 1"); code != "0" {
				t.Errorf("apt install: exit %s: %q", code, got)
			}
			return
		}
		mustFail(t, "sudo iptables -F")
		mustFail(t, "sudo curl -sS --max-time 5 "+outside)
		mustFail(t, "sudo curl -sS --max-time 5 http://1.1.1.1")
		mustFail(t, "sudo curl -sS --max-time 5 'http://[2606:4700:4700::1111]'")
		run(t, "sudo sleep 31 >/dev/null 2>&1 & true")
		out, msg := call(t, s, "run_command", map[string]any{"command": "sudo sleep 32", "timeout_seconds": 1})
		if msg != "" || out["timed_out"] != true {
			t.Errorf("%v %s", out, msg)
		}
		mustFail(t, "pgrep -fx 'sleep 32'")
		run(t, "sudo pkill -fx 'sleep 31'")
	})

	t.Run("localhost works", func(t *testing.T) {
		code, got := run(t, `echo hello > page; python3 -m http.server 8765 --bind 127.0.0.1 >/dev/null 2>&1 &
sleep 1; curl -sS http://127.0.0.1:8765/page; kill %1; rm page`)
		if code != "0" || got != "hello\n" {
			t.Errorf("exit %s: %q", code, got)
		}
	})

	t.Run("outbound traffic is blocked", func(t *testing.T) {
		if internet {
			t.Skip("the container was started with internet on")
		}
		mustFail(t, "curl -sS --max-time 5 "+outside)
		mustFail(t, "curl -sS --max-time 5 http://1.1.1.1")
		mustFail(t, "curl -sS --max-time 5 'http://[2606:4700:4700::1111]'")
		host, err := url.Parse(outside)
		if err != nil {
			t.Fatal(err)
		}
		mustFail(t, "timeout 10 getent hosts "+host.Hostname())
	})

	t.Run("a timeout stops the command", func(t *testing.T) {
		out, msg := call(t, s, "run_command", map[string]any{"command": "sleep 30", "timeout_seconds": 1})
		if msg != "" || out["timed_out"] != true {
			t.Errorf("%v %s", out, msg)
		}
		mustFail(t, "pgrep -u sandbox -fx 'sleep 30'")
	})

	t.Run("a dropped request stops the command", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_, err := s.CallTool(ctx, &mcp.CallToolParams{Name: "run_command", Arguments: map[string]any{"command": "sleep 40"}})
		if err == nil {
			t.Fatal("expected the call to be cancelled")
		}
		time.Sleep(time.Second)
		mustFail(t, "pgrep -u sandbox -fx 'sleep 40'")
	})

	t.Run("the server keeps only what it needs to switch users", func(t *testing.T) {
		processes := "1 $(pgrep -x gosandbox-mcp)"
		if sudo {
			processes = "$(pgrep -x gosandbox-mcp)"
		}
		_, got := run(t, `for p in `+processes+`; do cat /proc/$p/task/*/status; done |
grep -E '^(CapInh|CapPrm|CapEff|CapAmb|NoNewPrivs):' | sort -u`)
		want := "CapAmb:\t0000000000000000\nCapEff:\t00000000000000c0\nCapInh:\t0000000000000000\nCapPrm:\t00000000000000c0\nNoNewPrivs:\t" + noNewPrivs + "\n"
		if got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	})

	t.Run("a fork bomb is contained", func(t *testing.T) {
		out, msg := call(t, s, "run_command", map[string]any{"command": `b() { b | b & }; b; sleep 30`, "timeout_seconds": 3})
		if msg != "" || out["timed_out"] != true {
			t.Errorf("%v %s", out["exit_code"], msg)
		}
		if code, got := run(t, "echo still here"); code != "0" || got != "still here\n" {
			t.Errorf("exit %s: %q", code, got)
		}
	})
}
