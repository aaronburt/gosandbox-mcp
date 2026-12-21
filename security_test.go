package main

// These tests attack a running container. They are skipped unless SANDBOX_URL
// (for example http://127.0.0.1:8080/mcp) and SANDBOX_KEY are set. See the
// readme.

import (
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
)

func TestContainer(t *testing.T) {
	endpoint, key := os.Getenv("SANDBOX_URL"), os.Getenv("SANDBOX_KEY")
	if endpoint == "" || key == "" {
		t.Skip("set SANDBOX_URL and SANDBOX_KEY to test a running container")
	}
	// A site reachable from the host, to show that commands cannot reach it.
	outside := os.Getenv("SANDBOX_OUTSIDE_URL")
	if outside == "" {
		outside = "https://example.com"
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
		want := "sandbox\n42000\nCapEff:\t0000000000000000\nNoNewPrivs:\t1\n"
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

	t.Run("localhost works", func(t *testing.T) {
		code, got := run(t, `echo hello > page; python3 -m http.server 8765 --bind 127.0.0.1 >/dev/null 2>&1 &
sleep 1; curl -sS http://127.0.0.1:8765/page; kill %1; rm page`)
		if code != "0" || got != "hello\n" {
			t.Errorf("exit %s: %q", code, got)
		}
	})

	t.Run("outbound traffic is blocked", func(t *testing.T) {
		if os.Getenv("SANDBOX_ALLOWS_INTERNET") != "" {
			t.Skip("the container was started with internet on")
		}
		mustFail(t, "curl -sS --max-time 5 "+outside)
		mustFail(t, "curl -sS --max-time 5 http://1.1.1.1")
		mustFail(t, "curl -sS --max-time 5 'http://[2606:4700:4700::1111]'")
		// Looking a name up must not leave the container either.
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

	t.Run("a fork bomb is contained", func(t *testing.T) {
		run(t, `b() { b | b & }; b; sleep 5`)
		run(t, "pkill -9 -u sandbox bash || true")
		if code, got := run(t, "echo still here"); code != "0" || got != "still here\n" {
			t.Errorf("exit %s: %q", code, got)
		}
	})
}
