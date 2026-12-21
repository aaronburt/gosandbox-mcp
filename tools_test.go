package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const testKey = "test-key-0123456789abcdef0123456789"

type bearer string

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+string(b))
	return http.DefaultTransport.RoundTrip(r)
}

func connect(t *testing.T, endpoint, key, protocolVersion string) *mcp.ClientSession {
	t.Helper()
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	session, err := client.Connect(context.Background(), &mcp.StreamableClientTransport{
		Endpoint:             endpoint,
		HTTPClient:           &http.Client{Transport: bearer(key)},
		DisableStandaloneSSE: true,
	}, &mcp.ClientSessionOptions{ProtocolVersion: protocolVersion})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() { session.Close() })
	return session
}

func call(t *testing.T, s *mcp.ClientSession, tool string, args map[string]any) (map[string]any, string) {
	t.Helper()
	res, err := s.CallTool(context.Background(), &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", tool, err)
	}
	if res.IsError {
		return nil, res.Content[0].(*mcp.TextContent).Text
	}
	return res.StructuredContent.(map[string]any), ""
}

func newTestServer(t *testing.T) (endpoint, dir string) {
	t.Helper()
	dir = t.TempDir()
	srv := httptest.NewServer(newHandler([]string{testKey}, &sandbox{dir: dir}))
	t.Cleanup(srv.Close)
	return srv.URL + "/mcp", dir
}

func TestToolsOnNewAndOlderProtocol(t *testing.T) {
	for _, version := range []string{"2026-07-28", "2025-11-25"} {
		t.Run(version, func(t *testing.T) {
			endpoint, _ := newTestServer(t)
			s := connect(t, endpoint, testKey, version)
			if got := s.InitializeResult().ProtocolVersion; got != version {
				t.Fatalf("negotiated %s", got)
			}

			list, err := s.ListTools(context.Background(), nil)
			if err != nil {
				t.Fatal(err)
			}
			var names []string
			for _, tool := range list.Tools {
				names = append(names, tool.Name)
			}
			if got := strings.Join(names, " "); got != "edit_file read_file run_command write_file" {
				t.Fatalf("tools: %s", got)
			}

			if out, msg := call(t, s, "write_file", map[string]any{"path": "a/b.txt", "content": "one\ntwo\nthree\n"}); msg != "" || fmt.Sprint(out["bytes_written"]) != "14" {
				t.Fatalf("write: %v %s", out, msg)
			}
			if out, msg := call(t, s, "edit_file", map[string]any{"path": "a/b.txt", "old_text": "two", "new_text": "2"}); msg != "" || fmt.Sprint(out["replacements"]) != "1" {
				t.Fatalf("edit: %v %s", out, msg)
			}
			if out, msg := call(t, s, "read_file", map[string]any{"path": "a/b.txt", "offset": 2, "limit": 1}); msg != "" || out["content"] != "2\n" {
				t.Fatalf("read: %v %s", out, msg)
			}
			out, msg := call(t, s, "run_command", map[string]any{"command": "cat b.txt; echo oops >&2; exit 3", "cwd": "a"})
			if msg != "" || fmt.Sprint(out["exit_code"]) != "3" || out["stdout"] != "one\n2\nthree\n" || out["stderr"] != "oops\n" || out["timed_out"] != false {
				t.Fatalf("run: %v %s", out, msg)
			}
		})
	}
}

func TestFileErrors(t *testing.T) {
	endpoint, dir := newTestServer(t)
	s := connect(t, endpoint, testKey, "")
	if err := os.WriteFile(filepath.Join(dir, "twice"), []byte("x x"), 0o644); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		tool string
		args map[string]any
		want string
	}{
		{"read_file", map[string]any{"path": "missing"}, "not a readable file"},
		{"read_file", map[string]any{"path": "/dev/zero"}, "not a readable file"},
		{"edit_file", map[string]any{"path": "twice", "old_text": "x", "new_text": "y"}, "2 times"},
		{"edit_file", map[string]any{"path": "twice", "old_text": "z", "new_text": "y"}, "not found"},
		{"write_file", map[string]any{"path": ".", "content": "y"}, "directory"},
	}
	for _, c := range cases {
		if _, msg := call(t, s, c.tool, c.args); !strings.Contains(msg, c.want) {
			t.Errorf("%s %v: got %q, want %q", c.tool, c.args, msg, c.want)
		}
	}
}

func TestPathsAreNeverShellCode(t *testing.T) {
	endpoint, dir := newTestServer(t)
	s := connect(t, endpoint, testKey, "")
	name := `-n $(touch pwned); "q'.txt`
	if _, msg := call(t, s, "write_file", map[string]any{"path": name, "content": "safe"}); msg != "" {
		t.Fatal(msg)
	}
	if out, msg := call(t, s, "read_file", map[string]any{"path": name}); msg != "" || out["content"] != "safe" {
		t.Fatalf("read: %v %s", out, msg)
	}
	if _, err := os.Stat(filepath.Join(dir, "pwned")); err == nil {
		t.Fatal("file name was run as a command")
	}
}

func TestOutputAndReadAreCapped(t *testing.T) {
	endpoint, _ := newTestServer(t)
	s := connect(t, endpoint, testKey, "")
	out, msg := call(t, s, "run_command", map[string]any{"command": "echo start; head -c 300000 /dev/zero | tr '\\0' a; echo end"})
	stdout, _ := out["stdout"].(string)
	if msg != "" || out["truncated"] != true || !strings.HasPrefix(stdout, "start\n") || !strings.HasSuffix(stdout, "end\n") || len(stdout) > outputLimit+100 {
		t.Fatalf("run: truncated=%v length=%d %s", out["truncated"], len(stdout), msg)
	}
	call(t, s, "run_command", map[string]any{"command": "head -c 2000000 /dev/zero | tr '\\0' a > big"})
	out, msg = call(t, s, "read_file", map[string]any{"path": "big"})
	if content, _ := out["content"].(string); msg != "" || out["truncated"] != true || len(content) != readLimit {
		t.Fatalf("read: truncated=%v length=%d %s", out["truncated"], len(content), msg)
	}
}

func TestTimeoutKillsChildren(t *testing.T) {
	endpoint, dir := newTestServer(t)
	s := connect(t, endpoint, testKey, "")
	start := time.Now()
	out, msg := call(t, s, "run_command", map[string]any{"command": "(sleep 3; touch late) & sleep 30", "timeout_seconds": 1})
	if msg != "" || out["timed_out"] != true || time.Since(start) > 10*time.Second {
		t.Fatalf("run: %v %s", out, msg)
	}
	time.Sleep(3 * time.Second)
	if _, err := os.Stat(filepath.Join(dir, "late")); err == nil {
		t.Fatal("child outlived the timeout")
	}
}

func TestBackgroundJobDoesNotBlock(t *testing.T) {
	endpoint, _ := newTestServer(t)
	s := connect(t, endpoint, testKey, "")
	start := time.Now()
	out, msg := call(t, s, "run_command", map[string]any{"command": "sleep 20 & echo started"})
	if msg != "" || fmt.Sprint(out["exit_code"]) != "0" || out["stdout"] != "started\n" || time.Since(start) > 10*time.Second {
		t.Fatalf("run: %v %s after %s", out, msg, time.Since(start))
	}
}

func TestDroppedRequestStopsCommand(t *testing.T) {
	endpoint, dir := newTestServer(t)
	s := connect(t, endpoint, testKey, "2026-07-28")
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, err := s.CallTool(ctx, &mcp.CallToolParams{Name: "run_command", Arguments: map[string]any{"command": "sleep 3; touch late"}})
	if err == nil {
		t.Fatal("expected the call to be cancelled")
	}
	time.Sleep(4 * time.Second)
	if _, err := os.Stat(filepath.Join(dir, "late")); err == nil {
		t.Fatal("command kept running after the client left")
	}
}

func TestRequestsAreChecked(t *testing.T) {
	endpoint, _ := newTestServer(t)
	cases := []struct {
		name, key, origin string
		want              int
	}{
		{"no key", "", "", http.StatusUnauthorized},
		{"wrong key", "nope", "", http.StatusUnauthorized},
		{"browser", testKey, "http://localhost:8080", http.StatusForbidden},
	}
	for _, c := range cases {
		req, _ := http.NewRequest(http.MethodPost, endpoint, strings.NewReader("{}"))
		if c.key != "" {
			req.Header.Set("Authorization", "Bearer "+c.key)
		}
		if c.origin != "" {
			req.Header.Set("Origin", c.origin)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != c.want {
			t.Errorf("%s: got %d, want %d", c.name, res.StatusCode, c.want)
		}
	}
}

func TestConfig(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	c, err := loadConfig(env(map[string]string{"API_KEYS": testKey + ", " + testKey}))
	if err != nil || len(c.keys) != 2 || c.allowInternet || !c.secure || c.addr != ":8080" {
		t.Fatalf("defaults: %+v %v", c, err)
	}
	c, err = loadConfig(env(map[string]string{"API_KEYS": testKey, "SECURE_MODE": "FALSE"}))
	if err != nil || c.secure {
		t.Fatalf("SECURE_MODE=FALSE: %+v %v", c, err)
	}
	for _, bad := range []map[string]string{
		{},
		{"API_KEYS": "short"},
		{"API_KEYS": testKey, "ALLOW_INTERNET": "maybe"},
		{"API_KEYS": testKey, "SECURE_MODE": "maybe"},
	} {
		if _, err := loadConfig(env(bad)); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
}

func TestNameservers(t *testing.T) {
	got := nameservers("# x\nnameserver 127.0.0.11\nnameserver fe80::1%eth0\nsearch lan\n")
	if strings.Join(got, " ") != "127.0.0.11 fe80::1" {
		t.Fatal(got)
	}
}
