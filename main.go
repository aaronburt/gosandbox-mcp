package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	workspaceDir = "/workspace"
	sandboxUser  = "sandbox"
	minKeyLength = 32
)

type config struct {
	keys          []string
	allowInternet bool
	addr          string
}

func loadConfig(getenv func(string) string) (config, error) {
	c := config{addr: ":8080"}
	for _, k := range strings.Split(getenv("API_KEYS"), ",") {
		if k = strings.TrimSpace(k); k == "" {
			continue
		}
		if len(k) < minKeyLength {
			return c, fmt.Errorf("every key in API_KEYS needs at least %d characters (try: openssl rand -hex 32)", minKeyLength)
		}
		c.keys = append(c.keys, k)
	}
	if len(c.keys) == 0 {
		return c, errors.New("API_KEYS is empty: set at least one bearer key")
	}
	if v := getenv("ALLOW_INTERNET"); v != "" {
		allow, err := strconv.ParseBool(v)
		if err != nil {
			return c, fmt.Errorf("ALLOW_INTERNET must be true or false, not %q", v)
		}
		c.allowInternet = allow
	}
	if port := getenv("PORT"); port != "" {
		c.addr = ":" + port
	}
	return c, nil
}

func newHandler(keys []string, sb *sandbox) http.Handler {
	server := newServer(sb)
	var h http.Handler = mcp.NewStreamableHTTPHandler(
		func(*http.Request) *mcp.Server { return server },
		&mcp.StreamableHTTPOptions{Stateless: true, PropagateRequestCancellation: true},
	)
	h = auth.RequireBearerToken(keyVerifier(keys), nil)(h)

	mux := http.NewServeMux()
	mux.Handle("/mcp", rejectBrowsers(h))
	return mux
}

func rejectBrowsers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Origin") != "" {
			http.Error(w, "browser requests are not accepted", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func keyVerifier(keys []string) auth.TokenVerifier {
	hashes := make([][sha256.Size]byte, len(keys))
	for i, k := range keys {
		hashes[i] = sha256.Sum256([]byte(k))
	}
	return func(_ context.Context, token string, _ *http.Request) (*auth.TokenInfo, error) {
		got := sha256.Sum256([]byte(token))
		match := 0
		for _, want := range hashes {
			match |= subtle.ConstantTimeCompare(got[:], want[:])
		}
		if match != 1 {
			return nil, auth.ErrInvalidToken
		}
		return &auth.TokenInfo{Expiration: time.Now().Add(time.Hour)}, nil
	}
}

func sandboxUID() (int, error) {
	u, err := user.Lookup(sandboxUser)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(u.Uid)
}

func setup() error {
	cfg, err := loadConfig(os.Getenv)
	if err != nil {
		return err
	}
	uid, err := sandboxUID()
	if err != nil {
		return err
	}
	if err := os.Chown(workspaceDir, uid, uid); err != nil {
		return fmt.Errorf("give the workspace to the sandbox user: %w", err)
	}
	if !cfg.allowInternet {
		if err := blockInternet(uid); err != nil {
			return fmt.Errorf("block internet access (the container needs NET_ADMIN, or set ALLOW_INTERNET=true): %w", err)
		}
	}
	if err := dropPrivileges(); err != nil {
		return err
	}
	tini, err := exec.LookPath("tini")
	if err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	return syscall.Exec(tini, []string{"tini", "--", self, "serve"}, os.Environ())
}

func serve() error {
	cfg, err := loadConfig(os.Getenv)
	if err != nil {
		return err
	}
	uid, err := sandboxUID()
	if err != nil {
		return err
	}
	sb := &sandbox{dir: workspaceDir, uid: uid, internet: cfg.allowInternet}
	srv := &http.Server{
		Addr:              cfg.addr,
		Handler:           newHandler(cfg.keys, sb),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	log.Printf("listening on %s, internet access for commands: %t", cfg.addr, cfg.allowInternet)
	return srv.ListenAndServe()
}

func main() {
	start := setup
	if len(os.Args) > 1 && os.Args[1] == "serve" {
		start = serve
	}
	if err := start(); err != nil {
		log.Fatal(err)
	}
}
