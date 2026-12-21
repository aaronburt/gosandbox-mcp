package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

const (
	maxProcesses = 512
	outputLimit  = 100 << 10 // per stream
)

// sandbox starts every process that acts for an agent.
type sandbox struct {
	dir      string // the workspace
	uid      int    // user to run as; 0 keeps the current user (unit tests)
	internet bool
}

func (s *sandbox) path(p string) string {
	if filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(s.dir, p)
}

// exec runs argv in cwd as the sandbox user and returns its exit code. When ctx
// ends, the whole process group is killed.
func (s *sandbox) exec(ctx context.Context, cwd string, argv []string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	args := []string{"env", "-C", s.path(cwd)}
	args = append(args, argv...)
	if s.uid != 0 {
		id := strconv.Itoa(s.uid)
		args = append([]string{
			"setpriv", "--reuid", id, "--regid", id, "--clear-groups", "--no-new-privs", "--",
			"prlimit", "--nproc=" + strconv.Itoa(maxProcesses), "--",
		}, args...)
	}

	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	// A clean environment: the server's own holds the keys.
	cmd.Env = []string{
		"PATH=" + s.dir + "/.local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"HOME=" + s.dir,
		"LANG=C.UTF-8",
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, stdout, stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	// A background job can hold the output pipes open after the command ends.
	cmd.WaitDelay = time.Second

	err := cmd.Run()
	if cmd.ProcessState == nil {
		return -1, fmt.Errorf("start command: %w", err)
	}
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) && !errors.Is(err, exec.ErrWaitDelay) && ctx.Err() == nil {
		return -1, err
	}
	status := cmd.ProcessState.Sys().(syscall.WaitStatus)
	if status.Signaled() {
		return 128 + int(status.Signal()), nil
	}
	return status.ExitStatus(), nil
}

// capped keeps the start and the end of what is written to it.
type capped struct {
	limit      int
	head, tail []byte
	dropped    int
}

func (c *capped) Write(p []byte) (int, error) {
	n := len(p)
	if room := c.limit/2 - len(c.head); room > 0 {
		k := min(room, len(p))
		c.head = append(c.head, p[:k]...)
		p = p[k:]
	}
	c.tail = append(c.tail, p...)
	if over := len(c.tail) - c.limit/2; over > 0 {
		c.dropped += over
		c.tail = c.tail[over:]
	}
	return n, nil
}

func (c *capped) String() string {
	if c.dropped == 0 {
		return string(c.head) + string(c.tail)
	}
	return fmt.Sprintf("%s\n[... %d bytes cut ...]\n%s", c.head, c.dropped, c.tail)
}
