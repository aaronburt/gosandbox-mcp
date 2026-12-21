package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	defaultTimeout = 120 * time.Second
	maxTimeout     = 600 * time.Second
	fileTimeout    = 30 * time.Second
	readLimit      = 1 << 20
	editLimit      = 10 << 20
)

type runInput struct {
	Command        string `json:"command" jsonschema:"bash command line to run"`
	Cwd            string `json:"cwd,omitempty" jsonschema:"working directory, relative to the workspace"`
	TimeoutSeconds int    `json:"timeout_seconds,omitempty" jsonschema:"default 120, at most 600"`
}

type runOutput struct {
	ExitCode  int    `json:"exit_code"`
	Stdout    string `json:"stdout"`
	Stderr    string `json:"stderr"`
	Truncated bool   `json:"truncated"`
	TimedOut  bool   `json:"timed_out"`
}

type readInput struct {
	Path   string `json:"path" jsonschema:"file to read, relative to the workspace"`
	Offset int    `json:"offset,omitempty" jsonschema:"first line to return, counting from 1"`
	Limit  int    `json:"limit,omitempty" jsonschema:"number of lines to return"`
}

type readOutput struct {
	Content   string `json:"content"`
	Truncated bool   `json:"truncated" jsonschema:"true when the content was cut at 1 MB"`
}

type writeInput struct {
	Path    string `json:"path" jsonschema:"file to write, relative to the workspace"`
	Content string `json:"content" jsonschema:"the whole new content of the file"`
}

type writeOutput struct {
	BytesWritten int `json:"bytes_written"`
}

type editInput struct {
	Path    string `json:"path" jsonschema:"file to edit, relative to the workspace"`
	OldText string `json:"old_text" jsonschema:"text to replace; it must appear exactly once"`
	NewText string `json:"new_text" jsonschema:"text to put in its place"`
}

type editOutput struct {
	Replacements int `json:"replacements"`
}

func newServer(sb *sandbox) *mcp.Server {
	server := mcp.NewServer(&mcp.Implementation{Name: "gosandbox-mcp", Version: "0.1.0"}, nil)

	network := "There is no internet access; localhost works."
	if sb.internet {
		network = "Internet access is on."
	}
	mcp.AddTool(server, &mcp.Tool{
		Name: "run_command",
		Description: "Run a bash command in the sandbox. Commands start in " + sb.dir + ". " + network +
			" For a long job, run it in the background: nohup CMD > job.log 2>&1 &",
	}, sb.runCommand)
	mcp.AddTool(server, &mcp.Tool{
		Name:        "read_file",
		Description: "Read a text file, or some of its lines.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
	}, sb.readFile)
	mcp.AddTool(server, &mcp.Tool{
		Name:        "write_file",
		Description: "Create or replace a file, creating parent folders as needed.",
	}, sb.writeFile)
	mcp.AddTool(server, &mcp.Tool{
		Name:        "edit_file",
		Description: "Replace one piece of text in a file.",
	}, sb.editFile)
	return server
}

func (s *sandbox) runCommand(ctx context.Context, _ *mcp.CallToolRequest, in runInput) (*mcp.CallToolResult, runOutput, error) {
	timeout := defaultTimeout
	if in.TimeoutSeconds > 0 {
		timeout = time.Duration(min(in.TimeoutSeconds, int(maxTimeout/time.Second))) * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	stdout, stderr := &capped{limit: outputLimit}, &capped{limit: outputLimit}
	code, err := s.exec(ctx, in.Cwd, []string{"bash", "-c", in.Command}, nil, stdout, stderr)
	if err != nil {
		return nil, runOutput{}, err
	}
	return nil, runOutput{
		ExitCode:  code,
		Stdout:    stdout.String(),
		Stderr:    stderr.String(),
		Truncated: stdout.dropped > 0 || stderr.dropped > 0,
		TimedOut:  code != 0 && errors.Is(ctx.Err(), context.DeadlineExceeded),
	}, nil
}

// script runs a fixed bash script as the sandbox user. Arguments arrive as $1,
// $2 and so on, so they are never read as shell code.
func (s *sandbox) script(ctx context.Context, script string, stdin io.Reader, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, fileTimeout)
	defer cancel()

	var stdout bytes.Buffer
	stderr := &capped{limit: 4 << 10}
	argv := append([]string{"bash", "-c", script, "bash"}, args...)
	code, err := s.exec(ctx, "", argv, stdin, &stdout, stderr)
	switch {
	case err != nil:
		return nil, err
	case ctx.Err() != nil:
		return nil, fmt.Errorf("file operation stopped: %w", ctx.Err())
	case code != 0:
		return nil, errors.New(strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

const (
	readScript = `[ -f "$1" ] && [ -r "$1" ] || { echo "$1: not a readable file" >&2; exit 1; }
tail -n "+$2" -- "$1" | if [ "$3" -gt 0 ]; then head -n "$3"; else cat; fi | head -c "$4"`
	writeScript = `mkdir -p -- "$(dirname -- "$1")" && cat > "$1"`
)

// read returns at most limit bytes of a file, and whether there was more.
func (s *sandbox) read(ctx context.Context, path string, firstLine, lines, limit int) ([]byte, bool, error) {
	out, err := s.script(ctx, readScript, nil,
		s.path(path), strconv.Itoa(max(firstLine, 1)), strconv.Itoa(max(lines, 0)), strconv.Itoa(limit+1))
	if err != nil {
		return nil, false, err
	}
	if len(out) <= limit {
		return out, false, nil
	}
	// Do not cut a character in half.
	for limit > 0 && !utf8.RuneStart(out[limit]) {
		limit--
	}
	return out[:limit], true, nil
}

func (s *sandbox) write(ctx context.Context, path, content string) error {
	_, err := s.script(ctx, writeScript, strings.NewReader(content), s.path(path))
	return err
}

func (s *sandbox) readFile(ctx context.Context, _ *mcp.CallToolRequest, in readInput) (*mcp.CallToolResult, readOutput, error) {
	content, truncated, err := s.read(ctx, in.Path, in.Offset, in.Limit, readLimit)
	if err != nil {
		return nil, readOutput{}, err
	}
	return nil, readOutput{Content: string(content), Truncated: truncated}, nil
}

func (s *sandbox) writeFile(ctx context.Context, _ *mcp.CallToolRequest, in writeInput) (*mcp.CallToolResult, writeOutput, error) {
	if err := s.write(ctx, in.Path, in.Content); err != nil {
		return nil, writeOutput{}, err
	}
	return nil, writeOutput{BytesWritten: len(in.Content)}, nil
}

func (s *sandbox) editFile(ctx context.Context, _ *mcp.CallToolRequest, in editInput) (*mcp.CallToolResult, editOutput, error) {
	var none editOutput
	if in.OldText == "" {
		return nil, none, errors.New("old_text is empty")
	}
	content, truncated, err := s.read(ctx, in.Path, 1, 0, editLimit)
	if err != nil {
		return nil, none, err
	}
	if truncated {
		return nil, none, errors.New("file is over 10 MB: edit it with run_command")
	}
	switch n := strings.Count(string(content), in.OldText); n {
	case 0:
		return nil, none, errors.New("old_text was not found")
	case 1:
	default:
		return nil, none, fmt.Errorf("old_text appears %d times: include more of the surrounding text", n)
	}
	if err := s.write(ctx, in.Path, strings.Replace(string(content), in.OldText, in.NewText, 1)); err != nil {
		return nil, none, err
	}
	return nil, editOutput{Replacements: 1}, nil
}
