package harness

import (
	"context"
	"os/exec"
	"strings"
)

// Vercel is the Vercel AI SDK arm: a small Node CLI (vercel-agent) that runs
// the AI SDK tool loop against an Anthropic-wire endpoint (EnMaaS) and emits
// pi's documented JSONL event schema, so pi's parser applies unchanged. The
// agent loop, tool set, and prompt assembly live in the vercel-agent package;
// there is no skill discovery — the composed skill prompt arrives on stdin,
// exactly as other adapters deliver it.
type Vercel struct{ Pi }

func (Vercel) ID() string          { return "vercel" }
func (Vercel) DisplayName() string { return "Vercel AI SDK (vercel-agent)" }
func (Vercel) Binary() string      { return binaryEnv("vercel", "vercel-agent") }

func (Vercel) Capabilities() Caps {
	return Caps{StreamJSON: true, ModelSelect: true, PermissionScoping: false, UsageReporting: true}
}

func (v Vercel) Detect(ctx context.Context) Detection { return detect(ctx, v.Binary()) }

func (v Vercel) Command(ctx context.Context, spec *RunSpec) *exec.Cmd {
	args := []string{"--mode", "json"}
	if spec.Model != "" {
		args = append(args, "--model", spec.Model)
	}
	// Tool grants are not narrowed headlessly: the vercel arm always runs
	// with its full tool set (shell, read_file, write_file, done). The
	// composed skill prompt is the only instruction payload.
	cmd := exec.CommandContext(ctx, v.Binary(), args...)
	cmd.Dir = spec.Cwd
	cmd.Env = spec.Env
	cmd.Stdin = strings.NewReader(spec.Prompt)
	return cmd
}

func (Vercel) Notes() []string {
	return []string{
		"vercel arm: Vercel AI SDK tool loop; model via the Anthropic wire at ANTHROPIC_BASE_URL (EnMaaS)",
		"no subagent fan-out or interactive-question tool; all builtin tools always enabled (allowed-tools not narrowed)",
		"emits pi's JSONL event schema; parsed by pi's ParseEvent",
	}
}
