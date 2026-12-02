package tool

import (
	"encoding/json"
	"strings"
)

// Stable result markers, exported so hosts can classify a flattened tool result
// without pattern-matching ad-hoc prose. They separate two very different
// meanings of an IsError result:
//
//   - target / command-result failure: the tool harness worked, but the thing it
//     drove reported a non-success outcome (a shell command exited non-zero, the
//     remote host refused the connection). For a pentest agent these are normal
//     DATA, not tool outages, and must not trip a tool-health circuit breaker.
//   - infrastructure failure: the tool itself could not do its job (could not
//     spawn, a write to the local PTY failed, a hard timeout killed it). These DO
//     indicate an unhealthy tool and count toward the breaker.
//
// The markers are emitted by the tools themselves (bash.go / shell_tools.go);
// IsToolInfrastructureFailure is the single host-side classifier.
const (
	// BashExitMarker suffix marks a completed shell command that exited non-zero.
	BashExitMarker = "[exit code "
	// BashTimeoutMarker marks a command killed by the tool's own hard timeout.
	BashTimeoutMarker = "[command timed out after "
	// BashSpawnMarker marks a shell that could not even be started.
	BashSpawnMarker = "[failed to run: "
	// ShellWriteMarker marks a failure writing to the local PTY (a real I/O error).
	ShellWriteMarker = "写入失败"
)

// flattenToolResult undoes the json.Marshal(Result.Flatten()) wrapping the
// harness applies before PostToolUse. On any unmarshal failure it falls back to
// the raw bytes.
func flattenToolResult(result []byte) string {
	var s string
	if err := json.Unmarshal(result, &s); err == nil {
		return s
	}
	return string(result)
}

// IsToolInfrastructureFailure reports whether an IsError result means the tool
// itself failed (count toward tool-health accounting) rather than merely
// relaying a target / command-result outcome (do not count: expected pentest
// data). The harness only calls it for error results, but the flag is checked
// defensively anyway.
//
// Direction is fail-safe for authorization: only explicitly-classified
// command/result errors are excluded from the breaker; any new, unrecognized
// error shape still counts as a tool failure (the default branches return true).
func IsToolInfrastructureFailure(name string, result []byte, isErr bool) bool {
	if !isErr {
		return false
	}
	text := flattenToolResult(result)
	switch name {
	case "Bash":
		// A non-zero exit is the command's own result (pentest data). Spawn and
		// hard-timeout failures carry other markers and fall through to count.
		return !strings.Contains(text, BashExitMarker)
	case "WebFetch":
		// Any IsError from WebFetch is a transport / proxy / request-construction
		// failure: HTTP-level target statuses come back as successful text
		// ("[<code> <status>] ..."), never as IsError. So an error result means
		// the fetch itself could not complete — an infrastructure failure.
		return true
	case "shell_send":
		// Only a real PTY write I/O failure is a tool outage. Input-validation
		// rejections (empty payload, unknown key) and session lifecycle errors
		// (unknown/ended session) are model-usage errors the next call corrects,
		// not an unhealthy tool — do not count them toward the breaker.
		return strings.Contains(text, ShellWriteMarker)
	default:
		// Unknown tool: keep the historical behaviour (every error counts).
		return true
	}
}
