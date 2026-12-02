package sod

import (
	"testing"

	"github.com/Autumn-27/artex/internal/sodpolicy"
)

// TestCircuitToolKeyNamespacing pins hotfix6 task isolation: the breaker key
// embeds the task id so one task burning a tool open cannot deny the same tool
// to every other task (the task-13 global tool_circuit_open root cause).
func TestCircuitToolKeyNamespacing(t *testing.T) {
	if got := circuitToolKey(13, "Bash"); got != "t13:Bash" {
		t.Fatalf("task-scoped key = %q, want t13:Bash", got)
	}
	if got := circuitToolKey(13, "WebFetch"); got != "t13:WebFetch" {
		t.Fatalf("task-scoped key = %q, want t13:WebFetch", got)
	}
	// Distinct tasks on the same tool get independent keys (no cross-poisoning).
	if circuitToolKey(13, "Bash") == circuitToolKey(14, "Bash") {
		t.Fatal("different tasks must not share a circuit key")
	}
	// Same task + tool is stable across calls (the breaker must accumulate).
	if circuitToolKey(13, "Bash") != circuitToolKey(13, "Bash") {
		t.Fatal("same task+tool must map to a stable key")
	}
	// No task context falls back to the global namespace and stays fail-closed.
	for _, id := range []int64{0, -1} {
		if got := circuitToolKey(id, "Bash"); got != "g:Bash" {
			t.Fatalf("taskID=%d must use global g: namespace, got %q", id, got)
		}
	}
}

// TestNoEgressLocalToolsStayGated is an authorization-preservation pin: the
// normalizer exemption for deterministic local tools must never move them into
// NotGatedTools. They skip only the LLM normalizer; the gate (and therefore
// scope/circuit/quota adjudication and decision recording) still runs.
func TestNoEgressLocalToolsStayGated(t *testing.T) {
	notGated := map[string]bool{}
	for _, name := range sodpolicy.NotGatedTools {
		notGated[name] = true
	}
	for name := range noEgressLocalTools {
		if notGated[name] {
			t.Fatalf("no-egress tool %q must remain gated (never in NotGatedTools)", name)
		}
		if !NoEgressLocalTool(name) {
			t.Fatalf("NoEgressLocalTool(%q) must report true for map member", name)
		}
	}
	// Tools that open sockets / carry a real external target stay fully
	// normalized: they must NOT be granted the no-egress exemption.
	mustNormalize := []string{"Bash", "shell_open", "shell_send", "WebFetch", "insert_assets"}
	for _, name := range mustNormalize {
		if NoEgressLocalTool(name) {
			t.Fatalf("%q opens sockets / has external targets and must stay normalized", name)
		}
	}
	// The exemption membership is identity-based, not payload-based: a hostname
	// appearing in a no-egress tool's payload is recorded data, not a connection.
	if !NoEgressLocalTool("shell_read") {
		t.Fatal("shell_read is a deterministic local read and must be exempt")
	}
}
