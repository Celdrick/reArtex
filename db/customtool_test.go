package db

import (
	"encoding/json"
	"testing"
)

// TestCustomToolCRUD exercises create/list/update/delete of a user-defined tool
// (system=false) with kind/exec/deferred. Skips when no Postgres is configured.
func TestCustomToolCRUD(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	key := "ct_test_tool"
	_ = d.DeleteCustomTool(key) // clean slate

	in := &Tool{
		Key:         key,
		Description: "test",
		Schema:      json.RawMessage(`{"type":"object","properties":{"x":{"type":"string"}}}`),
		Agents:      []string{"worker"},
		Enabled:     true,
		Kind:        "script",
		Exec:        json.RawMessage(`{"code":"print(1)"}`),
		Deferred:    true,
	}
	if err := d.CreateCustomTool(in); err != nil {
		t.Fatalf("create: %v", err)
	}
	t.Cleanup(func() { _ = d.DeleteCustomTool(key) })

	got, err := d.GetTool(key)
	if err != nil || got == nil {
		t.Fatalf("get after create: %v (nil=%v)", err, got == nil)
	}
	if got.System || got.Kind != "script" || !got.Deferred || len(got.Agents) != 1 {
		t.Fatalf("unexpected row: %+v", got)
	}

	// custom tools appear in ListCustomTools, not among system-only.
	customs, err := d.ListCustomTools()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range customs {
		if c.Key == key {
			found = true
			if c.System {
				t.Fatal("custom tool should have system=false")
			}
		}
	}
	if !found {
		t.Fatal("created tool not in ListCustomTools")
	}

	// update: change kind + disable + rebind.
	in.Kind = "command"
	in.Exec = json.RawMessage(`{"command":"echo hi"}`)
	in.Enabled = false
	in.Agents = []string{"worker", "planner"}
	in.Deferred = false
	if err := d.UpdateCustomTool(in); err != nil {
		t.Fatalf("update: %v", err)
	}
	got2, _ := d.GetTool(key)
	if got2.Kind != "command" || got2.Enabled || got2.Deferred || len(got2.Agents) != 2 {
		t.Fatalf("update not applied: %+v", got2)
	}

	// delete only removes non-system rows.
	if err := d.DeleteCustomTool(key); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if g, _ := d.GetTool(key); g != nil {
		t.Fatal("tool still present after delete")
	}
}

// TestHostToolSeedGuardsAndAdoption covers the kind=host custom-listing
// mechanism: host rows live on the custom side (system=false) but are protected
// from the custom CRUD path; seeding is first-insert only; reset keeps the host
// identity; and one-time adoption moves legacy builtin rows without losing
// operator edits. Skips when no Postgres is configured.
func TestHostToolSeedGuardsAndAdoption(t *testing.T) {
	d := openTestDB(t) // 不用 testDSN：它会 Unsetenv，污染同包后续用例
	defer d.Close()

	key := "host_test_tool"
	builtinKey := "host_adopt_test_builtin"
	shellKey := "host_adopt_test_shell"
	for _, k := range []string{key, builtinKey, shellKey} {
		_, _ = d.Exec(`DELETE FROM tools WHERE key=$1`, k)
	}
	t.Cleanup(func() {
		for _, k := range []string{key, builtinKey, shellKey} {
			_, _ = d.Exec(`DELETE FROM tools WHERE key=$1`, k)
		}
	})

	schema := json.RawMessage(`{"type":"object","properties":{"x":{"type":"string"}}}`)
	defaultAgents := json.RawMessage(`["worker"]`)
	if err := d.SeedHostTool(key, "host desc", schema, defaultAgents); err != nil {
		t.Fatalf("SeedHostTool: %v", err)
	}
	row, err := d.GetTool(key)
	if err != nil || row == nil {
		t.Fatalf("get after seed: %v (nil=%v)", err, row == nil)
	}
	if row.System || row.Kind != "host" || !row.Enabled {
		t.Fatalf("host row shape wrong: %+v", row)
	}
	// JSONB 往返会规范化空白（{"handler": "…"}），按结构比较而不是字符串相等。
	var execHandler struct {
		Handler string `json:"handler"`
	}
	if err := json.Unmarshal(row.Exec, &execHandler); err != nil || execHandler.Handler != key {
		t.Fatalf("exec must name the Go handler, got %s (err=%v)", string(row.Exec), err)
	}

	// host rows are listed on the custom side of the catalog.
	customs, err := d.ListCustomTools()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range customs {
		if c.Key == key {
			found = true
		}
	}
	if !found {
		t.Fatal("host tool missing from ListCustomTools")
	}

	// first-insert only: operator edits survive a re-seed.
	editedAgents := json.RawMessage(`["worker","pentest"]`)
	if err := d.UpdateTool(key, "edited desc", schema, editedAgents, false); err != nil {
		t.Fatalf("UpdateTool: %v", err)
	}
	if err := d.SeedHostTool(key, "host desc", schema, defaultAgents); err != nil {
		t.Fatalf("re-seed: %v", err)
	}
	row2, _ := d.GetTool(key)
	if row2.Description != "edited desc" || row2.Enabled || len(row2.Agents) != 2 || row2.Kind != "host" {
		t.Fatalf("re-seed clobbered operator edits: %+v", row2)
	}

	// custom CRUD must never touch host rows.
	if err := d.UpdateCustomTool(&Tool{Key: key, Kind: "shell", Exec: json.RawMessage(`{}`)}); err == nil {
		t.Fatal("UpdateCustomTool on a host row must fail")
	}
	if err := d.DeleteCustomTool(key); err == nil {
		t.Fatal("DeleteCustomTool on a host row must fail")
	}
	if g, _ := d.GetTool(key); g == nil || g.Kind != "host" {
		t.Fatal("host row must remain after rejected custom mutations")
	}

	// explicit reset restores code defaults while keeping system=false/host.
	resetAgents := json.RawMessage(`["auto"]`)
	if err := d.UpsertHostToolForce(key, "reset desc", schema, resetAgents); err != nil {
		t.Fatalf("UpsertHostToolForce: %v", err)
	}
	row3, _ := d.GetTool(key)
	if row3.System || row3.Kind != "host" || !row3.Enabled ||
		row3.Description != "reset desc" || len(row3.Agents) != 1 || row3.Agents[0] != "auto" {
		t.Fatalf("reset row wrong: %+v", row3)
	}

	// one-time adoption: legacy builtin row (with operator edits) moves to host
	// preserving every other column.
	if err := d.SeedTool(builtinKey, "builtin desc", schema, json.RawMessage(`["recon"]`)); err != nil {
		t.Fatalf("SeedTool: %v", err)
	}
	if err := d.UpdateTool(builtinKey, "edited builtin", schema, json.RawMessage(`["recon","goals"]`), false); err != nil {
		t.Fatalf("UpdateTool: %v", err)
	}
	if err := d.AdoptHostTools([]string{builtinKey, "no_such_key"}); err != nil {
		t.Fatalf("AdoptHostTools: %v", err)
	}
	ab, _ := d.GetTool(builtinKey)
	if ab == nil || ab.System || ab.Kind != "host" {
		t.Fatalf("adoption did not move builtin row: %+v", ab)
	}
	if ab.Description != "edited builtin" || ab.Enabled || len(ab.Agents) != 2 {
		t.Fatalf("adoption lost preserved columns: %+v", ab)
	}
	var adoptExec struct {
		Handler string `json:"handler"`
	}
	if err := json.Unmarshal(ab.Exec, &adoptExec); err != nil || adoptExec.Handler != builtinKey {
		t.Fatalf("adoption exec wrong: %s (err=%v)", string(ab.Exec), err)
	}

	// adoption is idempotent on host rows and never touches other custom kinds.
	if err := d.AdoptHostTools([]string{builtinKey}); err != nil {
		t.Fatalf("re-adopt: %v", err)
	}
	if err := d.CreateCustomTool(&Tool{Key: shellKey, Kind: "shell", Description: "sh"}); err != nil {
		t.Fatalf("CreateCustomTool: %v", err)
	}
	if err := d.AdoptHostTools([]string{shellKey}); err != nil {
		t.Fatalf("adopt shell: %v", err)
	}
	sh, _ := d.GetTool(shellKey)
	if sh == nil || sh.Kind != "shell" || sh.System {
		t.Fatalf("non-builtin row must be untouched by adoption: %+v", sh)
	}
}
