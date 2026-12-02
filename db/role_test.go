package db

import (
	"strings"
	"testing"
)

// TestBuildSchemaPresenceSQLOneRowPerTable pins the half-schema probe shape.
// The historical `VALUES ('a','b',…)` form emitted a single N-column row while
// `AS core(name)` only names column 1, so core.name was always the first table
// and the count could never exceed 1 of N — a half-applied schema looked
// complete. The fix emits one row PER table.
func TestBuildSchemaPresenceSQLOneRowPerTable(t *testing.T) {
	tables := []string{"companies", "assets", "tasks", "sod_decisions"}
	sql := buildSchemaPresenceSQL(tables)

	// Every table must appear as its own parenthesised row.
	for _, name := range tables {
		row := "('" + name + "')"
		if !strings.Contains(sql, row) {
			t.Fatalf("missing per-table row %s in SQL:\n%s", row, sql)
		}
	}

	// The buggy single-row-of-many-columns shape must be gone: no two quoted
	// table names inside the same parenthesised group.
	if strings.Contains(sql, "('companies', 'assets')") {
		t.Fatalf("SQL still uses the single multi-column VALUES row:\n%s", sql)
	}

	// Rows are comma-joined inside one VALUES list, and the to_regclass guard
	// references the named column core.name.
	if strings.Count(sql, "), (") != len(tables)-1 {
		t.Fatalf("want %d comma-separated rows, SQL:\n%s", len(tables), sql)
	}
	if !strings.Contains(sql, "AS core(name)") ||
		!strings.Contains(sql, "to_regclass('public.' || core.name)") {
		t.Fatalf("probe must keep the core.name to_regclass guard:\n%s", sql)
	}
}

func TestBuildSchemaPresenceSQLEscapesQuotes(t *testing.T) {
	sql := buildSchemaPresenceSQL([]string{"weird'name"})
	if !strings.Contains(sql, "('weird''name')") {
		t.Fatalf("single quotes in table names must be doubled, got:\n%s", sql)
	}
}

// TestCoreSchemaPresenceProbeCoversAllDeclaredTables guards against the probe
// list silently shrinking: the assembled SQL must mention every probe table.
func TestCoreSchemaPresenceProbeCoversAllDeclaredTables(t *testing.T) {
	for _, name := range schemaProbeTables {
		if !strings.Contains(coreSchemaPresenceSQL, "('"+name+"')") {
			t.Fatalf("core probe SQL missing table %q", name)
		}
	}
}
