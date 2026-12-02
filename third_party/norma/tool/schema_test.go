package tool

import (
	"encoding/json"
	"testing"
)

func TestCoerceIntegersNumericStringToNumber(t *testing.T) {
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"timeout_ms": map[string]any{"type": "integer"},
		},
	}
	out, err := CoerceIntegers(schema, json.RawMessage(`{"timeout_ms":"30000"}`))
	if err != nil {
		t.Fatalf("coerce: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	// JSON numbers decode to float64; assert it is numeric and the exact value.
	n, ok := got["timeout_ms"].(float64)
	if !ok || n != 30000 {
		t.Fatalf("timeout_ms should become JSON number 30000, got %#v", got["timeout_ms"])
	}
	if err := ValidateInput(schema, out); err != nil {
		t.Fatalf("coerced input must validate: %v", err)
	}
	// It must now unmarshal into a concrete int field (the Bash struct path).
	var in struct {
		TimeoutMS int `json:"timeout_ms"`
	}
	if err := json.Unmarshal(out, &in); err != nil || in.TimeoutMS != 30000 {
		t.Fatalf("int unmarshal failed: %+v err=%v", in, err)
	}
}

func TestCoerceIntegersNonNumericLeftForValidation(t *testing.T) {
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"timeout_ms": map[string]any{"type": "integer"},
		},
	}
	raw := json.RawMessage(`{"timeout_ms":"soon"}`)
	out, err := CoerceIntegers(schema, raw)
	if err != nil {
		t.Fatalf("coerce must not error: %v", err)
	}
	if string(out) != string(raw) {
		t.Fatalf("non-numeric string must be left untouched, got %s", out)
	}
	if err := ValidateInput(schema, out); err == nil {
		t.Fatal("non-numeric integer value must still be rejected by validation")
	}
}

func TestCoerceIntegersNonIntegerTypedFieldsUntouched(t *testing.T) {
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"command": map[string]any{"type": "string"},
			"flag":    map[string]any{"type": "boolean"},
		},
	}
	raw := json.RawMessage(`{"command":"12345","flag":"true"}`)
	out, _ := CoerceIntegers(schema, raw)
	if string(out) != compact(t, raw) {
		t.Fatalf("string/boolean-typed fields must not be coerced, got %s", out)
	}
}

func TestCoerceIntegersNestedAndArray(t *testing.T) {
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"meta": map[string]any{
				"type":       "object",
				"properties": map[string]any{"retries": map[string]any{"type": "integer"}},
			},
			"ports": map[string]any{
				"type":  "array",
				"items": map[string]any{"type": "integer"},
			},
		},
	}
	out, _ := CoerceIntegers(schema, json.RawMessage(`{"meta":{"retries":"3"},"ports":["80","443"]}`))
	var got struct {
		Meta  struct{ Retries float64 } `json:"meta"`
		Ports []float64                 `json:"ports"`
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.Meta.Retries != 3 || len(got.Ports) != 2 || got.Ports[0] != 80 || got.Ports[1] != 443 {
		t.Fatalf("nested/array coercion wrong: %+v", got)
	}
	if err := ValidateInput(schema, out); err != nil {
		t.Fatalf("coerced nested input must validate: %v", err)
	}
}

func TestCoerceIntegersInvalidJSONAndEmptyPassthrough(t *testing.T) {
	schema := map[string]any{"type": "object", "properties": map[string]any{"n": map[string]any{"type": "integer"}}}
	for _, raw := range []json.RawMessage{json.RawMessage(`{not json`), nil, json.RawMessage(``)} {
		out, err := CoerceIntegers(schema, raw)
		if err != nil {
			t.Fatalf("coerce must swallow parse issues (err=%v), validation owns them", err)
		}
		if string(out) != string(raw) {
			t.Fatalf("invalid/empty input must be returned unchanged, got %q", out)
		}
	}
}

func TestCoerceIntegersWhitespaceString(t *testing.T) {
	schema := map[string]any{
		"type":       "object",
		"properties": map[string]any{"n": map[string]any{"type": "integer"}},
	}
	out, _ := CoerceIntegers(schema, json.RawMessage(`{"n":"  42 "}`))
	var got map[string]any
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if n, _ := got["n"].(float64); n != 42 {
		t.Fatalf("whitespace-wrapped integer should coerce to 42, got %#v", got["n"])
	}
}

func compact(t *testing.T, raw json.RawMessage) string {
	t.Helper()
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("compact: %v", err)
	}
	b, _ := json.Marshal(v)
	return string(b)
}
