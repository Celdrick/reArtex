package sod

import (
	"context"
	"errors"
	"testing"

	"github.com/Autumn-27/norma/llm"

	"github.com/Autumn-27/artex/internal/sodpolicy"
)

// retryChain builds a chain whose only meaningful dep is a normalizer backed by
// a scripted provider, plus a fresh cache so every call misses and reaches the
// model (and thus the retry logic).
func retryChain(t *testing.T, p *fakeProvider) *Chain {
	t.Helper()
	n := newTestNormalizer(t, p)
	return NewChain(nil, ChainDeps{
		Normalizer: n,
		Cache:      NewCache(8, "normalizer-retry-test"),
	})
}

func retryCall() chainCall {
	return chainCall{
		toolName:      "Bash",
		payload:       []byte(`{"command":"curl https://example.test"}`),
		payloadDigest: "deadbeef",
		scopeDigest:   "cafef00d",
	}
}

// TestNormalizeRetriesEmptyResponse: a zero-tool-use turn is the transient
// ErrNormalizerEmpty subclass and must be retried exactly once (two total
// attempts), then still fail closed with the malformed-family error.
func TestNormalizeRetriesEmptyResponse(t *testing.T) {
	if sodpolicy.NormalizerTransientRetries != 1 {
		t.Fatalf("retry constant changed: got %d, test assumes 1 (2 total attempts)", sodpolicy.NormalizerTransientRetries)
	}
	p := &fakeProvider{events: []llm.StreamEvent{{Type: llm.SEMessageStop}}}
	chain := retryChain(t, p)

	_, _, _, err := chain.normalize(context.Background(), retryCall())
	if err == nil {
		t.Fatal("persistent empty response must still deny (fail closed)")
	}
	if !errors.Is(err, ErrNormalizerEmpty) || !errors.Is(err, ErrNormalizerMalformed) {
		t.Fatalf("want ErrNormalizerEmpty (⊂ malformed), got %v", err)
	}
	if p.calls != 2 {
		t.Fatalf("empty response should be retried once (2 attempts), provider calls=%d", p.calls)
	}
}

// TestNormalizeRetriesUnavailable: provider transport errors are transient and
// get the same single bounded retry, then deny.
func TestNormalizeRetriesUnavailable(t *testing.T) {
	p := &fakeProvider{err: errors.New("upstream connection reset")}
	chain := retryChain(t, p)

	_, _, _, err := chain.normalize(context.Background(), retryCall())
	if !errors.Is(err, ErrNormalizerUnavailable) {
		t.Fatalf("want ErrNormalizerUnavailable, got %v", err)
	}
	if p.calls != 2 {
		t.Fatalf("unavailable should be retried once (2 attempts), provider calls=%d", p.calls)
	}
}

// TestNormalizeHardMalformedNotRetried: a structurally wrong answer (model
// called the wrong tool) cannot improve on replay — it must fail on the first
// attempt with no extra model call.
func TestNormalizeHardMalformedNotRetried(t *testing.T) {
	p := &fakeProvider{events: toolUseEvents("not_the_contract_tool", `{}`)}
	chain := retryChain(t, p)

	_, _, _, err := chain.normalize(context.Background(), retryCall())
	if !errors.Is(err, ErrNormalizerMalformed) {
		t.Fatalf("want hard ErrNormalizerMalformed, got %v", err)
	}
	if errors.Is(err, ErrNormalizerEmpty) {
		t.Fatal("wrong-tool answer is a hard malformed, not the transient empty subclass")
	}
	if p.calls != 1 {
		t.Fatalf("hard malformed must NOT be retried, provider calls=%d", p.calls)
	}
}

// TestNormalizeNoRetryOnSuccess: a well-formed answer returns on the first call.
func TestNormalizeNoRetryOnSuccess(t *testing.T) {
	p := &fakeProvider{events: toolUseEvents("emit_structured_intent",
		intentJSON("command_execution", "example.test"))}
	chain := retryChain(t, p)

	res, _, _, err := chain.normalize(context.Background(), retryCall())
	if err != nil {
		t.Fatalf("valid normalize should succeed: %v", err)
	}
	if p.calls != 1 {
		t.Fatalf("success must not retry, provider calls=%d", p.calls)
	}
	if res.StructuredIntent.Executable != "curl" {
		t.Fatalf("expected parsed intent executable=curl, got %q", res.StructuredIntent.Executable)
	}
}
