package tool

import (
	"encoding/json"
	"testing"
)

// encoded mirrors what the harness hands PostToolUse: the JSON-marshaled text
// from Result.Flatten().
func encoded(t *testing.T, s string) []byte {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return b
}

func TestIsToolInfrastructureFailureBash(t *testing.T) {
	cases := []struct {
		name   string
		result []byte
		want   bool
	}{
		{"curl exit 56 is command data", encoded(t, "Error: Command exited: [exit code 56] curl: Recv failure"), false},
		{"generic non-zero exit is command data", encoded(t, "Error: [exit code 1] grep found nothing"), false},
		{"spawn failure is infrastructure", encoded(t, "Error: [failed to run: fork/exec /bin/bash: no such file]"), true},
		{"hard timeout is infrastructure", encoded(t, "Error: [command timed out after 30000ms]"), true},
		{"raw (unencoded) exit marker still classified", []byte("Error: [exit code 2]"), false},
		{"unrecognized error shape fails safe (counts)", encoded(t, "Error: something entirely unexpected"), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsToolInfrastructureFailure("Bash", tc.result, true); got != tc.want {
				t.Fatalf("Bash %q: got infra=%v want %v", tc.name, got, tc.want)
			}
		})
	}
}

func TestIsToolInfrastructureFailureWebFetch(t *testing.T) {
	// HTTP statuses surface as non-error text; every IsError is transport/proxy.
	if !IsToolInfrastructureFailure("WebFetch", encoded(t, "Error: dial tcp: i/o timeout"), true) {
		t.Fatal("WebFetch transport error must count as infrastructure")
	}
	if !IsToolInfrastructureFailure("WebFetch", encoded(t, "Error: proxy CONNECT failed"), true) {
		t.Fatal("any WebFetch IsError must count as infrastructure")
	}
	if IsToolInfrastructureFailure("WebFetch", encoded(t, "[404 Not Found] no body"), false) {
		t.Fatal("non-error WebFetch result must never count")
	}
}

func TestIsToolInfrastructureFailureShellSend(t *testing.T) {
	if !IsToolInfrastructureFailure("shell_send", encoded(t, "Error: 写入失败: broken pipe"), true) {
		t.Fatal("PTY write I/O failure must count as infrastructure")
	}
	for _, txt := range []string{
		"Error: 会话不存在: s_123",
		"Error: 会话已结束(exit 0)，用 shell_read 读取尾部输出或 shell_close",
		"Error: 没有可发送的输入(text/submit/keys/hex/paste 至少给一个)",
	} {
		if IsToolInfrastructureFailure("shell_send", encoded(t, txt), true) {
			t.Fatalf("model-usage/session error must NOT trip breaker: %q", txt)
		}
	}
}

func TestIsToolInfrastructureFailureUnknownFailsSafe(t *testing.T) {
	if !IsToolInfrastructureFailure("SomeNewTool", encoded(t, "Error: boom"), true) {
		t.Fatal("unknown tool errors must count (fail-safe default)")
	}
}

func TestIsToolInfrastructureFailureNonErrorNeverCounts(t *testing.T) {
	// Even if a success result happened to contain a marker substring.
	for _, name := range []string{"Bash", "WebFetch", "shell_send", "X"} {
		if IsToolInfrastructureFailure(name, encoded(t, "[exit code 7] 写入失败"), false) {
			t.Fatalf("%s: non-error result must never be a tool failure", name)
		}
	}
}
