package agent

import (
	"context"
	"iter"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

// TestNormalizeReasoningEffortMapping 钉住跨词表的强度就近映射（等距偏强）。
func TestNormalizeReasoningEffortMapping(t *testing.T) {
	qwen := ReasoningCapability{EffortLevels: []string{"xhigh", "medium", "low"}, Default: "xhigh"}
	anthropic := ReasoningCapability{EffortLevels: []string{"low", "medium", "high"}, Default: "medium"}
	cases := []struct {
		name string
		in   string
		cap  ReasoningCapability
		want string
	}{
		// 线上 400 实锤的 qwen3.8 模型组：词表 xhigh/medium/low。
		{"qwen high→xhigh（400 修复）", "high", qwen, "xhigh"},
		{"qwen max→xhigh", "max", qwen, "xhigh"},
		{"qwen xhigh 精确命中", "xhigh", qwen, "xhigh"},
		{"qwen medium 精确命中", "medium", qwen, "medium"},
		{"qwen low 精确命中", "low", qwen, "low"},
		{"qwen 入参大小写/空白归一", " HIGH ", qwen, "xhigh"},
		// Anthropic 风格词表：没有 xhigh/max，向下就近到 high。
		{"anthropic xhigh→high", "xhigh", anthropic, "high"},
		{"anthropic max→high", "max", anthropic, "high"},
		{"anthropic high 精确命中", "high", anthropic, "high"},
		{"anthropic low 精确命中", "low", anthropic, "low"},
		// 能力未知：原样透传（保守默认，绝不猜测改写）。
		{"unknown 透传 high", "high", ReasoningCapability{}, "high"},
		{"unknown 透传自定义串", "ultra", ReasoningCapability{}, "ultra"},
		// 空 effort 恒为空（不发送该字段）。
		{"empty 恒空（qwen）", "", qwen, ""},
		{"empty 恒空（unknown）", "", ReasoningCapability{}, ""},
		// 词表外的自定义档位：回落默认档，缺省取最强档——绝不发出不支持的值。
		{"qwen 未知档位回落 default", "ultra", qwen, "xhigh"},
		{"无 default 时未知档位回落最强", "ultra",
			ReasoningCapability{EffortLevels: []string{"low", "medium"}}, "medium"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := NormalizeReasoningEffort(tc.in, tc.cap); got != tc.want {
				t.Fatalf("NormalizeReasoningEffort(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

// TestNormalizeReasoningEffortSwitchShape switch 形态（glm/deepseek/百炼
// qwen）没有 effort 参数：无论 profile 默认还是请求级 effort 都必须丢弃。
func TestNormalizeReasoningEffortSwitchShape(t *testing.T) {
	switchCap := ReasoningCapability{SwitchShape: true}
	for _, in := range []string{"", "low", "medium", "high", "xhigh", "max"} {
		if got := NormalizeReasoningEffort(in, switchCap); got != "" {
			t.Fatalf("switch 形态必须丢弃 effort %q，实际得到 %q", in, got)
		}
	}
}

// captureProvider 是记录入参的 llm.Provider 替身，Complete 与 Stream 共用一份
// 请求快照，便于断言包装器只改 ReasoningEffort 而不动其它字段。
type captureProvider struct {
	completes []llm.CompletionRequest
	streams   []llm.CompletionRequest
}

func (p *captureProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.completes = append(p.completes, req)
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("ok")}}, "end_turn", llm.Usage{}, nil
}

func (p *captureProvider) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.streams = append(p.streams, req)
	return func(yield func(llm.StreamEvent, error) bool) {
		yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "ok"}, nil)
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func sampleRequest(effort string) llm.CompletionRequest {
	temp := 0.7
	return llm.CompletionRequest{
		System:          []string{"sys"},
		Messages:        []llm.Message{llm.UserText("hi")},
		MaxTokens:       4096,
		Temperature:     &temp,
		Stop:            []string{"###"},
		Thinking:        "enabled",
		ReasoningEffort: effort,
		DynamicBoundary: 1,
	}
}

// assertOnlyEffortChanged 校验除 ReasoningEffort 外的字段逐字段保留。
func assertOnlyEffortChanged(t *testing.T, in, got llm.CompletionRequest, wantEffort string) {
	t.Helper()
	if got.ReasoningEffort != wantEffort {
		t.Fatalf("ReasoningEffort = %q, want %q", got.ReasoningEffort, wantEffort)
	}
	if got.MaxTokens != in.MaxTokens || got.Thinking != in.Thinking ||
		got.DynamicBoundary != in.DynamicBoundary || len(got.Stop) != len(in.Stop) ||
		got.Stop[0] != in.Stop[0] || got.Temperature == nil || *got.Temperature != *in.Temperature ||
		len(got.System) != len(in.System) || got.System[0] != in.System[0] ||
		len(got.Messages) != len(in.Messages) || got.Messages[0].Role != in.Messages[0].Role {
		t.Fatalf("非 effort 字段被改动：\n in=%+v\n got=%+v", in, got)
	}
}

// TestEffortNormalizingProviderRewrite 包装器必须在 Complete 与 Stream 两条
// 通道上都重写请求级 ReasoningEffort（含 switch 丢弃），且原请求不被修改、
// 其余字段保持不变、流式事件原样透传。
func TestEffortNormalizingProviderRewrite(t *testing.T) {
	qwen := ReasoningCapability{EffortLevels: []string{"xhigh", "medium", "low"}, Default: "xhigh"}

	t.Run("effort shape Complete+Stream", func(t *testing.T) {
		inner := &captureProvider{}
		wrapped := newEffortNormalizingProvider(inner, qwen)
		req := sampleRequest("high") // 模拟 super_heavy 的请求级 high
		if _, _, _, err := wrapped.Complete(context.Background(), req); err != nil {
			t.Fatal(err)
		}
		// 耗尽 Stream 迭代器，确保包装器不破坏流式语义。
		for ev, err := range wrapped.Stream(context.Background(), req) {
			if err != nil {
				t.Fatal(err)
			} else if ev.Type == llm.SEMessageStop {
				break
			}
		}
		if len(inner.completes) != 1 || len(inner.streams) != 1 {
			t.Fatalf("内层调用计数 complete=%d stream=%d", len(inner.completes), len(inner.streams))
		}
		assertOnlyEffortChanged(t, req, inner.completes[0], "xhigh")
		assertOnlyEffortChanged(t, req, inner.streams[0], "xhigh")
		// 调用方手里的原请求必须原样不动（上游 recorder/故障转移链可能还要读）。
		if req.ReasoningEffort != "high" {
			t.Fatalf("原请求被改写：%q", req.ReasoningEffort)
		}
	})

	t.Run("switch shape strips on both channels", func(t *testing.T) {
		inner := &captureProvider{}
		wrapped := newEffortNormalizingProvider(inner, ReasoningCapability{SwitchShape: true})
		req := sampleRequest("max")
		if _, _, _, err := wrapped.Complete(context.Background(), req); err != nil {
			t.Fatal(err)
		}
		for range wrapped.Stream(context.Background(), req) {
		}
		if inner.completes[0].ReasoningEffort != "" || inner.streams[0].ReasoningEffort != "" {
			t.Fatalf("switch 形态必须清空 effort：complete=%q stream=%q",
				inner.completes[0].ReasoningEffort, inner.streams[0].ReasoningEffort)
		}
		assertOnlyEffortChanged(t, req, inner.completes[0], "")
	})

	t.Run("unknown capability is not wrapped", func(t *testing.T) {
		inner := &captureProvider{}
		// 能力未知 ⇒ 返回原 provider 实例，零包装、零行为变化。
		if got := newEffortNormalizingProvider(inner, ReasoningCapability{}); got != llm.Provider(inner) {
			t.Fatalf("未知能力应原样返回内层 provider，实际包了一层 %T", got)
		}
	})
}
