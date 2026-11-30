package agent

import (
	"context"
	"iter"
	"strings"

	"github.com/Autumn-27/norma/llm"
)

// ReasoningCapability 描述一个具体模型在「思考强度」参数上实际接受什么。
//
// 背景：execution profile 内部仍按通用语义把 super_heavy 解析成 "high"
// （见 execution_profile.go），UI/数据语义不变；但不同网关的 effort 词表并
// 不通用——vLLM/LiteLLM 的 qwen3.8 模型组只认 xhigh/medium/low，发 high 会
// 被直接 400 拒绝；glm/deepseek/百炼 qwen 等 switch 形态模型根本没有 effort
// 参数，只有 thinking 开关。agent 包本身没有模型注册表，这份能力由 server 侧
// 的 thinking_registry 按模型名查得后经 Config.ReasoningCap 注入。
//
// 零值（SwitchShape=false 且 EffortLevels 为空）= 能力未知：不做任何归一，
// 原样透传（保守默认，注册表过时不阻塞使用）。
type ReasoningCapability struct {
	// SwitchShape=true：模型只有 thinking.type 开/关，没有 effort 词表。
	// 任何 reasoning_effort（profile 默认值与请求级覆盖都算）在出站时丢弃。
	SwitchShape bool
	// EffortLevels 是模型支持的 effort 档位（强度档位的任意排列即可，归一
	// 时按 canonicalEffortRank 排序）。空且 SwitchShape=false = 未知 ⇒ 透传。
	EffortLevels []string
	// Default 是模型的默认档（可选）。请求值是词表外的未知字符串时回落到它；
	// 为空则回落到支持词表中的最强档（保证永不发出不被支持的值）。
	Default string
}

// canonicalEffortRank 是所有已知 effort 档位的统一强度序。各厂商词表都是它
// 的子集（Anthropic low/medium/high；qwen3.8 low/medium/xhigh；OpenAI 还多
// none/minimal/max）。就近映射需要一个跨词表可比的强度轴。
var canonicalEffortRank = map[string]int{
	"none":    0,
	"minimal": 1,
	"low":     2,
	"medium":  3,
	"high":    4,
	"xhigh":   5,
	"max":     6,
}

// NormalizeReasoningEffort 把请求想要的 effort 映射到目标模型支持的档位。
//
// 规则：
//   - 入参为空 ⇒ 空（不发送该字段）。
//   - switch 形态 ⇒ 空（模型没有 effort 参数，发了只会 400/空响应）。
//   - 能力未知（无档位表）⇒ 原样透传。
//   - 精确命中支持表（大小写不敏感）⇒ 返回表中的规范拼写。
//   - 否则按 canonicalEffortRank 取强度最近的支持档；等距时偏好更强一档
//     （如 qwen3.8：high→xhigh、max→xhigh；Anthropic：xhigh→high）。
//   - 入参是 canonical 序之外的自定义串 ⇒ Default，缺省则取最强支持档；
//     只要档位表已知，就绝不把一个不支持的值发出去。
func NormalizeReasoningEffort(effort string, cap ReasoningCapability) string {
	if effort == "" {
		return ""
	}
	if cap.SwitchShape {
		return ""
	}
	if len(cap.EffortLevels) == 0 {
		return effort // 能力未知：保守透传
	}
	want := strings.ToLower(strings.TrimSpace(effort))
	// 支持档按强度排序后建 rank 索引；精确匹配优先，保证命中时返回规范拼写。
	type ranked struct {
		level string
		rank  int
	}
	supported := make([]ranked, 0, len(cap.EffortLevels))
	seen := map[string]bool{}
	for _, lv := range cap.EffortLevels {
		name := strings.ToLower(strings.TrimSpace(lv))
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		r, ok := canonicalEffortRank[name]
		if !ok {
			// 注册表自身给了无法排序的档位：不猜测，原样透传比误映射安全。
			return effort
		}
		supported = append(supported, ranked{level: name, rank: r})
	}
	if len(supported) == 0 {
		return effort
	}
	// 插入排序即可（档位表至多 5-6 项），保持强度升序。
	for i := 1; i < len(supported); i++ {
		for j := i; j > 0 && supported[j-1].rank > supported[j].rank; j-- {
			supported[j-1], supported[j] = supported[j], supported[j-1]
		}
	}
	for _, s := range supported {
		if s.level == want {
			return s.level // 精确命中（规范拼写）
		}
	}
	wantRank, known := canonicalEffortRank[want]
	if !known {
		// 未知档位名：回落模型默认档，再不行取最强支持档。
		def := strings.ToLower(strings.TrimSpace(cap.Default))
		for _, s := range supported {
			if s.level == def {
				return s.level
			}
		}
		return supported[len(supported)-1].level
	}
	// 就近强度；等距取更强（从高强度侧找第一个距离 <= 当前最优）。
	best := supported[0]
	bestDist := absInt(best.rank - wantRank)
	for _, s := range supported[1:] {
		d := absInt(s.rank - wantRank)
		if d <= bestDist { // 等距时后遍历到的更强档覆盖 ⇒  ties prefer higher
			best, bestDist = s, d
		}
	}
	return best.level
}

func absInt(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

// effortNormalizingProvider 包在真实 llm.Provider 之外，是 effort 归一的唯一
// 出站收口：profile 默认值在 Config.NewProvider 里归一一次，每个请求的请求级
// 覆盖（execution profile / agent 思考档覆盖）在这里逐请求归一。只改
// CompletionRequest.ReasoningEffort 这一个标量，其余字段（消息/工具/开关/
// 温度/上限…）与流式语义完全不动。
type effortNormalizingProvider struct {
	inner llm.Provider
	cap   ReasoningCapability
}

// newEffortNormalizingProvider 仅在能力已知时包一层；未知能力直接返回原
// provider，零开销、零行为变化。
func newEffortNormalizingProvider(inner llm.Provider, cap ReasoningCapability) llm.Provider {
	if !cap.SwitchShape && len(cap.EffortLevels) == 0 {
		return inner
	}
	return &effortNormalizingProvider{inner: inner, cap: cap}
}

// rewrite 浅拷贝请求后只替换 effort 标量：底层切片/映射共享且只读，绝不修改
// 调用方手里的原请求（recorder/故障转移链等上游包装可能还要读它）。
func (p *effortNormalizingProvider) rewrite(req llm.CompletionRequest) llm.CompletionRequest {
	out := req
	out.ReasoningEffort = NormalizeReasoningEffort(req.ReasoningEffort, p.cap)
	return out
}

func (p *effortNormalizingProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return p.inner.Complete(ctx, p.rewrite(req))
}

func (p *effortNormalizingProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return p.inner.Stream(ctx, p.rewrite(req))
}
