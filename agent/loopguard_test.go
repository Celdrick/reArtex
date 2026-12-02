package agent

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

// loopguard 单测（0.15.34）：3× 硬拦 + 消息升级纪律钉死。
func TestLoopGuardBlocksThirdIdenticalCall(t *testing.T) {
	g := NewLoopGuard()
	input := []byte(`{"command":"curl http://x","flag":1,"ts":123}`) // ts 在值里，签名含它
	v := g.Observe("Bash", input)
	if v.Block {
		t.Fatal("第 1 次不应拦")
	}
	v = g.Observe("Bash", input)
	if v.Block {
		t.Fatal("第 2 次不应拦")
	}
	v = g.Observe("Bash", input)
	if !v.Block {
		t.Fatal("第 3 次相同调用应拦")
	}
	if !strings.Contains(v.Message, "换方法") {
		t.Fatalf("拦截消息应给换策略指引: %q", v.Message)
	}
}

func TestLoopGuardSignatureIsParameterOrderInsensitive(t *testing.T) {
	// 键序不同的等价参数 → 同一签名 → 计数累计（键序变换不构成「换了方法」）。
	g := NewLoopGuard()
	a := []byte(`{"command":"curl http://x","flag":1}`)
	b := []byte(`{"flag":1,"command":"curl http://x"}`)
	g.Observe("Bash", a)
	g.Observe("Bash", b)
	v := g.Observe("Bash", a)
	if !v.Block {
		t.Fatal("键序不同的等价参数应计入同一签名并触发拦截")
	}
}

func TestLoopGuardDifferentCallsNotBlocked(t *testing.T) {
	// 换参数 = 新签名：渗透工作流的正常迭代不受影响。
	g := NewLoopGuard()
	base := []byte(`{"command":"curl http://x?id=1"}`)
	for i := 2; i <= 10; i++ {
		in := []byte(`{"command":"curl http://x?id=` + string(rune('0'+i)) + `"}`)
		_ = base
		if v := g.Observe("Bash", in); v.Block {
			t.Fatalf("不同参数不应被拦（i=%d）", i)
		}
	}
}

func TestLoopGuardEscalatesAfterRepeatedBlocks(t *testing.T) {
	g := NewLoopGuard()
	in := []byte(`{"command":"same"} `)
	in = []byte(`{"command":"same"}`)
	var last LoopVerdict
	for i := 0; i < 6; i++ {
		last = g.Observe("Bash", in)
	}
	if !last.Block {
		t.Fatal("持续重复应持续拦截")
	}
	if !strings.Contains(last.Message, "收尾") {
		t.Fatalf("累计拦截后消息应升级为收尾指引: %q", last.Message)
	}
}

func TestLoopGuardRunnerPassesThroughToInner(t *testing.T) {
	// 未达阈值时透传内层：内层的拒绝结果原样上抛，loopguard 不改写不吞掉。
	inner := &stubHookRunner{blockMsg: "sod deny"}
	r := NewLoopGuardRunner(inner, NewLoopGuard())
	block, msg, _ := r.PreToolUse(t.Context(), "Bash", []byte(`{"command":"a"}`))
	if !block || msg != "sod deny" {
		t.Fatalf("内层拒绝应原样透传（loopguard 未拦）: %v %q", block, msg)
	}
	// 第二次相同调用：loopguard 仍未达 3×，仍透传内层（内层被调两次）。
	block, msg, _ = r.PreToolUse(t.Context(), "Bash", []byte(`{"command":"a"}`))
	if !block || msg != "sod deny" || inner.calls != 2 {
		t.Fatalf("透传应继续到内层（calls=%d）: %v %q", inner.calls, block, msg)
	}
}

func TestLoopGuardRunnerBlocksBeforeInner(t *testing.T) {
	inner := &stubHookRunner{}
	r := NewLoopGuardRunner(inner, NewLoopGuard())
	for i := 0; i < 3; i++ {
		r.PreToolUse(t.Context(), "Bash", []byte(`{"command":"loop"}`))
	}
	block, msg, _ := r.PreToolUse(t.Context(), "Bash", []byte(`{"command":"loop"}`))
	if !block || !strings.Contains(msg, "loopguard") {
		t.Fatalf("阈值达到后应拦且消息来自 loopguard: %v %q", block, msg)
	}
}

// TestLoopGuardTerminalAfterHardCap 钉死硬上限语义：累计拦截在
// LoopGuardTerminalAfter(8) 之前不终态；达到第 8 次拦截时返回 Terminal=true，
// 且 Block 仍为 true（本次调用本身也不下发）。
func TestLoopGuardTerminalAfterHardCap(t *testing.T) {
	g := NewLoopGuard()
	in := []byte(`{"command":"spin"}`)
	var v LoopVerdict
	// 前两次放行（不计拦截），随后每次相同调用都被拦。跑到硬上限。
	for range LoopGuardTerminalAfter + LoopGuardBlockThreshold - 1 {
		v = g.Observe("Bash", in)
	}
	if !v.Block || !v.Terminal {
		t.Fatalf("达到硬上限应同时 Block+Terminal: block=%v terminal=%v", v.Block, v.Terminal)
	}
	if !strings.Contains(v.Message, "blocked") {
		t.Fatalf("终态消息应说明意图转 blocked: %q", v.Message)
	}
	// 再观察一次：保持终态（不会退回普通拦截）。
	v2 := g.Observe("Bash", in)
	if !v2.Terminal {
		t.Fatal("越过硬上限后应持续终态")
	}
}

// TestLoopGuardNotTerminalBeforeCap 确认硬上限-1 次拦截仍只是普通升级拦截，
// 不提前终态（避免一次正常撞墙就误杀整个 run）。
func TestLoopGuardNotTerminalBeforeCap(t *testing.T) {
	g := NewLoopGuard()
	in := []byte(`{"command":"spin"}`)
	var v LoopVerdict
	for range LoopGuardTerminalAfter + LoopGuardBlockThreshold - 2 {
		v = g.Observe("Bash", in)
	}
	if !v.Block {
		t.Fatal("硬上限-1 次仍应处于拦截态")
	}
	if v.Terminal {
		t.Fatal("硬上限-1 次不应终态")
	}
}

// TestLoopGuardRunnerTerminalCancelsRun 验证注入了 run cancel 的 runner 在终态
// 时用具名原因 AbortLoopGuardTerminal 取消 work context，同时仍返回 block=true。
func TestLoopGuardRunnerTerminalCancelsRun(t *testing.T) {
	ctx, cancel := context.WithCancelCause(t.Context())
	inner := &stubHookRunner{}
	r := NewLoopGuardRunner(inner, NewLoopGuard()).WithRunCancel(cancel)
	in := []byte(`{"command":"spin"}`)
	var block bool
	for range LoopGuardTerminalAfter + LoopGuardBlockThreshold - 1 {
		block, _, _ = r.PreToolUse(ctx, "Bash", in)
	}
	if !block {
		t.Fatal("终态当次仍应拦截")
	}
	if ctx.Err() == nil {
		t.Fatal("终态应已取消 work context")
	}
	if !errors.Is(context.Cause(ctx), AbortLoopGuardTerminal) {
		t.Fatalf("取消原因应为 AbortLoopGuardTerminal，实际 %v", context.Cause(ctx))
	}
	// 前两次未达拦截阈值，会透传内层；进入拦截/终态后不再下发。
	if inner.calls != LoopGuardBlockThreshold-1 {
		t.Fatalf("仅自由放行的 %d 次可下发内层，实际 inner calls=%d", LoopGuardBlockThreshold-1, inner.calls)
	}
}

// TestLoopGuardRunnerWithoutCancelStaysBlockOnly 保持向后兼容：未注入 cancel 时
// 硬上限只回拦截消息，不 panic、不取消任何 context（旧装配/单测行为）。
func TestLoopGuardRunnerWithoutCancelStaysBlockOnly(t *testing.T) {
	inner := &stubHookRunner{}
	r := NewLoopGuardRunner(inner, NewLoopGuard()) // 无 WithRunCancel
	in := []byte(`{"command":"spin"}`)
	var block bool
	for range LoopGuardTerminalAfter + LoopGuardBlockThreshold - 1 {
		block, _, _ = r.PreToolUse(t.Context(), "Bash", in)
	}
	if !block {
		t.Fatal("无 cancel 也应保持硬拦截")
	}
}

// TestLoopGuardFreshInstanceResetsCounters 确认每个 run 新建的 guard 计数器归零，
// 上一个 run 的空转不连累新 run（NewLoopGuard 每意图一次）。
func TestLoopGuardFreshInstanceResetsCounters(t *testing.T) {
	first := NewLoopGuard()
	in := []byte(`{"command":"spin"}`)
	for range LoopGuardTerminalAfter + LoopGuardBlockThreshold - 1 {
		first.Observe("Bash", in)
	}
	if v := first.Observe("Bash", in); !v.Terminal {
		t.Fatal("前置 guard 应已终态")
	}
	fresh := NewLoopGuard()
	v := fresh.Observe("Bash", in)
	if v.Block || v.Terminal {
		t.Fatalf("新建 guard 必须清零: block=%v terminal=%v", v.Block, v.Terminal)
	}
}

// stubHookRunner 是测试桩（记录调用并可返回固定拦截消息）。
type stubHookRunner struct {
	blockMsg string
	calls    int
}

func (s *stubHookRunner) PreToolUse(_ context.Context, _ string, _ []byte) (bool, string, []byte) {
	s.calls++
	if s.blockMsg != "" {
		return true, s.blockMsg, nil
	}
	return false, "", nil
}

func (s *stubHookRunner) PostToolUse(context.Context, string, []byte, []byte, bool) {}

func (s *stubHookRunner) Stop(context.Context, []llm.Message) (bool, []string, string) {
	return false, nil, ""
}
