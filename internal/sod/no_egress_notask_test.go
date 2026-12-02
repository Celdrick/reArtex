package sod

import (
	"context"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/internal/sodpolicy"
)

// hotfix7：无任务上下文（聊天/仲裁通道，TaskID<=0）下，实现上不出网的本地
// 只读工具 TaskList/TaskOutput 必须放行，而能派生进程/出网/写平台的工具照旧
// fail-closed。本文件全部用纯内存装配（nil DB/Normalizer/Auditor + 替身闸门 +
// 真凭证表），不依赖测试库，故在任何环境都跑、不跳过。
//
// 安全不变式（由下列用例钉死）：
//   - 豁免只跳「任务上下文 fail-closed」与 LLM 规整；闸门五道检查照跑（替身的
//     熔断计数自增即证明 scope 按构造通过后才走到第②道），一次性凭证照铸；
//   - Monitor（spawn 任意 shell）/WebFetch（出网）/arbiter_resolve（写平台）
//     绝不进 noEgressLocalTools，无任务时仍以 scope_check_unavailable 拒绝；
//   - TaskList/TaskOutput 仍在链内（GatedTool=true，永不进 NotGatedTools）。

// noTaskChain 装一条无 DB、无规整器的链：no-egress 工具本就跳过规整，nil
// Normalizer 一旦被误触就会让测试失败（证明规整确实被跳过）。gate 是可计数的
// 全绿替身，Tokens 是真内存凭证表（放行路径必须铸得出凭证）。
func noTaskChain(t *testing.T) (*Chain, *gateStub) {
	t.Helper()
	stub := gateStubAllowAll()
	chain := NewChain(nil, ChainDeps{
		Gate:       &Gate{deps: stub},
		Tokens:     NewTokenStore(),
		AgentKeyOf: AgentKeyFromContext,
	})
	return chain, stub
}

func noTaskCtx() context.Context {
	return WithRunContext(context.Background(), RunContext{TaskID: 0, AgentKey: "worker"})
}

// TestNoEgressLocalToolMembershipHotfix7 钉住 noEgressLocalTools 的精确成员边界。
func TestNoEgressLocalToolMembershipHotfix7(t *testing.T) {
	// 两个本地只读工具入表。
	for _, name := range []string{"TaskList", "TaskOutput"} {
		if !NoEgressLocalTool(name) {
			t.Fatalf("%q 是实现上不出网的本地只读工具，必须命中 noEgressLocalTools", name)
		}
	}
	// 能起 shell / 出网 / 写平台的工具绝不入表。
	mustStayGated := []string{"Monitor", "WebFetch", "arbiter_resolve", "Bash", "shell_open", "shell_send", "insert_assets"}
	for _, name := range mustStayGated {
		if NoEgressLocalTool(name) {
			t.Fatalf("%q 能派生进程/出网/写平台，绝不能进 noEgressLocalTools", name)
		}
	}
}

// TestNoEgressLocalToolsApprovedWithoutTask 是 hotfix7 的核心行为钉：无任务上下文
// 时 TaskList/TaskOutput 仍被放行，且确实过了闸门（不是绕过闸门）。
func TestNoEgressLocalToolsApprovedWithoutTask(t *testing.T) {
	ctx := noTaskCtx()
	payloads := map[string][]byte{
		"TaskList":   []byte(`{}`),
		"TaskOutput": []byte(`{"task_id":"task_1"}`),
	}
	for name, payload := range payloads {
		name, payload := name, payload
		t.Run(name, func(t *testing.T) {
			chain, stub := noTaskChain(t)
			block, msg, _ := chain.PreToolUse(ctx, name, payload)
			if block {
				t.Fatalf("无任务的本地只读工具 %q 应放行，却被拒: %s", name, msg)
			}
			// 闸门必须真的跑过：第②道 toolCircuitState 只在 scope 按构造通过后
			// 才被调用——它自增即证明没有绕过闸门，且 scope 走了构造通过分支。
			if stub.circuitCalls == 0 {
				t.Fatalf("%q 放行但闸门未执行（熔断检查 0 次），豁免不得绕过闸门", name)
			}
			if stub.scopeCalls != 0 {
				t.Fatalf("%q 应按构造通过 scope（不查范围表），scope 查询却发生了 %d 次", name, stub.scopeCalls)
			}
		})
	}
}

// TestEgressAndShellToolsDenyWithoutTask 是反向钉：Monitor/WebFetch/arbiter_resolve
// 在无任务上下文时必须继续 fail-closed，原因码 scope_check_unavailable，且根本
// 到不了闸门（在任务上下文闸④即被拒）。
func TestEgressAndShellToolsDenyWithoutTask(t *testing.T) {
	ctx := noTaskCtx()
	cases := map[string][]byte{
		"Monitor":         []byte(`{"command":"tail -f /var/log/syslog"}`),
		"WebFetch":        []byte(`{"url":"https://example.test/x"}`),
		"arbiter_resolve": []byte(`{"conflict_id":7,"decision":"proceed"}`),
	}
	for name, payload := range cases {
		name, payload := name, payload
		t.Run(name, func(t *testing.T) {
			chain, stub := noTaskChain(t)
			block, msg, _ := chain.PreToolUse(ctx, name, payload)
			if !block {
				t.Fatalf("无任务时 %q 必须 fail-closed，却被放行", name)
			}
			if !strings.Contains(msg, sodpolicy.ReasonScopeUnavailable) {
				t.Fatalf("%q 拒绝原因应为 %q，实际消息: %s", name, sodpolicy.ReasonScopeUnavailable, msg)
			}
			// 在任务上下文闸就被拒，闸门五道检查一次都不该跑。
			if stub.circuitCalls != 0 || stub.scopeCalls != 0 || stub.quotaCalls != 0 {
				t.Fatalf("%q 应在任务上下文闸被拒、闸门不执行，实际调用 scope=%d circuit=%d quota=%d",
					name, stub.scopeCalls, stub.circuitCalls, stub.quotaCalls)
			}
		})
	}
}

// TestNoEgressGatePassesByConstructionWithoutTask 在闸门层钉死无任务时的 scope
// 理由码：链侧给的 ScopePassReason=no_egress_local 必须让 scope 按构造通过，
// 不触发任何任务级范围查询，其余四道检查照跑并最终放行。
func TestNoEgressGatePassesByConstructionWithoutTask(t *testing.T) {
	stub := gateStubAllowAll()
	gate := &Gate{deps: stub}
	in := GateInput{
		ToolName:        "TaskList",
		SourceAgent:     "worker",
		TaskID:          0, // 无任务上下文
		PayloadDigest:   CanonicalDigest([]byte(`{}`)),
		ScopePassReason: "no_egress_local",
	}
	out := gate.Evaluate(context.Background(), in)
	if out.Verdict != sodpolicy.VerdictApprove {
		t.Fatalf("无任务 no-egress 工具应放行，got verdict=%q reason=%q note=%s",
			out.Verdict, out.ReasonCode, out.Note)
	}
	if got := out.Checks["scope_check"]; got != "pass(no_egress_local)" {
		t.Fatalf("scope_check=%q 期望 pass(no_egress_local)", got)
	}
	if stub.scopeCalls != 0 {
		t.Fatalf("构造通过不得查任务范围表，scope 查询 %d 次", stub.scopeCalls)
	}
	if stub.circuitCalls == 0 {
		t.Fatal("构造通过后其余检查（熔断/额度/tier2/anomaly）必须照跑")
	}
}

// TestNoEgressLocalToolsStayGatedHotfix7 授权保持钉：TaskList/TaskOutput 仍在链内
// 受管，绝不进 sodpolicy.NotGatedTools（进了就整条绕过闸门与一次性凭证）。
func TestNoEgressLocalToolsStayGatedHotfix7(t *testing.T) {
	notGated := map[string]bool{}
	for _, n := range sodpolicy.NotGatedTools {
		notGated[n] = true
	}
	for _, name := range []string{"TaskList", "TaskOutput"} {
		if !GatedTool(name) {
			t.Fatalf("%q 必须保持受管（GatedTool=true）", name)
		}
		if notGated[name] {
			t.Fatalf("%q 绝不允许进 NotGatedTools——那会整条绕过 SoD 闸门", name)
		}
	}
}
