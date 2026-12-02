package agent

// hotfix5：ExecuteExtraTool 误路由防护的装配层回归。DirectTools 必须精确等于
// 该 agent 最终工具面（base/extra 经 ToolResolve 与角色过滤之后）减去 deferred
// 名单——这样 norma 包装器才能把「直接工具误走包装器」拦成「请直接调用」，
// 而不是永远不可能成立的「加载技能解锁」。

import (
	"context"
	"encoding/json"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

func assemblyDummyTool(name string) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        name,
		Description: "dummy " + name,
		Schema:      map[string]any{"type": "object"},
		Run: func(_ context.Context, _ json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return actool.Text("ok:" + name), nil
		},
	})
}

// TestAugmentToolsDerivesDirectSet worker 不收敛：直接工具全部进 DirectTools，
// deferred 名字被排除（它们的 schema 本就藏起来，只能走包装器）。
func TestAugmentToolsDerivesDirectSet(t *testing.T) {
	savedAug, savedResolve, savedFinding := ToolAugment, ToolResolve, FindingTrafficBindingEnabled
	ToolAugment, ToolResolve, FindingTrafficBindingEnabled = nil, nil, nil
	t.Cleanup(func() {
		ToolAugment, ToolResolve, FindingTrafficBindingEnabled = savedAug, savedResolve, savedFinding
	})

	base := []actool.CoreTool{
		assemblyDummyTool("rotate_task_proxy"),
		assemblyDummyTool("clear_task_proxy"),
		assemblyDummyTool("Bash"),
	}
	// Simulate the MCP/deferred lane: one extra visible tool plus one deferred.
	ToolAugment = func(_ context.Context, _ string) ([]actool.CoreTool, DeferredInfo, func()) {
		return []actool.CoreTool{assemblyDummyTool("mcp__s__visible")},
			DeferredInfo{Deferred: []string{"mcp__s__hidden"}, GlobalNames: []string{"mcp__s__hidden"}},
			func() {}
	}

	out, def, cleanup := AugmentTools(context.Background(), "worker", base)
	defer cleanup()

	gotNames := map[string]bool{}
	for _, tl := range out {
		gotNames[tl.Name()] = true
	}
	for _, name := range []string{"rotate_task_proxy", "clear_task_proxy", "Bash", "mcp__s__visible"} {
		if !gotNames[name] {
			t.Fatalf("worker 最终工具面缺 %s: %v", name, gotNames)
		}
	}

	direct := map[string]bool{}
	for _, n := range def.DirectTools {
		direct[n] = true
	}
	for _, name := range []string{"rotate_task_proxy", "clear_task_proxy", "Bash", "mcp__s__visible"} {
		if !direct[name] {
			t.Fatalf("DirectTools 缺直接工具 %s: %v", name, def.DirectTools)
		}
	}
	if direct["mcp__s__hidden"] {
		t.Fatalf("deferred 工具不得进 DirectTools: %v", def.DirectTools)
	}
}

// TestAugmentToolsDirectSetRespectsRoleFilter planner 被白名单收敛：被角色闸
// 剥掉的工具既不在最终工具面，也不得出现在 DirectTools 里（否则包装器会给模型
// 一个它其实调不到的「直接调用」建议）。
func TestAugmentToolsDirectSetRespectsRoleFilter(t *testing.T) {
	savedAug, savedResolve, savedFinding := ToolAugment, ToolResolve, FindingTrafficBindingEnabled
	ToolAugment, ToolResolve, FindingTrafficBindingEnabled = nil, nil, nil
	t.Cleanup(func() {
		ToolAugment, ToolResolve, FindingTrafficBindingEnabled = savedAug, savedResolve, savedFinding
	})

	base := []actool.CoreTool{
		assemblyDummyTool("rotate_task_proxy"), // 不在 plannerToolAllow
		assemblyDummyTool("add_intent"),        // 在 plannerToolAllow
	}
	out, def, cleanup := AugmentTools(context.Background(), "planner", base)
	defer cleanup()

	gotNames := map[string]bool{}
	for _, tl := range out {
		gotNames[tl.Name()] = true
	}
	if gotNames["rotate_task_proxy"] {
		t.Fatal("planner 工具面不应含 rotate_task_proxy")
	}
	if !gotNames["add_intent"] {
		t.Fatal("planner 工具面应保留白名单内的 add_intent")
	}
	for _, n := range def.DirectTools {
		if n == "rotate_task_proxy" {
			t.Fatalf("被角色过滤的工具不得进 DirectTools: %v", def.DirectTools)
		}
	}
}
