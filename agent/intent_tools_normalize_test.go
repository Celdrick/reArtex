package agent

// hotfix5 规整器回归：任务 13 的坏数据形状（predicted_tools 里的
// ExecuteExtraTool + predicted_actions 里的中文「调用 rotate_task_proxy(…)」）
// 必须被确定性改写成直接工具名；未注入权威集合时保持透传。

import (
	"reflect"
	"testing"
)

func TestNormalizePredictedTools(t *testing.T) {
	saved := DirectToolNameLookup
	t.Cleanup(func() { DirectToolNameLookup = saved })
	DirectToolNameLookup = func() map[string]bool {
		return map[string]bool{
			"rotate_task_proxy": true,
			"clear_task_proxy":  true,
			"Bash":              true,
		}
	}

	cases := []struct {
		name    string
		tools   []string
		actions []string
		want    []string
	}{
		{
			name:    "intent-1904 shape: wrapper replaced from action text",
			tools:   []string{"ExecuteExtraTool", "Bash"},
			actions: []string{"调用 rotate_task_proxy(target_host=218.95.2.161:9091) 轮换任务出口", "普通 curl 串行重试"},
			want:    []string{"rotate_task_proxy", "Bash"},
		},
		{
			name:    "wrapper with no resolvable direct tool is dropped, others kept",
			tools:   []string{"ExecuteExtraTool", "Bash"},
			actions: []string{"先观察日志再决定"},
			want:    []string{"Bash"},
		},
		{
			name:    "dedupe is order-stable",
			tools:   []string{"ExecuteExtraTool", "Bash", "rotate_task_proxy"},
			actions: []string{"调用 rotate_task_proxy(x) 换出口"},
			want:    []string{"rotate_task_proxy", "Bash"},
		},
		{
			name:    "unknown names pass through untouched",
			tools:   []string{"mcp__playwright__click", "some_future_tool"},
			actions: nil,
			want:    []string{"mcp__playwright__click", "some_future_tool"},
		},
		{
			name:    "multiple action-resolved direct tools",
			tools:   []string{"ExecuteExtraTool"},
			actions: []string{"先 clear_task_proxy(h=x) 再 rotate_task_proxy(h=y)"},
			want:    []string{"clear_task_proxy", "rotate_task_proxy"},
		},
		{
			name:    "empty input",
			tools:   nil,
			actions: nil,
			want:    nil,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := normalizePredictedTools(c.tools, c.actions)
			if !reflect.DeepEqual(got, c.want) {
				t.Fatalf("got %v, want %v", got, c.want)
			}
		})
	}
}

// TestNormalizePredictedToolsNoLookup 未注入权威集合 ⇒ 整体透传（含包装器名），
// 极简宿主/旧测试环境行为不变。
func TestNormalizePredictedToolsNoLookup(t *testing.T) {
	saved := DirectToolNameLookup
	t.Cleanup(func() { DirectToolNameLookup = saved })
	DirectToolNameLookup = nil

	in := []string{"ExecuteExtraTool", "Bash"}
	got := normalizePredictedTools(in, []string{"调用 rotate_task_proxy(x)"})
	if !reflect.DeepEqual(got, in) {
		t.Fatalf("nil lookup must pass through, got %v", got)
	}

	// 注入了但集合为空，同样透传。
	DirectToolNameLookup = func() map[string]bool { return nil }
	if got = normalizePredictedTools(in, nil); !reflect.DeepEqual(got, in) {
		t.Fatalf("empty lookup must pass through, got %v", got)
	}
}

// TestNormalizePredictedToolsDoesNotMutateInput 规整不能改调用方的底层切片
// （addOneIntent 先规整、其余字段仍引用原结构）。
func TestNormalizePredictedToolsDoesNotMutateInput(t *testing.T) {
	saved := DirectToolNameLookup
	t.Cleanup(func() { DirectToolNameLookup = saved })
	DirectToolNameLookup = func() map[string]bool { return map[string]bool{"Bash": true} }

	in := []string{"ExecuteExtraTool", "Bash"}
	_ = normalizePredictedTools(in, nil)
	if in[0] != "ExecuteExtraTool" || in[1] != "Bash" {
		t.Fatalf("input slice mutated: %v", in)
	}
}
