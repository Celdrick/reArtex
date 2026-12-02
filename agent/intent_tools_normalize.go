package agent

// hotfix5：predicted_tools 误路由规整。
//
// 任务 13 的真实坏数据：planner 看不到 rotate_task_proxy（角色白名单不含它），
// 却把它写进了预测——而且包成 "ExecuteExtraTool"（一个永远不该作为预测工具名
// 出现的访问器名字），predicted_actions 里又用中文写了「调用 rotate_task_proxy(…)」。
// 下游（矛盾检测、探索节点 payload）于是把 ExecuteExtraTool 当成一个真实工具名
// 传播，模型后续会话照着这个名字发起包装器调用，撞进不可能通过的解锁检查。
//
// 规整是确定性的（无 LLM）：服务端注入一份「直接工具名」权威集合（DB 工具表 +
// host/内置目录），写意图前把包装器名字替换成它实际指向的直接工具名；集合未注入
// 时原样返回（测试与极简宿主保持旧行为）。

import (
	"regexp"
	"strings"
)

// DirectToolNameLookup 返回当前已知的【直接工具】名集合（非 deferred/MCP、模型
// 可按名直接调用的工具）。服务端在启动/重建时从 DB 工具表与 host 工具目录注入；
// nil 表示宿主未提供权威集合，规整器退化为透传。
var DirectToolNameLookup func() map[string]bool

// ExecuteExtraToolName 与 norma 的访问器同名常量，避免 agent 包为一个字符串
// 引入对 norma 常量的隐式依赖漂移。
const predictedWrapperName = "ExecuteExtraTool"

// 动作文本里的工具调用形态：name( ，name 前必须是非标识符字符（行首/空白/中文
// 标点），避免把 xxx_rotate( 误切成 rotate(。工具名字符集与目录 key 口径一致。
var actionToolCallRe = regexp.MustCompile(`(?:^|[^A-Za-z0-9_])([A-Za-z][A-Za-z0-9_]{1,127})\(`)

// normalizePredictedTools 规整 planner 预测的工具名：
//   - 包装器名 ExecuteExtraTool 不直接保留——若 actions 里能解析出已知直接工具
//     的 name( 调用，就替换成那个名字；
//   - 任何条目（含 actions 解析结果）命中直接工具集合的，按名保留；
//   - 未知名字原样保留（可能是 MCP/deferred 名，规整器不认识就不动）；
//   - 去重保序；包装器名无法解析出直接工具时丢弃（它本身不是可执行工具，留着
//     只会继续诱发误路由）。
//
// directLookup 为 nil 时整体透传，保证未注入环境的旧行为不变。
func normalizePredictedTools(predictedTools, predictedActions []string) []string {
	if len(predictedTools) == 0 {
		return nil
	}
	if DirectToolNameLookup == nil {
		return append([]string(nil), predictedTools...)
	}
	direct := DirectToolNameLookup()
	if len(direct) == 0 {
		return append([]string(nil), predictedTools...)
	}

	out := make([]string, 0, len(predictedTools))
	seen := make(map[string]bool, len(predictedTools))
	appendName := func(name string) {
		name = strings.TrimSpace(name)
		if name == "" || name == predictedWrapperName || seen[name] {
			return
		}
		seen[name] = true
		out = append(out, name)
	}

	for _, entry := range predictedTools {
		name := strings.TrimSpace(entry)
		if name != predictedWrapperName {
			appendName(name) // 已知/未知名字都保留：集合只负责识别直接工具
			continue
		}
		// 包装器条目：从预测动作文本里找它实际想调用的直接工具。
		for _, action := range predictedActions {
			for _, m := range actionToolCallRe.FindAllStringSubmatch(action, -1) {
				candidate := m[1]
				if direct[candidate] {
					appendName(candidate)
				}
			}
		}
	}
	return out
}
