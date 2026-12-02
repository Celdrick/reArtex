package sod

// hotfix5：ExecuteExtraTool 包装层拒绝不得喂熔断的判定单测。PostToolUse 的
// DB 状态机由 e2e 套件覆盖，这里只钉纯函数 isWrapperRejection 的输入口径——
// 包括 harness 实际传入的「JSON 引号包裹的 Flatten 字符串」形状。

import (
	"encoding/json"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

func TestIsWrapperRejection(t *testing.T) {
	directReject := actool.DirectToolRejection("rotate_task_proxy")
	lockedReject := actool.NotUnlockedRejection("mcp__s__hidden")

	quoted := func(s string) []byte {
		b, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	cases := []struct {
		name   string
		tool   string
		result []byte
		isErr  bool
		want   bool
	}{
		{"direct-tool misroute, JSON-quoted (harness shape)", actool.ExecuteExtraToolName, quoted(directReject), true, true},
		{"locked deferred tool, JSON-quoted", actool.ExecuteExtraToolName, quoted(lockedReject), true, true},
		{"plain text still classified", actool.ExecuteExtraToolName, []byte(directReject), true, true},
		{"non-error result never classified", actool.ExecuteExtraToolName, quoted(directReject), false, false},
		{"other tool's error is untouched", "Bash", quoted(directReject), true, false},
		{"generic wrapper error not a rejection", actool.ExecuteExtraToolName, quoted("Error: invalid params"), true, false},
		{"empty/garbage bytes", actool.ExecuteExtraToolName, []byte{0xff, 0xfe}, true, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := isWrapperRejection(c.tool, c.result, c.isErr); got != c.want {
				t.Fatalf("isWrapperRejection = %v, want %v", got, c.want)
			}
		})
	}
}
