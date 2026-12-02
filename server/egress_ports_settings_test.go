package server

// hotfix5：egress_allowed_ports 写侧校验/归一单测（不依赖 DB；HTTP+DB 落库
// 路径复用既有 settings 套件模式）。任务 13 的连通性主因就是该设置缺失，
// 这里钉住「合法→归一存储、非法→报错、空串→清空」三条语义。

import (
	"testing"

	"github.com/Autumn-27/artex/netguard"
)

func TestNormalizeEgressAllowedPorts(t *testing.T) {
	cases := []struct {
		name    string
		raw     string
		want    string
		wantErr bool
	}{
		{"empty clears", "", "", false},
		{"whitespace clears", "   \n\t", "", false},
		{"all sentinel normalized", "  ALL ", "all", false},
		{"star alias normalizes to all", "*", "all", false},
		{"single port", "9091", "9091", false},
		{"task-13 shape with noise", "9091, 8080 ; 8443", "9091,8080,8443", false},
		{"invalid tokens dropped but valid kept", "9091,abc,65536", "9091", false},
		{"all invalid errors loud", "abc;0;70000", "", true},
		{"dedup order-stable", "9091, 8080, 9091", "9091,8080", false},
		{"default 443 stored verbatim if given", "443,9091", "443,9091", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := normalizeEgressAllowedPorts(c.raw)
			if c.wantErr {
				if err == nil {
					t.Fatalf("raw=%q 期望报错，实际归一为 %q", c.raw, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("raw=%q 意外报错: %v", c.raw, err)
			}
			if got != c.want {
				t.Fatalf("raw=%q got %q, want %q", c.raw, got, c.want)
			}
			// 归一结果必须能被读侧吃回（写读同口径）。全端口哨兵由
			// IsEgressAllPorts 单独识别，ParseEgressAllowedPorts 对它返回 nil，
			// 属预期，不参与数字端口的往返校验。
			if got != "" && !netguard.IsEgressAllPorts(got) && len(netguard.ParseEgressAllowedPorts(got)) == 0 {
				t.Fatalf("归一结果 %q 无法被读侧解析", got)
			}
		})
	}
}
