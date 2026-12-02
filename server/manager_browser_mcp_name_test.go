package server

import "testing"

// TestIsBrowserMCPName 钉住 hotfix3 的 Playwright 名集合扩张：除了历史的
// browser，用户安装的 playwright-cli 必须被同等对待（--proxy-server/CA 注入）；
// 未登记名称绝不能误判，否则会给无关 MCP 注入代理参数。
func TestIsBrowserMCPName(t *testing.T) {
	cases := []struct {
		name string
		want bool
	}{
		{"browser", true},
		{"playwright-cli", true},
		// 大小写/空白不做折叠：名字是精确注册键，宽松匹配反而会误伤。
		{"Browser", false},
		{"playwright", false},
		{"playwright-cli ", false},
		{"", false},
		{"filesystem", false},
		{"cve", false},
	}
	for _, tc := range cases {
		if got := isBrowserMCPName(tc.name); got != tc.want {
			t.Errorf("isBrowserMCPName(%q) = %v, want %v", tc.name, got, tc.want)
		}
	}
}
