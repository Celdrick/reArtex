package netguard

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"testing"
)

func TestAgentEgressBlocksSensitiveRanges(t *testing.T) {
	blocked := []string{
		"127.0.0.1",        // 环回：同机管理端口
		"::1",              // IPv6 环回
		"::ffff:127.0.0.1", // IPv4-mapped 绕过，还原后应判环回
		"169.254.169.254",  // 云元数据，可读实例凭据
		"0.0.0.0",          // 未指定
		"224.0.0.1",        // 组播
	}
	for _, s := range blocked {
		ip := net.ParseIP(s)
		if ip == nil {
			t.Fatalf("用例地址 %q 解析失败", s)
		}
		if !AgentEgress.blockedIP(ip) {
			t.Fatalf("%s 应被 agent 出网策略拒绝", s)
		}
	}
}

// 对渗透 agent 而言内网通常就是目标，放行 RFC1918 是刻意的取舍，照搬通知侧的
// 收紧会把内网测评直接废掉。
//
// 夹具取 RFC1918 段内的通用地址，不写本机实际网关：这些文件会进版本库，
// 真实地址会连带暴露本机网络拓扑。
func TestAgentEgressAllowsPrivateTargets(t *testing.T) {
	for _, s := range []string{"10.0.0.5", "172.16.0.1", "192.168.1.10"} {
		if AgentEgress.blockedIP(net.ParseIP(s)) {
			t.Fatalf("%s 属 RFC1918，对 agent 应放行（内网常是渗透目标）", s)
		}
	}
}

// 逃生口必须逐路独立：给通知开的口子不能连带放开 agent 出网。
// 这里测 dialControl 而非内层 blockedIP —— 逃生口的判定就在 dialControl，
// 直接调谓词会绕过它，测不到真实行为。
func TestEscapeHatchIsPerPolicy(t *testing.T) {
	loopback := "127.0.0.1:8080"

	if err := AgentEgress.dialControl("tcp", loopback, nil); err == nil {
		t.Fatal("默认应拒绝 agent 出网连环回")
	}
	if err := NotifyDelivery.dialControl("tcp", loopback, nil); err == nil {
		t.Fatal("默认应拒绝通知投递连环回")
	}

	t.Setenv("ARTEX_NOTIFY_ALLOW_LOCAL", "1")
	if err := AgentEgress.dialControl("tcp", loopback, nil); err == nil {
		t.Fatal("通知侧逃生口不应影响 agent 出网策略")
	}
	if err := NotifyDelivery.dialControl("tcp", loopback, nil); err != nil {
		t.Fatalf("通知侧逃生口应放开自己的环回: %v", err)
	}

	t.Setenv("ARTEX_AGENT_EGRESS_ALLOW_LOCAL", "1")
	if err := AgentEgress.dialControl("tcp", loopback, nil); err != nil {
		t.Fatalf("agent 侧逃生口应放开自己的环回: %v", err)
	}
}

func TestCheckRedirectRejectsCrossHost(t *testing.T) {
	mk := func(host string) *http.Request {
		u, _ := url.Parse("http://" + host + "/x")
		return &http.Request{URL: u}
	}
	if err := AgentEgress.CheckRedirect(mk("evil.com"), []*http.Request{mk("good.com")}); err == nil {
		t.Fatal("跨主机重定向应被拒（凭据会交给重定向目标）")
	}
	if err := AgentEgress.CheckRedirect(mk("good.com"), []*http.Request{mk("good.com")}); err != nil {
		t.Fatalf("同主机重定向应放行: %v", err)
	}
}

// 拨号守卫挂在 Control 上，验证 Transport 确实带上了它。
func TestTransportCarriesDialGuard(t *testing.T) {
	tr := AgentEgress.Transport(nil)
	if tr == nil || tr.DialContext == nil {
		t.Fatal("Transport 未装上拨号守卫")
	}
	d := &net.Dialer{}
	_ = d
	if AgentEgress.blockedIP(net.ParseIP("169.254.169.254")) != true {
		t.Fatal("元数据地址必须被拒")
	}
}

// 走代理时只能用字面预检。它挡得住明写的敏感地址，挡不住域名解析与重定向 ——
// 那条已知局限由 runHTTPTool 的注释标注，此处只固化「能挡的」这一半的行为。
func TestCheckURLHost(t *testing.T) {
	deny := []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://127.0.0.1:8787/api/settings",
		"http://[::ffff:127.0.0.1]/",
		"http://localhost:8080/admin",
		"http://foo.localhost/x",
		"http://0.0.0.0/",
	}
	for _, u := range deny {
		if err := AgentEgress.CheckURLHost(u); err == nil {
			t.Fatalf("%s 应被预检拒绝", u)
		}
	}
	allow := []string{
		"https://target.example.com/path",
		"http://192.168.31.10/",
		// 夹具用通用端口 9001，不写真实 MCP 服务端口：这些文件会进版本库，
		// 真实端口会连带暴露本机 MCP 拓扑。
		"http://172.16.0.1:9001/mcp",
	}
	for _, u := range allow {
		if err := AgentEgress.CheckURLHost(u); err != nil {
			t.Fatalf("%s 被误伤: %v", u, err)
		}
	}
	t.Setenv("ARTEX_AGENT_EGRESS_ALLOW_LOCAL", "1")
	if err := AgentEgress.CheckURLHost("http://127.0.0.1:8787/"); err != nil {
		t.Fatalf("逃生口应放开环回: %v", err)
	}
}

// 拆分逃生口的全部意义：为了打本机靶场放开环回时，云元数据必须仍然拒绝。
// 这条属性一旦回归，就等于「开环回顺手送出实例凭据」。
func TestLoopbackHatchDoesNotOpenMetadata(t *testing.T) {
	t.Setenv("ARTEX_AGENT_EGRESS_ALLOW_LOOPBACK", "1")

	if err := AgentEgress.dialControl("tcp", "127.0.0.1:8000", nil); err != nil {
		t.Fatalf("环回逃生口应放开本机靶场: %v", err)
	}
	for _, a := range []string{"169.254.169.254:80", "fe80::1:80"} {
		if err := AgentEgress.dialControl("tcp", a, nil); err == nil {
			t.Fatalf("%s 是链路本地/元数据段，不应被环回逃生口放开", a)
		}
	}
	if AgentEgress.blockedIP(net.ParseIP("169.254.169.254")) != true {
		t.Fatal("元数据必须持续被拒")
	}
}

// 未设开关时环回仍默认拒绝——默认值必须是最紧的。
func TestLoopbackDeniedByDefault(t *testing.T) {
	t.Setenv("ARTEX_AGENT_EGRESS_ALLOW_LOOPBACK", "")
	t.Setenv("ARTEX_AGENT_EGRESS_ALLOW_LOCAL", "")
	if err := AgentEgress.dialControl("tcp", "127.0.0.1:8000", nil); err == nil {
		t.Fatal("默认应拒绝环回")
	}
}

// 允许集钩子是「按请求解析」的那一段：同一套 Policy 类型既能管 IP 段，也能管
// 任务 scope 派生的主机名。钩子拒绝时必须连段规则一起短路 —— 不允许只放行段
// 而放过允许集。
func TestCheckHostUsesAllowHostFunc(t *testing.T) {
	var seen string
	p := Policy{
		Name:         "测试出网",
		AllowPrivate: true,
		AllowHostFunc: func(_ context.Context, host string) error {
			seen = host
			if host == "blocked.example.com" {
				return errors.New("目的地不在允许集内")
			}
			return nil
		},
	}
	if err := p.CheckHost(context.Background(), "allowed.example.com"); err != nil {
		t.Fatalf("允许集内的主机应放行: %v", err)
	}
	if seen != "allowed.example.com" {
		t.Fatalf("钩子未收到目标主机: %q", seen)
	}
	if err := p.CheckHost(context.Background(), "blocked.example.com"); err == nil {
		t.Fatal("允许集外的主机必须被拒")
	}
	// 段规则仍然生效：环回默认拒，即便允许集放行。
	if err := p.CheckHost(context.Background(), "127.0.0.1"); err == nil {
		t.Fatal("允许集不得绕过环回禁令")
	}
	// 判不出目的地就不放行。
	if err := p.CheckHost(context.Background(), "  "); err == nil {
		t.Fatal("缺少目的地主机名必须被拒")
	}
}

// 逃生口必须能整体放开这一段：它本来就是「这条出网全不设防」的开关。
func TestCheckHostEscapeHatch(t *testing.T) {
	p := Policy{
		Name: "测试出网",
		AllowHostFunc: func(context.Context, string) error {
			return errors.New("允许集拒绝")
		},
	}
	t.Setenv("ARTEX_TEST_EGRESS_ALLOW_LOCAL", "1")
	p.EscapeEnv = "ARTEX_TEST_EGRESS_ALLOW_LOCAL"
	if err := p.CheckHost(context.Background(), "anything.example.com"); err != nil {
		t.Fatalf("逃生口应整体放开: %v", err)
	}
}

// hotfix5：egress_allowed_ports 解析与 CONNECT 放行回归。9091 是任务 13
// 代理目标端口——本地录制代理此前因不在白名单直接 403，这是连通性主因。
func TestParseEgressAllowedPorts(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want []int
	}{
		{"nil on empty", "", nil},
		{"single", "9091", []int{9091}},
		{"multi separators", "9091, 8080\t8443\n9999;443", []int{9091, 8080, 8443, 9999, 443}},
		{"bad tokens dropped", "9091,abc,0,65536,-7", []int{9091}},
		{"all invalid", "abc;0;65536", nil},
		{"repeated ports preserved", "9091 9091", []int{9091, 9091}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			// 解析器按输入顺序返回，不做去重（写侧 normalizeEgressAllowedPorts 做）。
			got := ParseEgressAllowedPorts(c.raw)
			if len(got) != len(c.want) || (len(got) > 0 && got[0] != c.want[0]) {
				t.Fatalf("ParseEgressAllowedPorts(%q) = %v, want %v", c.raw, got, c.want)
			}
			for i := range got {
				if got[i] != c.want[i] {
					t.Fatalf("ParseEgressAllowedPorts(%q) = %v, want %v", c.raw, got, c.want)
				}
			}
		})
	}
}

func TestCheckConnectPortAllowListed9091(t *testing.T) {
	// 默认只放 443；追加 9091 后，同目标同端口从拒绝变放行。
	if ok, _, _ := CheckConnectPort("198.51.100.7", 9091, nil, false); ok {
		t.Fatal("9091 未进白名单前必须拒绝")
	}
	if ok, _, reason := CheckConnectPort("198.51.100.7", 9091, []int{9091}, false); !ok {
		t.Fatalf("9091 进白名单后必须放行，reason=%s", reason)
	}
	if ok, _, _ := CheckConnectPort("198.51.100.7", 443, nil, false); !ok {
		t.Fatal("443 恒放行")
	}
	if ok, _, _ := CheckConnectPort("198.51.100.7", 8080, []int{9091}, false); ok {
		t.Fatal("未列名端口仍须拒绝")
	}
	// 环回豁免与白名单是两条独立通道。
	if ok, loop, _ := CheckConnectPort("127.0.0.1", 9999, nil, false); !ok || !loop {
		t.Fatal("环回目标端口豁免")
	}
}

// hotfix6：egress_allowed_ports=all 的全端口模式。端口闸门对 1-65535 全放行，
// 但这一面的放开不触碰主机范围/IP 策略（那些在 traffic 层独立判定）。
func TestIsEgressAllPortsSentinel(t *testing.T) {
	yes := []string{"all", " all ", "ALL", "All", "*", " * "}
	for _, raw := range yes {
		if !IsEgressAllPorts(raw) {
			t.Fatalf("IsEgressAllPorts(%q) 应为 true", raw)
		}
	}
	no := []string{"", "9091", "all,443", "80", "al"}
	for _, raw := range no {
		if IsEgressAllPorts(raw) {
			t.Fatalf("IsEgressAllPorts(%q) 应为 false", raw)
		}
	}
	// 哨兵不展开成端口表：解析器返回 nil，由 allowAll 分支单独处理。
	if got := ParseEgressAllowedPorts("all"); got != nil {
		t.Fatalf("ParseEgressAllowedPorts(all) 必须为 nil，实际 %v", got)
	}
}

func TestCheckConnectPortAllowAll(t *testing.T) {
	// allow-all 放行任意非环回目标的任意合法端口（含 443/8080/9091/65535）。
	for _, port := range []int{80, 443, 8080, 9091, 65535} {
		if ok, loop, _ := CheckConnectPort("198.51.100.7", port, nil, true); !ok || loop {
			t.Fatalf("allow-all 必须放行端口 %d（非环回）", port)
		}
	}
	// 非 allow-all 模式保留白名单语义：8080 无白名单仍拒绝。
	if ok, _, _ := CheckConnectPort("198.51.100.7", 8080, nil, false); ok {
		t.Fatal("非 all 模式下未列名端口必须拒绝")
	}
	// 端口越界（理论上 CONNECT 不会出现）即使 allow-all 也不放行，落到默认拒绝。
	if ok, _, _ := CheckConnectPort("198.51.100.7", 0, nil, true); ok {
		t.Fatal("端口 0 不属于 1-65535，allow-all 也不得放行")
	}
	// 环回在两种模式下都走豁免通道并标记 loopback。
	if ok, loop, _ := CheckConnectPort("127.0.0.1", 1234, nil, true); !ok || !loop {
		t.Fatal("环回豁免与 allow-all 是独立通道，须仍标记 loopback")
	}
}
