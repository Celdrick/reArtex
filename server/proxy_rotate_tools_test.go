package server

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
)

// 本文件全部使用回环 mock：mock 供应商、CONNECT 代理、目标服务，
// 绝不访问真实 bapi.51daili.com 或任何外部主机。

const proxyRotateTestToken = "rid=test-secret-token-zzz-9001"

var fpPattern = regexp.MustCompile(`^[0-9a-f]{12}$`)

// newMockConnectProxy 是一个 CONNECT+Hijack 转发代理：隧道内给请求注入
// X-Mock-Egress 标记头，用于证明体检流量确实绕经了这个候选代理。
func newMockConnectProxy(t *testing.T, marker string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "mock 代理只接受 CONNECT", http.StatusBadRequest)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			t.Errorf("hijack 不可用")
			return
		}
		conn, brw, err := hj.Hijack()
		if err != nil {
			t.Logf("hijack: %v", err)
			return
		}
		defer conn.Close()
		_, _ = brw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
		_ = brw.Flush()

		// https 体检在 CONNECT 后直接做 TLS 握手，这里读不出 HTTP 请求即放行关闭，
		// 让客户端回退到 http 体检（新连接、新 CONNECT）。
		br := bufio.NewReader(conn)
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		target, err := net.Dial("tcp", r.Host)
		if err != nil {
			return
		}
		defer target.Close()
		req.Header.Set("X-Mock-Egress", marker)
		req.RequestURI = "" // 隧道内是 origin-form
		if err := req.Write(target); err != nil {
			return
		}
		go func() { _, _ = io.Copy(target, br) }()
		_, _ = io.Copy(conn, target)
	}))
}

// proxyRotateFixture 装好带流量录制指针的服务、回环目标资产范围、主密钥与
// mock 供应商/代理/目标三件套。
type proxyRotateFixture struct {
	s        *Server
	pg       *db.DB
	taskID   int64
	target   *httptest.Server
	proxy    *httptest.Server
	provider *httptest.Server
	hits     *atomic.Int64
}

func newProxyRotateFixture(t *testing.T) *proxyRotateFixture {
	t.Helper()

	// 主密钥：供应商令牌只允许加密落库。
	keyDir := t.TempDir()
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(i + 3)
	}
	keyPath := filepath.Join(keyDir, "master.key")
	if err := os.WriteFile(keyPath, []byte(hex.EncodeToString(raw)), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_MASTER_KEY_FILE", keyPath)

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "loopback-target-ok")
	}))
	t.Cleanup(target.Close)

	proxy := newMockConnectProxy(t, "rotated")
	t.Cleanup(proxy.Close)

	var hits atomic.Int64
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		// 供应商只认带令牌的提取请求。
		if !strings.Contains(r.URL.RawQuery, proxyRotateTestToken) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		fmt.Fprintln(w, strings.TrimPrefix(proxy.URL, "http://"))
	}))
	t.Cleanup(provider.Close)

	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { m.Close() })
	// 与生产同构：NewManager 未带代理地址时手工挂一个录制实例（不 Start，
	// 本用例只验证任务级上游绑定与轮换记账，不验证真实转发）。
	tr, err := traffic.Open(filepath.Join(m.dir, "traffic"), ":0")
	if err != nil {
		t.Fatal(err)
	}
	m.traffic = tr

	task, err := m.CreateTask("hotfix3 proxy rotate", "回环 mock 验证", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	var tid int64
	if _, err := fmt.Sscanf(task.ID, "%d", &tid); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		m.pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, tid)
		_ = m.pg.DeleteTask(tid)
	})

	// 授权范围：回环目标 IP（与 normalizeTargetHost 去端口后的形态一致）。
	if _, err := m.Assets().UpsertIP(db.UpsertIPReq{IP: "127.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	if err := m.Assets().AddAutoScope(tid, "ip", "", "", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	// AddAutoScope 对策略拒绝是静默截断，必须确认范围真的落上了。
	hosts, err := m.PG().TrafficScopeHosts(tid)
	if err != nil {
		t.Fatal(err)
	}
	if !contains(hosts, "127.0.0.1") {
		t.Fatalf("回环目标未进入任务授权范围，实际范围=%v", hosts)
	}

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())

	pg := m.PG()
	if err := pg.SetProxyProviderBaseURL(provider.URL); err != nil {
		t.Fatal(err)
	}
	if err := pg.SetProxyProviderToken(proxyRotateTestToken); err != nil {
		t.Fatal(err)
	}
	if err := m.SetTrafficEnabled(true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.SetTrafficEnabled(false) })
	t.Cleanup(func() {
		for _, k := range []string{
			db.SettingProxyProviderBaseURL, db.SettingProxyProviderToken,
			db.SettingProxyRotateMaxPerTask, db.SettingProxyRotateEnabled,
		} {
			_, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, k)
		}
		// 本夹具经主密钥派生了 HMAC 审计密钥，留下的 HMAC 行会让后续无密钥
		// 用例的 VerifyAuditChain 无法复算。这些行在链尾，整段删除不破坏
		// 存量行的 prev_digest 衔接（追加只按 MAX(seq)+1，不要求 seq 连续）。
		_, _ = pg.Exec(`DELETE FROM audit_events WHERE source='proxy-rotate'`)
	})

	return &proxyRotateFixture{
		s: s, pg: pg, taskID: tid, target: target, proxy: proxy,
		provider: provider, hits: &hits,
	}
}

// callProxyTool 以指定任务身份调用一个轮换工具，返回展开文本与是否错误结果。
func callProxyTool(t *testing.T, s *Server, name string, taskID int64, input any) (string, bool) {
	t.Helper()
	var tool actool.CoreTool
	for _, ct := range s.proxyRotateTools() {
		if ct.Name() == name {
			tool = ct
		}
	}
	if tool == nil {
		t.Fatalf("工具 %s 未注册", name)
	}
	raw, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: taskID})
	res, err := tool.Call(ctx, raw, nil)
	if err != nil {
		t.Fatalf("%s 调用出错: %v", name, err)
	}
	return res.Flatten(), res.IsError
}

// proxyAuditRows 拉回本功能在指定任务上写入的审计行（动作、原因、载荷文本）。
// 同包用例共用派生库，审计行会跨用例累积，必须按本夹具 task_id 过滤隔离。
func proxyAuditRows(t *testing.T, pg *db.DB, taskID int64) []struct {
	action  string
	reason  string
	payload string
} {
	t.Helper()
	rows, err := pg.Query(
		`SELECT action, COALESCE(reason,''), COALESCE(payload::text,'')
		 FROM audit_events
		 WHERE source='proxy-rotate' AND payload::jsonb->>'task_id'=$1
		 ORDER BY seq`, strconv.FormatInt(taskID, 10))
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []struct {
		action  string
		reason  string
		payload string
	}
	for rows.Next() {
		var r struct {
			action  string
			reason  string
			payload string
		}
		if err := rows.Scan(&r.action, &r.reason, &r.payload); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

// TestRotateTaskProxySuccessBindsAndAudits 成功路径：供应商被带令牌调用一次、
// 任务级上游绑定、审计只留指纹不留任何敏感字面量。
func TestRotateTaskProxySuccessBindsAndAudits(t *testing.T) {
	f := newProxyRotateFixture(t)
	targetHost := strings.TrimPrefix(f.target.URL, "http://")
	picked := strings.TrimPrefix(f.proxy.URL, "http://")

	text, isErr := callProxyTool(t, f.s, "rotate_task_proxy", f.taskID, map[string]any{
		"target_host": targetHost,
		"reason":      "连续2次403+WAF特征字",
	})
	if isErr {
		t.Fatalf("轮换应成功，得到错误结果: %s", text)
	}
	if f.hits.Load() != 1 {
		t.Fatalf("供应商应被调用 1 次，实际 %d", f.hits.Load())
	}
	tr := f.s.m.Traffic()
	if !tr.HasTaskUpstream(f.taskID) {
		t.Fatal("成功后任务级上游应已绑定")
	}
	if got := tr.TaskRotateCount(f.taskID); got != 1 {
		t.Fatalf("轮换计数应为 1，实际 %d", got)
	}

	// 结果只给指纹：真实代理地址/端口不得出现在文本里。
	wantFP := endpointFingerprint(picked)
	if !fpPattern.MatchString(wantFP) || !strings.Contains(text, wantFP) {
		t.Fatalf("结果应包含 12 位出口指纹 %s，实际: %s", wantFP, text)
	}
	if strings.Contains(text, picked) {
		t.Fatalf("结果不得包含真实代理端点 %q: %s", picked, text)
	}

	// 审计：一条 proxy.rotate，载荷字段只允许是指纹/计数类。
	rows := proxyAuditRows(t, f.pg, f.taskID)
	if len(rows) != 1 || rows[0].action != auditProxyRotate {
		t.Fatalf("应只有一条 %s 审计，实际 %+v", auditProxyRotate, rows)
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(rows[0].payload), &payload); err != nil {
		t.Fatal(err)
	}
	allowed := map[string]bool{
		"task_id": true, "target_fp": true, "upstream_fp": true, "attempts": true,
		"rotate_count": true, "max_per_task": true, "provider_base_fp": true,
	}
	for k, v := range payload {
		if !allowed[k] {
			t.Fatalf("审计载荷出现未授权字段 %s=%v", k, v)
		}
	}
	for _, blob := range []string{rows[0].reason, rows[0].payload} {
		if strings.Contains(blob, proxyRotateTestToken) || strings.Contains(blob, picked) {
			t.Fatalf("审计中泄漏敏感字面量: %s", blob)
		}
	}

	// 密文落库：settings 原始行里既无令牌明文，又必须带 enc:v1: 前缀。
	var rawSetting string
	if err := f.pg.QueryRow(`SELECT value FROM settings WHERE key=$1`,
		db.SettingProxyProviderToken).Scan(&rawSetting); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(rawSetting, proxyRotateTestToken) {
		t.Fatal("令牌明文出现在 settings 行")
	}
	if !strings.HasPrefix(rawSetting, "enc:v1:") {
		t.Fatalf("密文行缺少 enc:v1: 前缀: %q", rawSetting)
	}
}

// TestRotateTaskProxyScopeDenyNeverCallsProvider 范围门先于供应商：
// 越权目标直接拒绝、零供应商调用、零绑定、记 deny 审计。
func TestRotateTaskProxyScopeDenyNeverCallsProvider(t *testing.T) {
	f := newProxyRotateFixture(t)

	text, isErr := callProxyTool(t, f.s, "rotate_task_proxy", f.taskID, map[string]any{
		"target_host": "evil.test:443",
		"reason":      "尝试越权",
	})
	if !isErr || !strings.Contains(text, "授权范围") {
		t.Fatalf("范围外目标应被拒绝，实际 isErr=%v text=%s", isErr, text)
	}
	if f.hits.Load() != 0 {
		t.Fatalf("范围拒绝不得调用供应商，实际调用 %d 次", f.hits.Load())
	}
	if f.s.m.Traffic().HasTaskUpstream(f.taskID) {
		t.Fatal("范围拒绝不得绑定任务级上游")
	}
	rows := proxyAuditRows(t, f.pg, f.taskID)
	if len(rows) != 1 || rows[0].action != auditProxyRotateDenied ||
		!strings.Contains(rows[0].reason, "out of task scope") {
		t.Fatalf("应记一条范围 deny 审计，实际 %+v", rows)
	}
}

// TestRotateTaskProxyCapEnforced 单任务轮换上限：达到上限后拒绝且不再触供应商，
// clear 不重置计数（防 clear→rotate 绕上限）。
func TestRotateTaskProxyCapEnforced(t *testing.T) {
	f := newProxyRotateFixture(t)
	if err := f.pg.SetSetting(db.SettingProxyRotateMaxPerTask, "2"); err != nil {
		t.Fatal(err)
	}
	targetHost := strings.TrimPrefix(f.target.URL, "http://")

	for i := 1; i <= 2; i++ {
		text, isErr := callProxyTool(t, f.s, "rotate_task_proxy", f.taskID, map[string]any{
			"target_host": targetHost,
			"reason":      fmt.Sprintf("第%d次封禁", i),
		})
		if isErr {
			t.Fatalf("第 %d 次轮换应成功: %s", i, text)
		}
	}
	if f.hits.Load() != 2 {
		t.Fatalf("两次成功应调用供应商 2 次，实际 %d", f.hits.Load())
	}

	text, isErr := callProxyTool(t, f.s, "rotate_task_proxy", f.taskID, map[string]any{
		"target_host": targetHost,
		"reason":      "尝试超上限",
	})
	if !isErr || !strings.Contains(text, "轮换上限") {
		t.Fatalf("超上限应被拒绝，实际 isErr=%v text=%s", isErr, text)
	}
	if f.hits.Load() != 2 {
		t.Fatalf("上限拒绝不得再调供应商，实际 %d 次", f.hits.Load())
	}

	// clear 不重置计数：清除后再试仍被同一上限挡住。
	if _, isErr := callProxyTool(t, f.s, "clear_task_proxy", f.taskID, map[string]any{}); isErr {
		t.Fatal("clear_task_proxy 不应返回错误结果")
	}
	if got := f.s.m.Traffic().TaskRotateCount(f.taskID); got != 2 {
		t.Fatalf("clear 不得重置轮换计数，实际 %d", got)
	}
	if f.s.m.Traffic().HasTaskUpstream(f.taskID) {
		t.Fatal("clear 后任务级上游应已移除")
	}
	if _, isErr := callProxyTool(t, f.s, "rotate_task_proxy", f.taskID, map[string]any{
		"target_host": targetHost,
	}); !isErr {
		t.Fatal("计数未重置时，clear 后的再次轮换仍应被上限拒绝")
	}
	if f.hits.Load() != 2 {
		t.Fatalf("上限拒绝路径供应商调用数应保持 2，实际 %d", f.hits.Load())
	}
}

// TestRotateTaskProxyDisabledSkipsProvider 总开关关闭即策略拒绝，不接触供应商。
func TestRotateTaskProxyDisabledSkipsProvider(t *testing.T) {
	f := newProxyRotateFixture(t)
	if err := f.pg.SetSetting(db.SettingProxyRotateEnabled, "false"); err != nil {
		t.Fatal(err)
	}
	text, isErr := callProxyTool(t, f.s, "rotate_task_proxy", f.taskID, map[string]any{
		"target_host": strings.TrimPrefix(f.target.URL, "http://"),
	})
	if !isErr || !strings.Contains(text, "管理员关闭") {
		t.Fatalf("功能关闭应拒绝，实际 isErr=%v text=%s", isErr, text)
	}
	if f.hits.Load() != 0 {
		t.Fatalf("功能关闭不得调用供应商，实际 %d 次", f.hits.Load())
	}
	rows := proxyAuditRows(t, f.pg, f.taskID)
	if len(rows) != 1 || rows[0].action != auditProxyRotateDenied ||
		!strings.Contains(rows[0].reason, "feature disabled") {
		t.Fatalf("应记一条功能关闭 deny 审计，实际 %+v", rows)
	}
}

// TestClearTaskProxyAuditsOverridePresence clear 审计必须如实反映当时是否存在覆盖。
func TestClearTaskProxyAuditsOverridePresence(t *testing.T) {
	f := newProxyRotateFixture(t)
	targetHost := strings.TrimPrefix(f.target.URL, "http://")

	// 无覆盖时 clear：had_override=false。
	if _, isErr := callProxyTool(t, f.s, "clear_task_proxy", f.taskID, map[string]any{}); isErr {
		t.Fatal("无覆盖时 clear 也应成功")
	}
	// 建立覆盖后 clear：had_override=true。
	if _, isErr := callProxyTool(t, f.s, "rotate_task_proxy", f.taskID, map[string]any{
		"target_host": targetHost,
	}); isErr {
		t.Fatal("轮换应成功")
	}
	if _, isErr := callProxyTool(t, f.s, "clear_task_proxy", f.taskID, map[string]any{}); isErr {
		t.Fatal("有覆盖时 clear 应成功")
	}

	rows := proxyAuditRows(t, f.pg, f.taskID)
	var clears []struct {
		action  string
		payload string
	}
	for _, r := range rows {
		if r.action == auditProxyClear {
			clears = append(clears, struct {
				action  string
				payload string
			}{r.action, r.payload})
		}
	}
	if len(clears) != 2 {
		t.Fatalf("应有两条 clear 审计，实际 %+v", rows)
	}
	if !strings.Contains(clears[0].payload, `"had_override":false`) ||
		!strings.Contains(clears[1].payload, `"had_override":true`) {
		t.Fatalf("had_override 取值与预期不符: %+v", clears)
	}
}

// TestCandidateHealthyAcceptsAnyHTTPStatus 封禁态的 403 同样证明隧道能到目标，
// 只有传输层失败才淘汰候选。
func TestCandidateHealthyAcceptsAnyHTTPStatus(t *testing.T) {
	// 目标恒 403：对真实场景就是「出口被封」的响应形态。
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "forbidden", http.StatusForbidden)
	}))
	defer target.Close()
	proxy := newMockConnectProxy(t, "rotated")
	defer proxy.Close()

	ctx := context.Background()
	candidate := strings.TrimPrefix(proxy.URL, "http://")
	targetHost := strings.TrimPrefix(target.URL, "http://")
	if !candidateHealthy(ctx, candidate, targetHost) {
		t.Fatal("经候选代理拿到 403 也应判为健康（隧道可达目标）")
	}

	// 不存在的候选代理：连接失败 → 不健康。
	dead := "127.0.0.1:1"
	if candidateHealthy(ctx, dead, targetHost) {
		t.Fatal("连不上的候选代理必须判为不健康")
	}
}

// TestFetchProxyCandidatesAuthAndParse 供应商提取：令牌拼进查询串、
// 非 200 报错、host:port 行去重且过滤杂行。方法不触碰 Server 字段，零值即可。
func TestFetchProxyCandidatesAuthAndParse(t *testing.T) {
	const token = "rid=unit-token-777"
	var seenQuery atomic.Value
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenQuery.Store(r.URL.RawQuery)
		if !strings.Contains(r.URL.RawQuery, token) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, "127.0.0.1:9001\n\nbad-line-no-port\n1.2.3.4:8080\n127.0.0.1:9001\n")
	}))
	defer provider.Close()

	s := &Server{}
	got, err := s.fetchProxyCandidates(context.Background(), provider.URL, token)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"127.0.0.1:9001", "1.2.3.4:8080"}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("候选解析/去重不符，got=%v want=%v", got, want)
	}
	if q, _ := seenQuery.Load().(string); !strings.Contains(q, token) {
		t.Fatalf("令牌应拼进供应商查询串，实际 %q", q)
	}

	// 缺令牌 → 供应商 401 → 平台侧报错。
	if _, err := s.fetchProxyCandidates(context.Background(), provider.URL, ""); err == nil {
		t.Fatal("供应商非 200 响应应返回错误")
	}
}
