package traffic

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// TestTaskUpstreamSelection 钉住选择顺序：任务级覆盖 > 全局 upstream > 直连(nil)，
// 且任务间互不可见、清除后立即回落。
func TestTaskUpstreamSelection(t *testing.T) {
	tr := &Traffic{}

	// 无任何配置：直连。
	if got := tr.selectUpstream(&http.Request{}); got != nil {
		t.Fatalf("空配置应直连，得到 %v", got)
	}

	if err := tr.SetUpstreamProxy("http://global.example:3128"); err != nil {
		t.Fatalf("SetUpstreamProxy: %v", err)
	}
	if err := tr.SetTaskUpstream(9, "socks5://10.0.0.9:1080"); err != nil {
		t.Fatalf("SetTaskUpstream: %v", err)
	}
	if err := tr.SetTaskUpstream(10, "http://10.0.0.10:8080"); err != nil {
		t.Fatalf("SetTaskUpstream: %v", err)
	}
	if tr.TaskUpstreamCount() != 2 {
		t.Fatalf("覆盖任务数 = %d，期望 2", tr.TaskUpstreamCount())
	}

	// 身份头仍在（明文路径双保险）：任务 9 走自己的覆盖。
	req := egressRequest(t, 9, "http://a.example.com/x")
	if got := tr.selectUpstream(req); got == nil || got.Host != "10.0.0.9:1080" {
		t.Fatalf("任务 9 应走任务级代理，得到 %v", got)
	}

	// HTTPS 拦截路径的等价情形：身份头已被 stripEgressIdentity 摘掉，
	// 任务身份只存在 sink 的按请求暂存里。
	req2 := egressRequest(t, 10, "https://b.example.com/y")
	stripEgressIdentity(req2)
	tr.stashFlowRequestTask(req2, 10)
	if got := tr.selectUpstream(req2); got == nil || got.Host != "10.0.0.10:8080" {
		t.Fatalf("暂存身份的请求应走任务级代理，得到 %v", got)
	}
	tr.clearFlowRequestTask(req2)

	// 别的任务（无覆盖）回落全局。
	req3 := egressRequest(t, 11, "http://c.example.com/z")
	if got := tr.selectUpstream(req3); got == nil || got.Host != "global.example:3128" {
		t.Fatalf("无覆盖任务应回落全局代理，得到 %v", got)
	}
	// 无身份请求同样回落全局。
	if got := tr.selectUpstream(&http.Request{Header: http.Header{}}); got == nil || got.Host != "global.example:3128" {
		t.Fatalf("无身份请求应回落全局代理，得到 %v", got)
	}

	// 清除单个任务：回落全局。
	tr.ClearTaskUpstream(9)
	if tr.TaskUpstreamCount() != 1 {
		t.Fatalf("清除后覆盖任务数 = %d，期望 1", tr.TaskUpstreamCount())
	}
	if got := tr.selectUpstream(egressRequest(t, 9, "http://a.example.com/x")); got == nil || got.Host != "global.example:3128" {
		t.Fatalf("清除后应回落全局代理，得到 %v", got)
	}

	// 清空全部：全部回落全局。
	tr.ClearAllTaskUpstreams()
	if tr.TaskUpstreamCount() != 0 {
		t.Fatalf("清空后覆盖任务数 = %d，期望 0", tr.TaskUpstreamCount())
	}

	// 空串等价清除；非法地址必须报错且不落库。
	if err := tr.SetTaskUpstream(9, "   "); err != nil {
		t.Fatalf("空串应等价清除: %v", err)
	}
	if err := tr.SetTaskUpstream(0, "http://10.0.0.1:1"); err == nil {
		t.Fatal("taskID<=0 必须拒绝")
	}
	if err := tr.SetTaskUpstream(9, "ftp://10.0.0.9:21"); err == nil {
		t.Fatal("非法代理协议必须拒绝")
	}
	if tr.TaskUpstreamCount() != 0 {
		t.Fatalf("非法写入不得落库，覆盖数 = %d", tr.TaskUpstreamCount())
	}
}

// newMockForwardProxy 起一个最小 CONNECT 代理：go-mitmproxy 对 http 类上游一律
// 走 CONNECT 建隧道（见 internal/helper/proxy.go GetProxyConn），即便目标是明文
// HTTP。隧道内的首个请求被解析、注入标记头后转发到目标，用来证明流量真的绕经
// 了任务级上游而不是直连。仅服务测试里的单请求隧道（客户端关闭 keep-alive）。
func newMockForwardProxy(t *testing.T, marker string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "mock 上游只接受 CONNECT", http.StatusBadRequest)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "hijack 不可用", http.StatusInternalServerError)
			return
		}
		conn, brw, err := hj.Hijack()
		if err != nil {
			t.Errorf("hijack: %v", err)
			return
		}
		defer conn.Close()
		_, _ = brw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
		_ = brw.Flush()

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
		// 隧道后续字节双向透传（测试每隧道单请求，这里只兜残余 body）。
		go func() { _, _ = io.Copy(target, br) }()
		_, _ = io.Copy(conn, target)
	}))
}

// TestTaskUpstreamEndToEnd 经真实录制代理验证：绑定任务级上游后，该任务的出网
// 绕经上游（目标看到标记头）；未绑定任务与清除后的同一任务都直连（无标记头）。
func TestTaskUpstreamEndToEnd(t *testing.T) {
	t.Setenv("ARTEX_TRAFFIC_EGRESS_ALLOW_LOOPBACK", "1")
	dir := t.TempDir()
	tr, err := Open(dir, proxyTestAddr(t))
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	tr.SetEgressScope(&egressScopeStub{hosts: map[int64][]string{
		5: {"127.0.0.1"},
		6: {"127.0.0.1"},
	}})
	go func() { _ = tr.Start() }()
	waitProxyReady(t, tr.ProxyAddr())

	// 目标：回显是否看到上游打的标记头。
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("marker=" + r.Header.Get("X-Mock-Egress")))
	}))
	defer target.Close()

	upstream := newMockForwardProxy(t, "rotated")
	defer upstream.Close()

	clientForTask := func(taskID int64) *http.Client {
		pu, err := url.Parse(tr.ProxyAddr())
		if err != nil {
			t.Fatal(err)
		}
		pu.User = url.User(SignEgressTaskToken(taskID))
		// 禁用 keep-alive：每个阶段换新客户端连接，避免 go-mitmproxy 复用上一阶段
		// 拨号时选定的上游隧道（ServerConn 池化），让热改即时可观测。
		return &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu), DisableKeepAlives: true}}
	}
	get := func(client *http.Client) string {
		resp, err := client.Get(target.URL + "/ok")
		if err != nil {
			t.Fatalf("经录制代理请求失败: %v", err)
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}

	// 绑定前：任务 5 直连，目标看不到标记。
	if body := get(clientForTask(5)); body != "marker=" {
		t.Fatalf("绑定前期望直连无标记，实际 %q", body)
	}

	// 绑定任务级上游：任务 5 的流量绕经上游，目标看到标记。
	if err := tr.SetTaskUpstream(5, upstream.URL); err != nil {
		t.Fatalf("SetTaskUpstream: %v", err)
	}
	if body := get(clientForTask(5)); body != "marker=rotated" {
		t.Fatalf("绑定期望绕经任务上游(marker=rotated)，实际 %q", body)
	}

	// 另一任务不受影响，仍直连。
	if body := get(clientForTask(6)); body != "marker=" {
		t.Fatalf("未绑定任务必须直连，实际 %q", body)
	}

	// 清除后回落直连。
	tr.ClearTaskUpstream(5)
	if body := get(clientForTask(5)); body != "marker=" {
		t.Fatalf("清除后期望直连无标记，实际 %q", body)
	}

	// 终结路径必须释放入口请求暂存，不允许请求对象滞留成内存泄漏。
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		tr.flowReqMu.Lock()
		n := len(tr.flowReqTask)
		tr.flowReqMu.Unlock()
		if n == 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("flow 终结后暂存未清空: %d 条滞留", len(tr.flowReqTask))
}

// TestTaskUpstreamHonorsGlobalFallback 钉住：任务级未命中时全局 upstream 仍然生效，
// 两个机制是叠加而不是互斥。
func TestTaskUpstreamHonorsGlobalFallback(t *testing.T) {
	t.Setenv("ARTEX_TRAFFIC_EGRESS_ALLOW_LOOPBACK", "1")
	dir := t.TempDir()
	tr, err := Open(dir, proxyTestAddr(t))
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	tr.SetEgressScope(&egressScopeStub{hosts: map[int64][]string{5: {"127.0.0.1"}}})
	go func() { _ = tr.Start() }()
	waitProxyReady(t, tr.ProxyAddr())

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("marker=" + r.Header.Get("X-Mock-Egress")))
	}))
	defer target.Close()
	upstream := newMockForwardProxy(t, "global")
	defer upstream.Close()
	if err := tr.SetUpstreamProxy(upstream.URL); err != nil {
		t.Fatalf("SetUpstreamProxy: %v", err)
	}

	pu, _ := url.Parse(tr.ProxyAddr())
	pu.User = url.User(SignEgressTaskToken(5))
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu)}}
	resp, err := client.Get(target.URL + "/ok")
	if err != nil {
		t.Fatalf("请求失败: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), "marker=global") {
		t.Fatalf("无任务覆盖时必须走全局上游，实际 %q", body)
	}
}
