package server

// hotfix3 任务级出口轮换宿主工具。
//
// 安全纪律（与小程序 token 池同一级别）：
//   - 供应商令牌只在服务端发起提取请求的瞬间解密使用，绝不进工具结果、日志、
//     审计载荷或会话消息；
//   - 审计/结果里的代理端点只给 sha256 指纹（前 12 位），不出现完整 IP/端口；
//   - 轮换前先过任务授权范围门（TrafficScopeHosts），范围外直接拒绝且不调用
//     供应商，杜绝「借轮换之手让平台向未授权目标发起流量」；
//   - 全部候选都不可用时审计 proxy.rotate_exhausted 且保持当前出口不变；
//   - 单任务成功轮换次数有内存上限（proxy_rotate_max_per_task），clear 不重置。

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// 审计动作词，集中在一处便于检索与回归钉死。
const (
	auditProxyRotate          = "proxy.rotate"
	auditProxyRotateExhausted = "proxy.rotate_exhausted"
	auditProxyRotateDenied    = "proxy.rotate_denied"
	auditProxyClear           = "proxy.clear"
)

const (
	// 供应商提取与候选健康检查的超时预算：整套轮换不能把 worker 卡太久。
	providerFetchTimeout = 6 * time.Second
	healthProbeTimeout   = 4 * time.Second
	// providerBodyLimit 限制提取响应体积，防止异常响应灌爆内存。
	providerBodyLimit = 1 << 20
)

// hostPortPattern 只接受 host:port 形态的候选行（IPv6 需带方括号）。
var hostPortPattern = regexp.MustCompile(`^\S+:\d+$`)

// proxyRotateTools 返回任务级出口轮换工具全集。
func (s *Server) proxyRotateTools() []actool.CoreTool {
	return []actool.CoreTool{
		s.toolRotateTaskProxy(),
		s.toolClearTaskProxy(),
	}
}

// proxyRotateToolKeys lists the code-owned host tools in this module; the reset
// endpoint and the one-time builtin→host adoption use it.
func proxyRotateToolKeys() []string {
	return []string{"rotate_task_proxy", "clear_task_proxy"}
}

// seedProxyRotateTools seeds the rotation tools on the CUSTOM side of the
// catalog (system=false, kind=host): they show up under 自定义工具 and remain
// fully editable (description/enable/agent bindings) without being
// system-locked, while their executors stay in Go via hostTools().
//
// First-insert only (SeedHostTool), so operator-edited bindings are never
// clobbered. Rows still in the pre-hotfix4 shape (system=true/builtin) are
// adopted once, behind a refresh flag, preserving every other column.
func (s *Server) seedProxyRotateTools() {
	const refreshFlag = "proxy_rotate_tools_seed_v2"
	pg := s.m.PG()
	bindings, _ := json.Marshal([]string{"pentest", "worker", "auto", "mainagent"})
	for _, t := range s.proxyRotateTools() {
		schema, _ := json.Marshal(t.InputSchema())
		if err := pg.SeedHostTool(t.Name(), t.Description(), schema, bindings); err != nil {
			log.Printf("[proxy-rotate] host 工具播种失败 %s: %v", t.Name(), err)
		}
	}
	if v, _, _ := pg.GetSetting(refreshFlag); v != "true" {
		// 迁移失败时不落刷新标记，下一次启动重试；成功后才标记。
		if err := pg.AdoptHostTools(proxyRotateToolKeys()); err != nil {
			log.Printf("[proxy-rotate] builtin→host 迁移失败（下次启动重试）: %v", err)
		} else {
			_ = pg.SetSetting(refreshFlag, "true")
		}
	}
	agent.InvalidateAssembly()
}

// appendProxyAudit 双写审计链；body 里只允许出现任务号、指纹、计数这类非敏感字段。
func (s *Server) appendProxyAudit(action, reason string, body map[string]any) {
	b, _ := json.Marshal(body)
	if _, err := s.m.PG().AppendAuditEvent(db.AuditEvent{
		Actor:    "proxy-rotate",
		ToolName: "proxy_rotate",
		Action:   action,
		Reason:   reason,
		Payload:  b,
		Source:   "proxy-rotate",
	}); err != nil {
		log.Printf("[proxy-rotate] 审计链写入失败（忽略）: %v", err)
	}
}

// endpointFingerprint 给代理端点/目标主机生成不可逆短指纹，供审计与结果引用。
func endpointFingerprint(v string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(v)))
	return hex.EncodeToString(sum[:])[:12]
}

// proxyErr 把格式化错误变成 actool 错误结果（actool.Errorf 只接受成品字符串）。
func proxyErr(format string, args ...any) (actool.Result, error) {
	return actool.Errorf(fmt.Sprintf(format, args...)), nil
}

// normalizeTargetHost 去掉端口后做范围比对（范围表只存主机名/IP，不带端口；
// 回环测试里的 127.0.0.1:port 去端口后仍是 127.0.0.1，可正常命中）。
func normalizeTargetHost(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	if h, _, err := net.SplitHostPort(host); err == nil {
		return strings.ToLower(strings.TrimSpace(h))
	}
	return host
}

// hostInScope 是轮换动作自己的范围门（每请求的 egressGate 仍然独立生效）。
func hostInScope(targetHost string, scopeHosts []string) bool {
	want := normalizeTargetHost(targetHost)
	if want == "" {
		return false
	}
	for _, h := range scopeHosts {
		if strings.EqualFold(normalizeTargetHost(h), want) {
			return true
		}
	}
	return false
}

// toolRotateTaskProxy 换一个任务级出口代理。
func (s *Server) toolRotateTaskProxy() actool.CoreTool {
	return wrTool("rotate_task_proxy",
		"为本任务更换出口 IP（任务级代理轮换）：仅在有证据表明当前出口 IP 被目标封禁、且目标在本任务授权范围内时调用。服务端向代理供应商提取候选、逐个经候选代理对目标做连通性体检，选用第一个可用的代理绑定到本任务；之后本任务的新连接绕经新出口，其他任务与全局代理不受影响。成功返回轮换计数与出口指纹（不返回真实代理地址）；达到单任务轮换上限、目标不在授权范围、供应商无可用候选时返回错误且不改变当前出口。",
		objSchema(map[string]any{
			"target_host": strParam("被封目标的主机（域名或 IP，可带端口；必须在本任务授权范围内）"),
			"reason":      strParam("轮换原因（可选，简述封禁证据，如 HTTP 403/连接重置）"),
		}, "target_host"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			taskID := agent.RunInfoFrom(ctx).TaskID
			if taskID <= 0 {
				return actool.Errorf("rotate_task_proxy 只能在任务运行上下文中调用（缺少任务身份）"), nil
			}
			var a struct {
				TargetHost string `json:"target_host"`
				Reason     string `json:"reason"`
			}
			_ = json.Unmarshal(in, &a)
			a.TargetHost = strings.TrimSpace(a.TargetHost)
			if a.TargetHost == "" {
				return actool.Errorf("target_host 必填"), nil
			}
			pg := s.m.PG()

			// 总开关关闭：策略拒绝，不接触供应商。
			if !pg.ProxyRotateEnabled() {
				s.appendProxyAudit(auditProxyRotateDenied, "feature disabled",
					map[string]any{"task_id": taskID, "target_fp": endpointFingerprint(a.TargetHost)})
				return actool.Errorf("代理轮换功能已被管理员关闭（proxy_rotate_enabled=false）"), nil
			}
			// 录制代理是轮换生效的载体；未开流量录制时绑定无处生效，fail-closed。
			tr := s.m.Traffic()
			if tr == nil || !s.m.TrafficEnabled() {
				return actool.Errorf("流量录制未开启，任务级代理轮换不可用"), nil
			}

			// 范围门：目标不在本任务授权资产内，直接拒绝且不调用供应商。
			scope, err := pg.TrafficScopeHosts(taskID)
			if err != nil {
				return proxyErr("读取任务授权范围失败: %v", err)
			}
			if !hostInScope(a.TargetHost, scope) {
				s.appendProxyAudit(auditProxyRotateDenied, "target out of task scope",
					map[string]any{"task_id": taskID, "target_fp": endpointFingerprint(a.TargetHost)})
				return proxyErr("目标 %s 不在本任务授权范围内，禁止为越权目标轮换出口", normalizeTargetHost(a.TargetHost))
			}

			maxPerTask := pg.ProxyRotateMaxPerTask()
			if used := tr.TaskRotateCount(taskID); used >= int64(maxPerTask) {
				s.appendProxyAudit(auditProxyRotateDenied, "rotation cap reached",
					map[string]any{"task_id": taskID, "target_fp": endpointFingerprint(a.TargetHost),
						"rotate_count": used, "max_per_task": maxPerTask})
				return proxyErr("本任务已达到轮换上限（%d/%d），如需继续请走人工审批通道", used, maxPerTask)
			}

			token, err := pg.ProxyProviderToken()
			if err != nil {
				s.appendProxyAudit(auditProxyRotateDenied, "provider token unavailable",
					map[string]any{"task_id": taskID, "target_fp": endpointFingerprint(a.TargetHost)})
				return proxyErr("代理供应商令牌不可用: %v", err)
			}

			candidates, err := s.fetchProxyCandidates(ctx, pg.ProxyProviderBaseURL(), token)
			if err != nil {
				s.appendProxyAudit(auditProxyRotateExhausted, "provider fetch failed",
					map[string]any{"task_id": taskID, "target_fp": endpointFingerprint(a.TargetHost)})
				return proxyErr("供应商提取代理失败: %v", err)
			}
			if len(candidates) == 0 {
				s.appendProxyAudit(auditProxyRotateExhausted, "no candidate in provider response",
					map[string]any{"task_id": taskID, "target_fp": endpointFingerprint(a.TargetHost)})
				return actool.Errorf("供应商响应中没有可用的代理候选"), nil
			}

			// 单次调用的候选尝试数同样受单任务上限约束，避免一次调用把整个候选池打爆。
			attemptBudget := maxPerTask
			if len(candidates) < attemptBudget {
				attemptBudget = len(candidates)
			}
			var picked string
			tried := 0
			for _, cand := range candidates[:attemptBudget] {
				tried++
				if candidateHealthy(ctx, cand, a.TargetHost) {
					picked = cand
					break
				}
			}
			if picked == "" {
				s.appendProxyAudit(auditProxyRotateExhausted, "all candidates failed health probe",
					map[string]any{"task_id": taskID, "target_fp": endpointFingerprint(a.TargetHost),
						"attempts": tried})
				return proxyErr("供应商给出的 %d 个候选代理均无法连通目标，当前出口保持不变", tried)
			}

			proxyURL := "http://" + picked
			if err := tr.SetTaskUpstream(taskID, proxyURL); err != nil {
				return proxyErr("绑定任务级代理失败: %v", err)
			}
			count := tr.IncTaskRotateCount(taskID)
			s.appendProxyAudit(auditProxyRotate, strings.TrimSpace(a.Reason),
				map[string]any{
					"task_id":          taskID,
					"target_fp":        endpointFingerprint(a.TargetHost),
					"upstream_fp":      endpointFingerprint(picked),
					"attempts":         tried,
					"rotate_count":     count,
					"max_per_task":     maxPerTask,
					"provider_base_fp": endpointFingerprint(pg.ProxyProviderBaseURL()),
				})
			return actool.Text(fmt.Sprintf(
				"已为本任务切换出口（task=%d，目标指纹=%s，出口指纹=%s，尝试候选 %d 个，轮换计数 %d/%d）。"+
					"新出口对之后建立的新连接生效；请用普通 curl 做有界重试，仍失败先退避分析，禁止无脑加倍重试。",
				taskID, endpointFingerprint(a.TargetHost), endpointFingerprint(picked),
				tried, count, maxPerTask)), nil
		})
}

// toolClearTaskProxy 移除本任务的出口覆盖，回落到全局代理/直连。
func (s *Server) toolClearTaskProxy() actool.CoreTool {
	return wrTool("clear_task_proxy",
		"清除本任务的任务级出口代理覆盖，使本任务回落到全局代理/直连。不影响其他任务，不重置单任务轮换计数。",
		objSchema(map[string]any{
			"reason": strParam("清除原因（可选）"),
		}),
		func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
			taskID := agent.RunInfoFrom(ctx).TaskID
			if taskID <= 0 {
				return actool.Errorf("clear_task_proxy 只能在任务运行上下文中调用（缺少任务身份）"), nil
			}
			tr := s.m.Traffic()
			if tr == nil {
				return actool.Errorf("流量录制未开启，无任务级代理可清除"), nil
			}
			had := tr.TaskUpstreamCount() > 0 && tr.HasTaskUpstream(taskID)
			tr.ClearTaskUpstream(taskID)
			s.appendProxyAudit(auditProxyClear, "", map[string]any{
				"task_id":      taskID,
				"had_override": had,
			})
			return actool.Text(fmt.Sprintf("已清除任务 %d 的出口覆盖，后续新连接回落全局代理/直连", taskID)), nil
		})
}

// fetchProxyCandidates 服务端调用供应商提取接口。令牌在此处拼进查询串，
// 全程不离开本进程，不写日志。
func (s *Server) fetchProxyCandidates(ctx context.Context, baseURL, token string) ([]string, error) {
	u, err := url.Parse(baseURL)
	if err != nil {
		return nil, fmt.Errorf("供应商地址非法: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("供应商地址协议需为 http/https，得到 %q", u.Scheme)
	}
	if t := strings.TrimSpace(token); t != "" {
		if u.RawQuery == "" {
			u.RawQuery = t
		} else {
			u.RawQuery = u.RawQuery + "&" + t
		}
	}

	reqCtx, cancel := context.WithTimeout(ctx, providerFetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	// 显式绕开环境里的 HTTP(S)_PROXY：平台自身的提取流量不经过录制代理。
	client := &http.Client{Transport: &http.Transport{Proxy: nil}}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("供应商返回状态 %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, providerBodyLimit))
	if err != nil {
		return nil, err
	}

	seen := map[string]bool{}
	out := make([]string, 0, 4)
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || !hostPortPattern.MatchString(line) || seen[line] {
			continue
		}
		seen[line] = true
		out = append(out, line)
	}
	return out, nil
}

// candidateHealthy 经候选代理对目标做一次连通性体检：只要隧道建立并拿到任意
// HTTP 响应（含 403/404——封禁态本身就证明代理能把流量送到目标）即视为健康；
// 传输层失败/超时才淘汰候选。
func candidateHealthy(ctx context.Context, candidate, targetHost string) bool {
	proxyURL, err := url.Parse("http://" + candidate)
	if err != nil {
		return false
	}
	probeCtx, cancel := context.WithTimeout(ctx, healthProbeTimeout)
	defer cancel()

	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		// 不跟随跳转，任何最终响应都只用来证明「隧道通」。
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	for _, scheme := range []string{"https", "http"} {
		req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, scheme+"://"+targetHost+"/", nil)
		if err != nil {
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		_ = resp.Body.Close()
		return true
	}
	return false
}
