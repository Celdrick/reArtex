package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// 本文件验证 kind=host 自定义上架机制（hotfix4）：轮换工具以 system=false/
// kind=host 出现在「自定义工具」页，但执行器仍是 hostTools() 里的 Go 处理器，
// 自定义执行器不得覆盖它；绑定经 PUT /api/tools/{key} 可改、可恢复默认；
// 自定义 CRUD 接口对 host 行一律拒绝。全部回环，无外部访问。

// newHostToolServer builds a Server backed by the test Postgres and guarantees a
// canonical host-tool seed state. Skips when Postgres is unavailable.
func newHostToolServer(t *testing.T) *Server {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { m.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	for _, k := range proxyRotateToolKeys() {
		if _, err := m.PG().Exec(`DELETE FROM tools WHERE key=$1`, k); err != nil {
			t.Fatal(err)
		}
	}
	s.seedProxyRotateTools()
	// 收尾强制恢复代码默认：用例里有人造过 legacy 行/改过绑定，first-insert
	// 播种不会覆盖，必须显式 UpsertHostToolForce，避免污染同库后续用例。
	t.Cleanup(func() {
		agents, _ := json.Marshal([]string{"pentest", "worker", "auto", "mainagent"})
		for _, ht := range s.proxyRotateTools() {
			schema, _ := json.Marshal(ht.InputSchema())
			if err := m.PG().UpsertHostToolForce(ht.Name(), ht.Description(), schema, agents); err != nil {
				t.Errorf("cleanup reset %s: %v", ht.Name(), err)
			}
		}
		agent.InvalidateAssembly()
	})
	return s
}

func TestProxyRotateHostSeedShape(t *testing.T) {
	s := newHostToolServer(t)
	pg := s.m.PG()
	for _, key := range proxyRotateToolKeys() {
		row, err := pg.GetTool(key)
		if err != nil || row == nil {
			t.Fatalf("GetTool %s: %v (nil=%v)", key, err, row == nil)
		}
		if row.System {
			t.Fatalf("%s 必须在自定义侧(system=false)，实际 system=true", key)
		}
		if row.Kind != "host" {
			t.Fatalf("%s kind=%s, want host", key, row.Kind)
		}
		// JSONB 往返会规范化空白，按结构比较。
		var execHandler struct {
			Handler string `json:"handler"`
		}
		if err := json.Unmarshal(row.Exec, &execHandler); err != nil || execHandler.Handler != key {
			t.Fatalf("%s exec=%s, want handler 指向 Go 工具名 (err=%v)", key, string(row.Exec), err)
		}
		if !row.Enabled {
			t.Fatalf("%s 播种后应启用", key)
		}
		wantDefault := []string{"pentest", "worker", "auto", "mainagent"}
		if len(row.Agents) != len(wantDefault) {
			t.Fatalf("%s 默认绑定=%v, want %v", key, row.Agents, wantDefault)
		}
		for i, a := range wantDefault {
			if row.Agents[i] != a {
				t.Fatalf("%s 默认绑定=%v, want %v", key, row.Agents, wantDefault)
			}
		}
	}

	// 旧的 system=true/builtin 形态会被一次性收养（保留运维改过的绑定）。
	if _, err := pg.Exec(`DELETE FROM tools WHERE key='rotate_task_proxy'`); err != nil {
		t.Fatal(err)
	}
	schema, _ := json.Marshal(map[string]any{"type": "object"})
	if err := pg.SeedTool("rotate_task_proxy", "legacy", schema, json.RawMessage(`["recon","goals"]`)); err != nil {
		t.Fatal(err)
	}
	// 清掉一次性迁移标记，走 seed 内的真实收养分支。
	if _, err := pg.Exec(`DELETE FROM settings WHERE key='proxy_rotate_tools_seed_v2'`); err != nil {
		t.Fatal(err)
	}
	s.seedProxyRotateTools()
	row, _ := pg.GetTool("rotate_task_proxy")
	if row == nil || row.System || row.Kind != "host" {
		t.Fatalf("builtin→host 收养失败: %+v", row)
	}
	if len(row.Agents) != 2 || row.Agents[0] != "recon" || row.Description != "legacy" {
		t.Fatalf("收养不应改动绑定/描述: %+v", row)
	}
}

func TestHostToolsSkippedByCustomExecutorAndGoHandlerWins(t *testing.T) {
	s := newHostToolServer(t)

	// 1) customTools() 绝不能为 host 行构造执行器（否则会用坏桩覆盖 Go 处理器）。
	custom, err := s.customTools()
	if err != nil {
		t.Fatalf("customTools: %v", err)
	}
	for _, ct := range custom {
		for _, k := range proxyRotateToolKeys() {
			if ct.Name() == k {
				t.Fatalf("customTools 不得包含 host 工具 %s", k)
			}
		}
	}

	// 2) 证明这个 skip 是承重的：若误建，buildCustomTool 对 host 只会产出
	//    「未知自定义工具类型」坏桩。
	stub := s.buildCustomTool(&db.Tool{Key: "rotate_task_proxy", Kind: "host", Description: "x"})
	stubRes, _ := stub.Call(context.Background(), json.RawMessage(`{}`), nil)
	if !stubRes.IsError || !strings.Contains(stubRes.Flatten(), "未知自定义工具类型") {
		t.Fatalf("host 行的自定义执行器应为坏桩，实际: %s", stubRes.Flatten())
	}

	// 3) 按 hostTools() 的真实注册顺序（Go 处理器在前、自定义在后）建注册表，
	//    rotate_task_proxy 必须解析到 Go 处理器：无任务身份时返回它专属的中文
	//    错误，而不是坏桩文案。
	reg := actool.NewRegistry(append(s.proxyRotateTools(), custom...)...)
	got, ok := reg.Get("rotate_task_proxy")
	if !ok {
		t.Fatal("注册表缺少 rotate_task_proxy")
	}
	res, callErr := got.Call(context.Background(), json.RawMessage(`{}`), nil)
	if callErr != nil {
		t.Fatalf("Call: %v", callErr)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "任务运行上下文") {
		t.Fatalf("解析到的不是 Go 处理器（坏桩会报未知类型），实际: %s", res.Flatten())
	}
}

func TestHostToolBindingUpdateViaAPIAndReset(t *testing.T) {
	s := newHostToolServer(t)
	pg := s.m.PG()
	key := "clear_task_proxy"

	// PUT /api/tools/{key}：改描述/绑定/停用，必须落库且保持 host 身份。
	body := bytes.NewReader(mustJSON(map[string]any{
		"description": "运维自定义描述",
		"schema":      map[string]any{"type": "object"},
		"agents":      []string{"worker"},
		"enabled":     false,
	}))
	req := httptest.NewRequest(http.MethodPut, "/api/tools/"+key, body)
	req.SetPathValue("key", key)
	rec := httptest.NewRecorder()
	s.pgUpdateTool(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT host tool status=%d body=%s", rec.Code, rec.Body.String())
	}
	row, _ := pg.GetTool(key)
	if row == nil || row.Kind != "host" || row.System || row.Enabled {
		t.Fatalf("绑定编辑后行形态错误: %+v", row)
	}
	if len(row.Agents) != 1 || row.Agents[0] != "worker" || row.Description != "运维自定义描述" {
		t.Fatalf("绑定/描述未持久化: %+v", row)
	}

	// POST /api/tools/{key}/reset：恢复代码默认，仍是 system=false/host。
	req = httptest.NewRequest(http.MethodPost, "/api/tools/"+key+"/reset", bytes.NewReader(nil))
	req.SetPathValue("key", key)
	rec = httptest.NewRecorder()
	s.pgResetTool(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("reset host tool status=%d body=%s", rec.Code, rec.Body.String())
	}
	row2, _ := pg.GetTool(key)
	if row2 == nil || row2.System || row2.Kind != "host" || !row2.Enabled {
		t.Fatalf("reset 后行形态错误: %+v", row2)
	}
	if len(row2.Agents) != 4 {
		t.Fatalf("reset 未恢复默认绑定: %+v", row2.Agents)
	}

	// 未知 key 仍然 404（host 分支不能吞掉无关 key）。
	req = httptest.NewRequest(http.MethodPost, "/api/tools/no_such_host_tool/reset", bytes.NewReader(nil))
	req.SetPathValue("key", "no_such_host_tool")
	rec = httptest.NewRecorder()
	s.pgResetTool(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("未知 key reset 应 404，实际 %d", rec.Code)
	}
}

func TestHostToolRejectedByCustomEndpoints(t *testing.T) {
	s := newHostToolServer(t)
	key := "rotate_task_proxy"

	// 自定义更新接口：host 行 400。
	req := httptest.NewRequest(http.MethodPut, "/api/tools/custom/"+key,
		bytes.NewReader(mustJSON(map[string]any{"kind": "shell", "agents": []string{}})))
	req.SetPathValue("key", key)
	rec := httptest.NewRecorder()
	s.pgUpdateCustomTool(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("自定义更新 host 行应 400，实际 %d body=%s", rec.Code, rec.Body.String())
	}

	// 自定义删除接口：host 行 400，且行仍在。
	req = httptest.NewRequest(http.MethodDelete, "/api/tools/custom/"+key, bytes.NewReader(nil))
	req.SetPathValue("key", key)
	rec = httptest.NewRecorder()
	s.pgDeleteCustomTool(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("删除 host 行应 400，实际 %d body=%s", rec.Code, rec.Body.String())
	}
	if row, _ := s.m.PG().GetTool(key); row == nil || row.Kind != "host" {
		t.Fatalf("被拒绝的删除不应动 host 行: %+v", row)
	}

	// 新建接口的 kind 白名单不接受 host。
	req = httptest.NewRequest(http.MethodPost, "/api/tools/custom",
		bytes.NewReader(mustJSON(map[string]any{"key": "host_sneak", "kind": "host"})))
	rec = httptest.NewRecorder()
	s.pgCreateCustomTool(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("kind=host 新建应 400，实际 %d body=%s", rec.Code, rec.Body.String())
	}
	if row, _ := s.m.PG().GetTool("host_sneak"); row != nil {
		t.Fatal("被拒绝的 host 新建不应落库")
	}
}
