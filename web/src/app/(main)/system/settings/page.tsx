"use client";

import * as React from "react";

import {
  CpuIcon,
  FlaskConicalIcon,
  KeyboardIcon,
  RadioTowerIcon,
  SearchIcon,
  ShieldAlertIcon,
  ShuffleIcon,
} from "lucide-react";
import { toast } from "sonner";

import { EgressGovernanceNotice } from "@/components/egress-governance-notice";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { api } from "@/lib/api";
import { CHAT_SEND_MODE_OPTIONS, type ChatSendMode, setChatSendMode, useChatSendMode } from "@/lib/chat-send-mode";
import type { Settings } from "@/lib/types";

import { UpdateCard } from "./_components/update-card";

export default function SystemSettingsPage() {
  const [trafficCapture, setTrafficCapture] = React.useState(false);
  const [agentTrafficBinding, setAgentTrafficBinding] = React.useState(false);
  const [webSearch, setWebSearch] = React.useState(false);
  const [backend, setBackend] = React.useState("ddgs");
  const [braveKeySet, setBraveKeySet] = React.useState(false);
  const [braveKeyInput, setBraveKeyInput] = React.useState("");
  const [tavilyKeySet, setTavilyKeySet] = React.useState(false);
  const [tavilyKeyInput, setTavilyKeyInput] = React.useState("");
  const [savingTavilyKey, setSavingTavilyKey] = React.useState(false);
  const [proxyInput, setProxyInput] = React.useState("");
  const [savingProxy, setSavingProxy] = React.useState(false);
  const [globalProxyInput, setGlobalProxyInput] = React.useState("");
  const [savingGlobalProxy, setSavingGlobalProxy] = React.useState(false);
  // hotfix5：录制代理 CONNECT 追加端口白名单（默认恒放 443，逗号分隔）。
  const [egressPortsInput, setEgressPortsInput] = React.useState("");
  const [savingEgressPorts, setSavingEgressPorts] = React.useState(false);
  // 任务级代理轮换（WAF 出口池）：地址明文回显、令牌只回布尔位、上限正整数。
  const [proxyRotateEnabled, setProxyRotateEnabled] = React.useState(true);
  const [proxyBaseURLInput, setProxyBaseURLInput] = React.useState("");
  const [savingProxyBaseURL, setSavingProxyBaseURL] = React.useState(false);
  const [proxyTokenInput, setProxyTokenInput] = React.useState("");
  const [savingProxyToken, setSavingProxyToken] = React.useState(false);
  const [proxyTokenSet, setProxyTokenSet] = React.useState(false);
  const [proxyMaxInput, setProxyMaxInput] = React.useState("5");
  const [savingProxyMax, setSavingProxyMax] = React.useState(false);
  const [testing, setTesting] = React.useState(false);
  const [loaded, setLoaded] = React.useState(false);
  const [saving, setSaving] = React.useState(false);
  const [savingKey, setSavingKey] = React.useState(false);
  const [pyInterp, setPyInterp] = React.useState("");
  const [workers, setWorkers] = React.useState("3");
  const [savingWorkers, setSavingWorkers] = React.useState(false);
  const [masterKeyConfigured, setMasterKeyConfigured] = React.useState<boolean | null>(null);
  // 操作约束注入范围(默认都开)。
  const [injectPlanner, setInjectPlanner] = React.useState(true);
  const [injectWorker, setInjectWorker] = React.useState(true);
  // 实验功能:noa 上下文压缩(默认关)。
  const [noaCompaction, setNoaCompaction] = React.useState(false);
  // 纯前端偏好：不走 /api/settings，直接读写 localStorage。
  const sendMode = useChatSendMode();

  const apply = React.useCallback((s: Settings) => {
    setTrafficCapture(!!s.traffic_capture);
    setAgentTrafficBinding(!!s.agent_traffic_binding);
    setWebSearch(!!s.web_search_enabled);
    setBackend(s.web_search_backend || "ddgs");
    setBraveKeySet(!!s.brave_key_set);
    setTavilyKeySet(!!s.tavily_key_set);
    setProxyInput(s.web_search_proxy ?? "");
    setGlobalProxyInput(s.global_proxy ?? "");
    setEgressPortsInput(s.egress_allowed_ports ?? "");
    setPyInterp(s.python_interpreter ?? "");
    setWorkers(String(s.workers ?? 3));
    setInjectPlanner(s.constraints_inject_planner !== false);
    setInjectWorker(s.constraints_inject_worker !== false);
    setNoaCompaction(!!s.noa_compaction);
    setProxyRotateEnabled(s.proxy_rotate_enabled !== false);
    setProxyBaseURLInput(s.proxy_provider_base_url ?? "");
    setProxyTokenSet(!!s.proxy_provider_token_set);
    setProxyMaxInput(String(s.proxy_rotate_max_per_task ?? 5));
  }, []);

  const saveWorkers = () => {
    const n = Number(workers);
    if (!Number.isInteger(n) || n <= 0) {
      toast.error("并发数必须是大于 0 的整数");
      return;
    }
    setSavingWorkers(true);
    api
      .setSettings({ workers: n })
      .then((s) => {
        apply(s);
        toast.success("已保存并发工作 agent 数（对之后启动的任务生效）");
      })
      .catch((e) => toast.error("保存失败：" + (e as Error).message))
      .finally(() => setSavingWorkers(false));
  };

  const savePython = () => {
    setSaving(true);
    api
      .setSettings({ python_interpreter: pyInterp.trim() })
      .then((s) => {
        apply(s);
        toast.success("已保存 Python 解释器配置");
      })
      .catch((e) => toast.error("保存失败：" + (e as Error).message))
      .finally(() => setSaving(false));
  };
  const detectPython = () => {
    setSaving(true);
    api
      .detectPython()
      .then((r) => setPyInterp(r.python_interpreter))
      .catch(() => undefined)
      .finally(() => setSaving(false));
  };

  React.useEffect(() => {
    api
      .settings()
      .then(apply)
      .catch(() => undefined)
      .finally(() => setLoaded(true));
    // 加密主密钥状态（0.13.2 告知面）：llm_profiles 与小程序 token 池的加密
    // 落库都跟随它，未配置时这两类凭据明文落过渡列。
    api
      .mpEncryptionStatus()
      .then((st) => setMasterKeyConfigured(st.master_key_configured))
      .catch(() => setMasterKeyConfigured(null));
  }, [apply]);

  const toggleTraffic = (v: boolean) => {
    setTrafficCapture(v); // optimistic
    setSaving(true);
    api
      .setSettings({ traffic_capture: v })
      .then(apply)
      .catch(() => setTrafficCapture(!v)) // revert on failure
      .finally(() => setSaving(false));
  };

  const toggleInjectPlanner = (v: boolean) => {
    setInjectPlanner(v); // optimistic
    api
      .setSettings({ constraints_inject_planner: v })
      .then(apply)
      .catch(() => setInjectPlanner(!v)); // revert on failure
  };

  const toggleAgentTrafficBinding = (v: boolean) => {
    setAgentTrafficBinding(v);
    setSaving(true);
    api
      .setSettings({ agent_traffic_binding: v })
      .then((s) => {
        apply(s);
        toast.success(v ? "已开启 Agent 自动绑定流量" : "已关闭 Agent 自动绑定流量");
      })
      .catch((e) => {
        setAgentTrafficBinding(!v);
        toast.error(`保存失败：${(e as Error).message}`);
      })
      .finally(() => setSaving(false));
  };

  const toggleInjectWorker = (v: boolean) => {
    setInjectWorker(v); // optimistic
    api
      .setSettings({ constraints_inject_worker: v })
      .then(apply)
      .catch(() => setInjectWorker(!v)); // revert on failure
  };

  const toggleNoaCompaction = (v: boolean) => {
    setNoaCompaction(v); // optimistic
    api
      .setSettings({ noa_compaction: v })
      .then((s) => {
        apply(s);
        toast.success(v ? "已开启 noa 上下文压缩（对之后启动的运行生效）" : "已关闭 noa 上下文压缩（恢复内置压缩）");
      })
      .catch((e) => {
        setNoaCompaction(!v); // revert on failure
        toast.error(`保存失败：${(e as Error).message}`);
      });
  };

  // Persist a web-search patch (enable and/or backend). Optimistic with refetch.
  const saveWebSearch = (patch: Partial<Settings>) => {
    setSaving(true);
    api
      .setSettings(patch)
      .then((s) => {
        apply(s);
        toast.success("已保存网络搜索配置");
      })
      .catch((e) => {
        toast.error("保存失败：" + (e as Error).message);
        api
          .settings()
          .then(apply)
          .catch(() => undefined);
      })
      .finally(() => setSaving(false));
  };

  const saveBraveKey = () => {
    setSavingKey(true);
    api
      .setSettings({ brave_search_api_key: braveKeyInput })
      .then((s) => {
        apply(s);
        setBraveKeyInput("");
        toast.success("已保存 Brave API Key");
      })
      .catch((e) => toast.error("保存失败：" + (e as Error).message))
      .finally(() => setSavingKey(false));
  };

  const saveTavilyKey = () => {
    setSavingTavilyKey(true);
    api
      .setSettings({ tavily_search_api_key: tavilyKeyInput })
      .then((s) => {
        apply(s);
        setTavilyKeyInput("");
        toast.success("已保存 Tavily API Key");
      })
      .catch((e) => toast.error("保存失败：" + (e as Error).message))
      .finally(() => setSavingTavilyKey(false));
  };

  const saveProxy = () => {
    setSavingProxy(true);
    api
      .setSettings({ web_search_proxy: proxyInput.trim() })
      .then((s) => {
        apply(s);
        toast.success(proxyInput.trim() ? "已保存出口代理" : "已清除出口代理（改为直连）");
      })
      .catch((e) => toast.error("保存失败：" + (e as Error).message))
      .finally(() => setSavingProxy(false));
  };

  const saveGlobalProxy = () => {
    setSavingGlobalProxy(true);
    api
      .setSettings({ global_proxy: globalProxyInput.trim() })
      .then((s) => {
        apply(s);
        toast.success(globalProxyInput.trim() ? "已保存全局代理" : "已清除全局代理（改为直连）");
      })
      .catch((e) => toast.error("保存失败：" + (e as Error).message))
      .finally(() => setSavingGlobalProxy(false));
  };

  const saveEgressPorts = () => {
    setSavingEgressPorts(true);
    api
      .setSettings({ egress_allowed_ports: egressPortsInput.trim() })
      .then((s) => {
        apply(s);
        toast.success(egressPortsInput.trim() ? "已保存出网端口白名单" : "已清除追加端口（仅默认 443）");
      })
      .catch((e) => toast.error("保存失败：" + (e as Error).message))
      .finally(() => setSavingEgressPorts(false));
  };

  // hotfix6：全端口放行开关。开启即把 egress_allowed_ports 置为哨兵 "all"
  // （后端只松端口面，主机授权范围/ForbiddenIP/私网/环回/身份仍生效）；关闭
  // 回到默认（仅 443 + 下方名单）。all 态直接由存储字符串派生，无需额外字段。
  const egressAll = egressPortsInput.trim().toLowerCase() === "all";
  const toggleEgressAll = (v: boolean) => {
    const next = v ? "all" : "";
    setSavingEgressPorts(true);
    api
      .setSettings({ egress_allowed_ports: next })
      .then((s) => {
        apply(s);
        toast.success(v ? "已允许所有目标端口（仍受任务授权范围限制）" : "已关闭全端口放行（回到默认 443 + 名单）");
      })
      .catch((e) => toast.error("保存失败：" + (e as Error).message))
      .finally(() => setSavingEgressPorts(false));
  };

  // ---- 任务级代理轮换（WAF 出口池）----
  const toggleProxyRotate = (v: boolean) => {
    setProxyRotateEnabled(v); // optimistic
    api
      .setSettings({ proxy_rotate_enabled: v })
      .then(apply)
      .catch((e) => {
        setProxyRotateEnabled(!v);
        toast.error("保存失败：" + (e as Error).message);
      });
  };

  const saveProxyBaseURL = () => {
    const url = proxyBaseURLInput.trim();
    if (!url) {
      toast.error("供应商地址不能为空（未配置时使用内置默认地址）");
      return;
    }
    setSavingProxyBaseURL(true);
    api
      .setSettings({ proxy_provider_base_url: url })
      .then((s) => {
        apply(s);
        toast.success("已保存供应商提取地址");
      })
      .catch((e) => {
        toast.error("保存失败：" + (e as Error).message);
        api
          .settings()
          .then(apply)
          .catch(() => undefined); // 回滚表单到已存值
      })
      .finally(() => setSavingProxyBaseURL(false));
  };

  const saveProxyToken = () => {
    if (!proxyTokenInput) {
      toast.error("请输入要保存的令牌（清空请用「清除令牌」按钮）");
      return;
    }
    setSavingProxyToken(true);
    api
      .setSettings({ proxy_provider_token: proxyTokenInput })
      .then((s) => {
        apply(s);
        setProxyTokenInput("");
        toast.success("已加密保存供应商令牌");
      })
      .catch((e) => toast.error("保存失败：" + (e as Error).message))
      .finally(() => setSavingProxyToken(false));
  };

  const clearProxyToken = () => {
    setSavingProxyToken(true);
    api
      .setSettings({ proxy_provider_token: "" })
      .then((s) => {
        apply(s);
        setProxyTokenInput("");
        toast.success("已清除供应商令牌");
      })
      .catch((e) => toast.error("清除失败：" + (e as Error).message))
      .finally(() => setSavingProxyToken(false));
  };

  const saveProxyMax = () => {
    const n = Number(proxyMaxInput);
    if (!Number.isInteger(n) || n <= 0) {
      toast.error("单任务轮换上限必须是大于 0 的整数");
      return;
    }
    if (n > 50) {
      toast.error("单任务轮换上限不能超过 50");
      return;
    }
    setSavingProxyMax(true);
    api
      .setSettings({ proxy_rotate_max_per_task: n })
      .then((s) => {
        apply(s);
        toast.success("已保存单任务轮换上限");
      })
      .catch((e) => toast.error("保存失败：" + (e as Error).message))
      .finally(() => setSavingProxyMax(false));
  };

  // Run a real "test" search ("test") against the CURRENT form values (backend +
  // proxy + entered key), falling back to saved values server-side. Toasts result.
  const runTest = () => {
    setTesting(true);
    api
      .testWebSearch({
        web_search_backend: backend,
        web_search_proxy: proxyInput.trim(),
        brave_search_api_key: braveKeyInput,
        tavily_search_api_key: tavilyKeyInput,
      })
      .then((r) => {
        if (r.ok) toast.success(`搜索测试成功 · ${r.backend} 返回 ${r.count} 条结果`);
        else toast.error("搜索测试失败：" + (r.error || "未知错误"));
      })
      .catch((e) => toast.error("搜索测试失败：" + (e as Error).message))
      .finally(() => setTesting(false));
  };

  // brave-free selected but no key stored and none being entered → tool stays off.
  const braveNeedsKey = webSearch && backend === "brave-free" && !braveKeySet;

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">系统配置</h1>
        <p className="text-muted-foreground text-sm">全局运行时开关</p>
      </div>

      {/* 出网治理状态：本页就是「流量捕获 / 全局代理 / 操作约束」这些出网相关配置的
          所在地，所以出网到底管住了哪些通道、哪些没管住，放在这里最不容易被忽略。 */}
      <EgressGovernanceNotice />

      {/* 多列而非 grid：网络搜索卡片比其余高数倍，且高度随所选后端变化（brave/tavily
          的 key 输入是条件渲染）。grid 会按最高的一张撑满整行、在旁边留下大片空白，
          多列则自动按内容高度平衡填充。卡片间距靠 mb 而非 gap——多列布局下
          column-gap 只管列间距，行间距要由子元素自己给。 */}
      <div className="columns-1 gap-4 md:gap-6 lg:columns-2">
        <UpdateCard />

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">加密主密钥</CardTitle>
            <CardDescription>
              llm_profiles 与小程序 token 池的加密落库跟随主密钥（ARTEX_MASTER_KEY_FILE 环境变量指向密钥文件）。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <span className="text-sm text-muted-foreground">
              {masterKeyConfigured === null
                ? "状态读取失败"
                : masterKeyConfigured
                  ? "已配置 · 新写入的凭据 AES-256-GCM 加密落库"
                  : "未配置 · 凭据明文落过渡列（token_plain / api_key），配置环境变量后新写入即加密"}
            </span>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <RadioTowerIcon className="size-4" />
              流量捕获
            </CardTitle>
            <CardDescription>
              开启后，所有 Agent 的 HTTP 流量经记录代理全量落库，并向 Agent 注入 traffic_search / traffic_get
              工具与代理配置（提示词含代理说明）。
              <br />
              关闭（默认）时不记录任何流量：Agent
              <b>不会</b>拿到代理配置与流量工具，提示词也<b>不含</b>代理相关内容。切换后会即时重建 Agent 生效。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="traffic-capture" className="text-sm font-normal text-muted-foreground">
              {trafficCapture ? "已开启 · 正在记录流量并注入代理" : "已关闭 · 不记录、不注入代理"}
            </Label>
            <Switch
              id="traffic-capture"
              checked={trafficCapture}
              disabled={!loaded || saving}
              onCheckedChange={toggleTraffic}
            />
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <RadioTowerIcon className="size-4" />
              Agent 自动绑定流量
            </CardTitle>
            <CardDescription id="agent-traffic-binding-description">
              默认关闭。开启后，漏洞入库时触发的报告 Agent 会核对已有 HTTP 请求/响应，关联对应流量后再编写报告。
              <b>查阅数据包及额外的工具调用会增加 Token 消耗。</b>
              <br />
              TCP、未抓包或没有匹配流量时仍可正常上报。此开关不影响流量捕获、人工绑定及已保存证据的查看。 对下一轮 Agent
              生效；关闭后会立即拒绝新的自动绑定。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="agent-traffic-binding" className="text-sm font-normal text-muted-foreground">
              {agentTrafficBinding ? "已开启 · 会增加 Token 消耗" : "已关闭 · 可继续人工绑定"}
            </Label>
            <Switch
              id="agent-traffic-binding"
              aria-describedby="agent-traffic-binding-description"
              checked={agentTrafficBinding}
              disabled={!loaded || saving}
              onCheckedChange={toggleAgentTrafficBinding}
            />
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <RadioTowerIcon className="size-4" />
              全局代理
            </CardTitle>
            <CardDescription>
              所有 Agent 的<b>目标流量</b>经此代理出网（隐藏源 IP / 走跳板）。支持 <b>http / https / socks5</b>，可带{" "}
              <code>user:pass</code> 认证。留空=直连。
              <br />
              开启<b>流量捕获</b>时，它作为记录代理的<b>上游</b>（流量仍全量落库，再经此代理出网）；关闭捕获时，直接注入
              Agent 的 bash / WebFetch 出网。与网络搜索代理、LLM 代理相互独立。
              <br />
              <b>提示</b>：socks5 在<b>关闭捕获</b>时依赖各命令行工具对 <code>ALL_PROXY</code> 的支持（curl
              可用，部分工具可能忽略）； 若主要用 socks5，建议开启流量捕获——此路径由 MITM
              亲自拨号，工具无感知、稳定生效。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-2">
            <Label htmlFor="global-proxy" className="text-sm font-normal text-muted-foreground">
              代理地址
            </Label>
            <div className="flex items-center gap-2">
              <Input
                id="global-proxy"
                autoComplete="off"
                placeholder="socks5://user:pass@host:1080 或 http://host:port（留空=直连）"
                value={globalProxyInput}
                disabled={!loaded || savingGlobalProxy}
                onChange={(e) => setGlobalProxyInput(e.target.value)}
              />
              <Button type="button" onClick={saveGlobalProxy} disabled={!loaded || savingGlobalProxy}>
                保存
              </Button>
            </div>
            <p className="text-muted-foreground text-xs">
              {globalProxyInput.trim() ? "已配置 · 所有目标流量经此代理出网" : "未配置 · 目标流量直连出网"}
            </p>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldAlertIcon className="size-4" />
              出网端口白名单
            </CardTitle>
            <CardDescription>
              录制代理对 <code>CONNECT</code> 隧道默认只放行 <b>443</b>。任务出口轮换到非 443 端口的代理（如
              <code>9091</code>）时，必须把该端口追加到此名单，否则代理会以 403 拒绝建连。多个端口用逗号分隔（1-65535）；
              留空 = 仅 443。环回目标不受此名单限制。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <div className="flex items-center justify-between gap-4 rounded-md border border-amber-500/40 bg-amber-500/10 p-3">
              <div className="flex flex-col gap-0.5">
                <Label htmlFor="egress-all-ports" className="text-sm font-medium">
                  允许所有目标端口（危险，仍受任务授权范围限制）
                </Label>
                <p className="text-muted-foreground text-xs">
                  开启后 CONNECT 对 1-65535 全部放行（不再只限 443 + 名单）。主机授权范围、
                  ForbiddenIP/私网/环回策略与任务身份仍然生效，不会变成开放中继。
                </p>
              </div>
              <Switch
                id="egress-all-ports"
                checked={egressAll}
                disabled={!loaded || savingEgressPorts}
                onCheckedChange={toggleEgressAll}
              />
            </div>
            <Label htmlFor="egress-ports" className="text-sm font-normal text-muted-foreground">
              追加允许端口{egressAll ? "（全端口模式下不生效）" : ""}
            </Label>
            <div className="flex items-center gap-2">
              <Input
                id="egress-ports"
                autoComplete="off"
                placeholder="9091, 8080（留空=仅默认 443）"
                value={egressPortsInput}
                disabled={!loaded || savingEgressPorts || egressAll}
                onChange={(e) => setEgressPortsInput(e.target.value)}
              />
              <Button
                type="button"
                onClick={saveEgressPorts}
                disabled={!loaded || savingEgressPorts || egressAll}
              >
                保存
              </Button>
            </div>
            <p className="text-muted-foreground text-xs">
              {egressAll
                ? "全端口模式 · 1-65535 放行（端口面），主机范围/IP 策略仍生效"
                : egressPortsInput.trim()
                  ? `已配置 · 443 恒放行，另追加 ${egressPortsInput.trim()}`
                  : "未配置 · 仅放行默认 443"}
            </p>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShuffleIcon className="size-4" />
              代理轮换（WAF 出口池）
            </CardTitle>
            <CardDescription>
              任务级出口轮换：Worker 发现当前出口被目标 WAF/限流封禁（多次 403/429/503、TLS 重置或黑洞）时，可调用
              <code> rotate_task_proxy </code>
              向供应商提取新出口、体检后绑定到当前任务；其它任务与全局代理不受影响。仅在目标属于任务授权范围时生效。
              <br />
              配置项热读、即时生效，无需重建 Agent。地址与上限明文回显；<b>令牌只回「是否已配置」，永不回显明文</b>
              （AES-256-GCM 加密落库，需先配置加密主密钥）。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            <p className="text-muted-foreground text-xs">
              进程级环境变量不在本页：<code>ARTEX_MASTER_KEY_FILE</code>（密钥文件 <code>secrets/master.key</code>，经
              docker-compose.override.yml 只读挂载）、<code>AMBER_*_TOKEN</code>（secrets/amber.env）、PG DSN（compose
              secret <code>secrets/pg_dsn</code>）与根目录 <code>.env</code>{" "}
              的部署变量，改动后需重启容器；本页主密钥卡片只展示其状态。
              <b>代理供应商令牌是本页的加密设置（AES-256-GCM），不是环境变量。</b>
            </p>
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="proxy-rotate-enabled" className="text-sm font-normal text-muted-foreground">
                {proxyRotateEnabled ? "已开启 · 封禁后允许任务级换出口" : "已关闭 · rotate_task_proxy 策略拒绝"}
              </Label>
              <Switch
                id="proxy-rotate-enabled"
                checked={proxyRotateEnabled}
                disabled={!loaded}
                onCheckedChange={toggleProxyRotate}
              />
            </div>

            <div className="grid gap-1.5">
              <Label htmlFor="proxy-provider-url" className="text-sm font-normal text-muted-foreground">
                供应商提取地址（仅 http/https，不带查询串/userinfo/fragment；令牌走下方加密字段）
              </Label>
              <div className="flex items-center gap-2">
                <Input
                  id="proxy-provider-url"
                  autoComplete="off"
                  placeholder="http://bapi.51daili.com/getapi2（留空保存将被拒绝；未配置时用内置默认）"
                  value={proxyBaseURLInput}
                  disabled={!loaded || savingProxyBaseURL}
                  onChange={(e) => setProxyBaseURLInput(e.target.value)}
                />
                <Button type="button" onClick={saveProxyBaseURL} disabled={!loaded || savingProxyBaseURL}>
                  保存
                </Button>
              </div>
              <p className="text-muted-foreground text-xs">当前生效：{proxyBaseURLInput || "（内置默认地址）"}</p>
            </div>

            <div className="grid gap-1.5">
              <Label htmlFor="proxy-provider-token" className="text-sm font-normal text-muted-foreground">
                供应商令牌 / 提取查询参数（write-only，只在保存时发送；留空点保存不会改动已存值）
              </Label>
              <div className="flex items-center gap-2">
                <Input
                  id="proxy-provider-token"
                  type="password"
                  autoComplete="new-password"
                  placeholder={proxyTokenSet ? "已配置 · 输入新令牌覆盖" : "未配置 · 输入令牌后保存"}
                  value={proxyTokenInput}
                  disabled={!loaded || savingProxyToken}
                  onChange={(e) => setProxyTokenInput(e.target.value)}
                />
                <Button type="button" onClick={saveProxyToken} disabled={!loaded || savingProxyToken}>
                  保存令牌
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  onClick={clearProxyToken}
                  disabled={!loaded || savingProxyToken || !proxyTokenSet}
                >
                  清除令牌
                </Button>
              </div>
              <p className="text-muted-foreground text-xs">
                {proxyTokenSet ? "令牌已配置（token_set=true，明文不回显）" : "令牌未配置（token_set=false）"}
              </p>
              <p className="text-muted-foreground text-xs">
                可直接粘贴完整查询串：
                <code>
                  packid=…&amp;time=…&amp;qty=…&amp;port=…&amp;format=txt&amp;dt=…&amp;dtc=…&amp;rid=…&amp;uid=…
                </code>
                （即完整提取 URL 中 <code>?</code> 之后的部分）。保存后由服务端加密并在调用供应商时自动拼到地址后；base
                URL 必须保持无查询串/userinfo/fragment。
              </p>
            </div>

            <div className="grid gap-1.5">
              <Label htmlFor="proxy-rotate-max" className="text-sm font-normal text-muted-foreground">
                单任务成功轮换上限（正整数，最大 50；clear_task_proxy 不重置计数）
              </Label>
              <div className="flex items-center gap-2">
                <Input
                  id="proxy-rotate-max"
                  type="number"
                  min={1}
                  max={50}
                  className="w-40"
                  value={proxyMaxInput}
                  disabled={!loaded || savingProxyMax}
                  onChange={(e) => setProxyMaxInput(e.target.value)}
                />
                <Button type="button" onClick={saveProxyMax} disabled={!loaded || savingProxyMax}>
                  保存
                </Button>
              </div>
            </div>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldAlertIcon className="size-4" />
              操作约束注入
            </CardTitle>
            <CardDescription>
              开启后，把每个任务的<b>操作约束</b>（在任务总览「操作约束」里维护的 allow/deny 条目）拼进对应 Agent
              的系统提示，用来框定探索边界（如「仅测当前端口」「禁止爆破」）。
              <br />
              可分别控制注入到 <b>规划者（planner）</b>与 <b>执行者（worker）</b>
              ；默认都开。切换即时生效（下一轮读取），无需重建 Agent。关闭后该 Agent 不再看到约束。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="inject-planner" className="text-sm font-normal text-muted-foreground">
                注入规划者（planner）{injectPlanner ? " · 已开启" : " · 已关闭"}
              </Label>
              <Switch
                id="inject-planner"
                checked={injectPlanner}
                disabled={!loaded}
                onCheckedChange={toggleInjectPlanner}
              />
            </div>
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="inject-worker" className="text-sm font-normal text-muted-foreground">
                注入执行者（worker）{injectWorker ? " · 已开启" : " · 已关闭"}
              </Label>
              <Switch
                id="inject-worker"
                checked={injectWorker}
                disabled={!loaded}
                onCheckedChange={toggleInjectWorker}
              />
            </div>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <FlaskConicalIcon className="size-4" />
              实验功能
            </CardTitle>
            <CardDescription>
              尚在验证中的机制，默认关闭。可能改变 Agent 行为或影响稳定性，请在了解影响后启用。
              <br />
              <b>noa 上下文压缩</b>：由模型主动压缩长对话历史（norma v0.4.0）。开启后平台接入的四类 Agent（
              <b>规划者 / 执行者 / 主 Agent / 对话</b>）改用 noa 接管上下文，取代内置压缩，
              压缩原文会归档到任务工作目录下便于回溯。切换即时生效（对之后启动的运行生效），无需重建 Agent；
              关闭后立即恢复内置压缩。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="noa-compaction" className="text-sm font-normal text-muted-foreground">
              noa 上下文压缩{noaCompaction ? " · 已开启" : " · 已关闭"}
            </Label>
            <Switch
              id="noa-compaction"
              checked={noaCompaction}
              disabled={!loaded}
              onCheckedChange={toggleNoaCompaction}
            />
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <SearchIcon className="size-4" />
              网络搜索
            </CardTitle>
            <CardDescription>
              这是网络搜索的<b>总开关 + 来源配置</b>。开启后，才能在<b>每个 Agent 的配置</b>里单独选择是否启用
              <b>web_search</b>（仅返回标题/链接/摘要，不抓取正文；抓取由 WebFetch 负责）。网络搜索<b>不走</b>
              记录代理，独立于流量捕获。
              <br />
              来源可选 <b>DuckDuckGo（ddgs）</b>（无需 Key）、<b>Brave（免费版）</b>（需填写 Brave API Key）、{" "}
              <b>Tavily</b>（需填写 Tavily API Key）或 <b>DeepSeek</b>（复用当前 LLM 配置）。总开关关闭时，各 Agent
              的网络搜索开关不可用。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="web-search" className="text-sm font-normal text-muted-foreground">
                {webSearch ? "总开关已开启 · 可在各 Agent 配置里单独启用" : "已关闭 · 各 Agent 无法启用网络搜索"}
              </Label>
              <Switch
                id="web-search"
                checked={webSearch}
                disabled={!loaded || saving}
                onCheckedChange={(v) => {
                  setWebSearch(v); // optimistic
                  saveWebSearch({ web_search_enabled: v });
                }}
              />
            </div>

            {webSearch && (
              <div className="flex items-center justify-between gap-4">
                <Label className="text-sm font-normal text-muted-foreground">搜索来源</Label>
                <Select
                  value={backend}
                  disabled={!loaded || saving}
                  onValueChange={(v) => {
                    setBackend(v); // optimistic
                    saveWebSearch({ web_search_backend: v });
                  }}
                >
                  <SelectTrigger className="w-48 shrink-0">
                    <SelectValue placeholder="选择来源" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="ddgs">DuckDuckGo（ddgs · 免费无 Key）</SelectItem>
                    <SelectItem value="brave-free">Brave（免费版 · 需 Key）</SelectItem>
                    <SelectItem value="tavily">Tavily（需 Key）</SelectItem>
                    <SelectItem value="deepseek">DeepSeek（官方）</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            )}

            {webSearch && backend === "deepseek" && (
              <div className="border-border/60 bg-muted/30 flex flex-col gap-2 rounded-md border p-3">
                <p className="text-sm font-medium">DeepSeek 官方联网搜索</p>
                <p className="text-muted-foreground text-xs leading-relaxed">
                  该来源直接复用<b>当前激活的 LLM 配置</b>。因此它
                  <b>仅支持 DeepSeek 官方模型</b>，且该配置<b>必须使用 anthropic 协议</b>
                  ——DeepSeek 的 OpenAI 协议端点不支持服务端搜索。切换 LLM 配置后此来源可能失效。
                </p>
                <p className="text-muted-foreground text-xs leading-relaxed">
                  与其它来源不同，搜索由 <b>DeepSeek 服务端执行</b>：每次搜索会额外消耗一次模型调用（产生 Token
                  费用），搜索请求<b>不经过上面的出口代理</b>，也<b>不计入流量留痕</b>；返回结果<b>只有标题和链接</b>
                  （无摘要），需要正文时由 WebFetch 抓取。
                </p>
                <p className="text-muted-foreground text-xs leading-relaxed">
                  是否满足上述条件由你自行确认，系统不做拦截；可用下方「测试搜索」按钮实际跑一次来验证。
                </p>
              </div>
            )}

            {webSearch && backend === "brave-free" && (
              <div className="flex flex-col gap-2">
                <Label htmlFor="brave-key" className="text-sm font-normal text-muted-foreground">
                  Brave Search API Key
                  {braveKeySet && <span className="ml-2 text-xs text-emerald-500">已配置</span>}
                </Label>
                <div className="flex items-center gap-2">
                  <Input
                    id="brave-key"
                    type="password"
                    autoComplete="off"
                    placeholder={braveKeySet ? "已配置（留空则不变）" : "输入 Brave API Key"}
                    value={braveKeyInput}
                    disabled={!loaded || savingKey}
                    onChange={(e) => setBraveKeyInput(e.target.value)}
                  />
                  <Button
                    type="button"
                    onClick={saveBraveKey}
                    disabled={!loaded || savingKey || braveKeyInput.trim() === ""}
                  >
                    保存
                  </Button>
                </div>
                {braveNeedsKey && (
                  <p className="text-xs text-amber-500">
                    已选择 Brave 但尚未配置 Key —— 在保存 Key 之前，搜索工具不会启用。
                  </p>
                )}
                <p className="text-muted-foreground text-xs">
                  免费版额度约 2,000 次/月。前往 https://brave.com/search/api/ 获取 Key。
                </p>
              </div>
            )}

            {webSearch && backend === "tavily" && (
              <div className="flex flex-col gap-2">
                <Label htmlFor="tavily-key" className="text-sm font-normal text-muted-foreground">
                  Tavily Search API Key
                  {tavilyKeySet && <span className="ml-2 text-xs text-emerald-500">已配置</span>}
                </Label>
                <div className="flex items-center gap-2">
                  <Input
                    id="tavily-key"
                    type="password"
                    autoComplete="off"
                    placeholder={tavilyKeySet ? "已配置（留空则不变）" : "输入 Tavily API Key（tvly-…）"}
                    value={tavilyKeyInput}
                    disabled={!loaded || savingTavilyKey}
                    onChange={(e) => setTavilyKeyInput(e.target.value)}
                  />
                  <Button
                    type="button"
                    onClick={saveTavilyKey}
                    disabled={!loaded || savingTavilyKey || tavilyKeyInput.trim() === ""}
                  >
                    保存
                  </Button>
                </div>
                {webSearch && backend === "tavily" && !tavilyKeySet && (
                  <p className="text-xs text-amber-500">
                    已选择 Tavily 但尚未配置 Key —— 在保存 Key 之前，搜索工具不会启用。
                  </p>
                )}
                <p className="text-muted-foreground text-xs">前往 https://tavily.com 注册并获取 API Key。</p>
              </div>
            )}

            {webSearch && (
              <div className="flex flex-col gap-2">
                <Label htmlFor="ws-proxy" className="text-sm font-normal text-muted-foreground">
                  出口代理（可选）
                </Label>
                <div className="flex items-center gap-2">
                  <Input
                    id="ws-proxy"
                    autoComplete="off"
                    placeholder="http://host:port 或 socks5://host:port（留空=直连）"
                    value={proxyInput}
                    disabled={!loaded || savingProxy}
                    onChange={(e) => setProxyInput(e.target.value)}
                  />
                  <Button type="button" onClick={saveProxy} disabled={!loaded || savingProxy}>
                    保存
                  </Button>
                </div>
                <p className="text-muted-foreground text-xs">
                  独立出口代理，仅用于访问搜索端点（VPN/SOCKS 等）。与记录流量的 MITM 代理无关；网络不通时经此代理访问。
                </p>
              </div>
            )}

            {webSearch && (
              <div className="flex items-center justify-between gap-4 border-t pt-4">
                <p className="text-muted-foreground text-xs">
                  用当前配置（来源 + 代理 + Key）实际搜索一次「test」，验证是否可用。
                </p>
                <Button
                  type="button"
                  variant="outline"
                  onClick={runTest}
                  disabled={!loaded || testing}
                  className="shrink-0"
                >
                  {testing ? "测试中…" : "测试搜索"}
                </Button>
              </div>
            )}
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <RadioTowerIcon className="size-4" />
              自定义脚本 · Python 解释器
            </CardTitle>
            <CardDescription>
              自定义 <b>script</b> 类型工具用它跑 Python。开机会自动检测（python3 优先）；此处可手填 venv /
              特定版本的绝对路径，留空则运行时自动检测。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <div className="flex items-center gap-2">
              <Input
                className="font-mono text-sm"
                placeholder="/usr/bin/python3（留空=自动检测）"
                value={pyInterp}
                disabled={!loaded || saving}
                onChange={(e) => setPyInterp(e.target.value)}
              />
              <Button variant="outline" onClick={detectPython} disabled={!loaded || saving}>
                重新检测
              </Button>
              <Button onClick={savePython} disabled={!loaded || saving}>
                保存
              </Button>
            </div>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <CpuIcon className="size-4" />
              工作并发 · Work Agent 数
            </CardTitle>
            <CardDescription>
              每个任务并发运行的工作 agent 数量（默认 3）。数值越大并发探测越多、消耗也越高。修改后
              <b>对之后启动的任务生效</b>，正在运行的任务不受影响。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <div className="flex items-center gap-2">
              <Input
                type="number"
                min={1}
                className="w-32 font-mono text-sm"
                placeholder="3"
                value={workers}
                disabled={!loaded || savingWorkers}
                onChange={(e) => setWorkers(e.target.value)}
              />
              <Button onClick={saveWorkers} disabled={!loaded || savingWorkers}>
                保存
              </Button>
            </div>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <KeyboardIcon className="size-4" />
              会话输入框发送键位
            </CardTitle>
            <CardDescription>
              对话页与任务详情的主 Agent 会话输入框共用此设置，选择后立即生效、无需保存。
              <br />
              该偏好<b>只存在本浏览器</b>，不随账号同步，换浏览器或清理站点数据后需重新设置。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="chat-send-mode" className="text-sm font-normal text-muted-foreground">
              发送方式
            </Label>
            <Select value={sendMode} onValueChange={(v) => setChatSendMode(v as ChatSendMode)}>
              <SelectTrigger id="chat-send-mode" className="w-72">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {CHAT_SEND_MODE_OPTIONS.map((option) => (
                  <SelectItem key={option.value} value={option.value}>
                    {option.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
