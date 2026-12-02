package db

import (
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/Autumn-27/artex/config"
)

// hotfix3 任务级出口轮换的 settings 键。全部走现有 key-value settings 表，
// 不新增表/迁移：密钥类的 proxy_provider_token 以应用层密文落库（AES-256-GCM，
// AAD 绑定键名，与 miniprogram_tokens / LLM profile 同一套 db.crypto 原语）。
const (
	// SettingProxyProviderBaseURL 是换 IP 供应商的提取地址（可指向内网/回环 mock）。
	SettingProxyProviderBaseURL = "proxy_provider_base_url"
	// SettingProxyProviderToken 是供应商鉴权参数的密文落库键，永不回显明文。
	SettingProxyProviderToken = "proxy_provider_token"
	// SettingProxyRotateMaxPerTask 限制单任务累计轮换次数，防止失控刷量。
	SettingProxyRotateMaxPerTask = "proxy_rotate_max_per_task"
	// SettingProxyRotateEnabled 是轮换能力总开关（默认开）。
	SettingProxyRotateEnabled = "proxy_rotate_enabled"
)

// 默认值与文档/前端占位一致；未配置时读侧回落到这里。
const (
	DefaultProxyProviderBaseURL    = "http://bapi.51daili.com/getapi2"
	DefaultProxyRotateMaxPerTask   = 5
	proxyRotateMaxPerTaskHardLimit = 50
)

// proxyTokenAAD 把密文绑定到 settings 行语义：密文挪去别的键/别的库即解不开。
const proxyTokenAAD = SettingProxyProviderToken

// proxyTokenCipherPrefix 标记本功能写入的密文。读侧只认带标记的值——本功能没有
// 历史明文数据，无法识别的内容一律按损坏处理，避免把杂散值当令牌发给供应商。
const proxyTokenCipherPrefix = "enc:v1:"

// ErrProxyTokenNotConfigured 在令牌未配置/已清空时返回，调用方据此给出可操作提示。
var ErrProxyTokenNotConfigured = errors.New("代理供应商令牌未配置")

// ProxyRotateEnabled 读总开关，未配置时默认开启（能力随 traffic_capture 生效，
// 真正的准入仍由任务范围门 + egressGate 双重把关）。
func (d *DB) ProxyRotateEnabled() bool {
	return d.GetBool(SettingProxyRotateEnabled, true)
}

// ProxyRotateMaxPerTask 读单任务轮换上限，非法/非正值回落到默认。
func (d *DB) ProxyRotateMaxPerTask() int {
	n := d.GetInt(SettingProxyRotateMaxPerTask, DefaultProxyRotateMaxPerTask)
	if n <= 0 {
		return DefaultProxyRotateMaxPerTask
	}
	if n > proxyRotateMaxPerTaskHardLimit {
		return proxyRotateMaxPerTaskHardLimit
	}
	return n
}

// ProxyProviderBaseURL 读供应商提取地址，未配置时返回内置默认。
func (d *DB) ProxyProviderBaseURL() string {
	v, ok, err := d.GetSetting(SettingProxyProviderBaseURL)
	if err != nil || !ok || strings.TrimSpace(v) == "" {
		return DefaultProxyProviderBaseURL
	}
	return strings.TrimSpace(v)
}

// validateProxyProviderBaseURL 把供应商提取地址收紧为「纯 http(s) 基址」：
// 只允许 scheme://host[:port][/path]。查询串（?rid/uid 等）、userinfo、
// fragment、opaque 形式与空主机一律拒绝——令牌类参数必须走加密的
// proxy_provider_token 设置，杜绝把带令牌的完整提取 URL 粘进明文设置。
func validateProxyProviderBaseURL(raw string) error {
	if raw == "" {
		return errors.New("供应商地址不能为空")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("供应商地址非法: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("供应商地址需以 http:// 或 https:// 开头")
	}
	if u.Opaque != "" {
		return errors.New("供应商地址不支持 opaque 形式，需为 http(s)://主机/路径")
	}
	if u.Host == "" || u.Hostname() == "" {
		return errors.New("供应商地址缺少主机")
	}
	if u.User != nil {
		return errors.New("供应商地址不允许携带 userinfo（账号口令请走加密令牌设置）")
	}
	if u.RawQuery != "" {
		return errors.New("供应商地址不允许携带查询串（?rid/uid 等令牌参数请配置到加密的供应商令牌，不要粘进明文地址）")
	}
	if u.Fragment != "" {
		return errors.New("供应商地址不允许携带 #fragment")
	}
	return nil
}

// SetProxyProviderBaseURL 校验并保存供应商提取地址（仅 http/https、必须带主机，
// 拒绝查询串/userinfo/fragment/opaque，仅允许可选路径）。
func (d *DB) SetProxyProviderBaseURL(raw string) error {
	raw = strings.TrimSpace(raw)
	if err := validateProxyProviderBaseURL(raw); err != nil {
		return err
	}
	return d.SetSetting(SettingProxyProviderBaseURL, raw)
}

// SetProxyProviderToken 以主密钥加密后落库。空串表示清空。未配置主密钥时
// fail-closed 拒绝写入——本功能的令牌不允许明文落库。
func (d *DB) SetProxyProviderToken(plain string) error {
	plain = strings.TrimSpace(plain)
	if plain == "" {
		// 清空 = 删除整行：让「已清空」与「从未配置」无法区分，也避免留下
		// 空值行让 fail-closed 的存在性检查产生歧义。
		return d.DeleteSetting(SettingProxyProviderToken)
	}
	key, err := config.MasterKey()
	if err != nil {
		return fmt.Errorf("读主密钥: %w", err)
	}
	if len(key) == 0 {
		return errors.New("未配置主密钥（ARTEX_MASTER_KEY_FILE）：代理供应商令牌只能加密落库，请先配置主密钥")
	}
	cipher, err := encryptSecret(plain, key, proxyTokenAAD)
	if err != nil {
		return fmt.Errorf("加密供应商令牌: %w", err)
	}
	return d.SetSetting(SettingProxyProviderToken, proxyTokenCipherPrefix+cipher)
}

// ProxyProviderTokenSet 报告令牌是否已配置（只回布尔，绝不回显值）。
func (d *DB) ProxyProviderTokenSet() bool {
	v, ok, err := d.GetSetting(SettingProxyProviderToken)
	return err == nil && ok && strings.HasPrefix(v, proxyTokenCipherPrefix)
}

// ProxyProviderToken 解密并返回令牌明文，仅供服务端发起供应商请求时读取，
// 禁止进入日志/审计/响应体。
func (d *DB) ProxyProviderToken() (string, error) {
	v, ok, err := d.GetSetting(SettingProxyProviderToken)
	if err != nil {
		return "", err
	}
	if !ok || strings.TrimSpace(v) == "" {
		return "", ErrProxyTokenNotConfigured
	}
	if !strings.HasPrefix(v, proxyTokenCipherPrefix) {
		return "", errors.New("供应商令牌落库格式无法识别（缺少加密标记），请重新配置")
	}
	key, err := config.MasterKey()
	if err != nil {
		return "", fmt.Errorf("读主密钥: %w", err)
	}
	if len(key) == 0 {
		return "", errors.New("令牌已加密落库但当前未配置主密钥，无法解密")
	}
	plain, err := decryptSecret(strings.TrimPrefix(v, proxyTokenCipherPrefix), key, proxyTokenAAD)
	if err != nil {
		return "", fmt.Errorf("供应商令牌解密失败（主密钥不匹配或值被改过）: %w", err)
	}
	return plain, nil
}
