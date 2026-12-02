package db

import (
	"strings"
	"testing"
)

// TestProxyRotateDefaults 钉住未配置时的回落到文档默认，且总开关默认开。
func TestProxyRotateDefaults(t *testing.T) {
	d := openTestDB(t)
	if !d.ProxyRotateEnabled() {
		t.Fatal("轮换开关默认应为开")
	}
	if got := d.ProxyRotateMaxPerTask(); got != DefaultProxyRotateMaxPerTask {
		t.Fatalf("默认上限 = %d，期望 %d", got, DefaultProxyRotateMaxPerTask)
	}
	if got := d.ProxyProviderBaseURL(); got != DefaultProxyProviderBaseURL {
		t.Fatalf("默认供应商地址 = %q，期望 %q", got, DefaultProxyProviderBaseURL)
	}
	if d.ProxyProviderTokenSet() {
		t.Fatal("初始状态令牌应为未配置")
	}
	if _, err := d.ProxyProviderToken(); err != ErrProxyTokenNotConfigured {
		t.Fatalf("未配置时期望 ErrProxyTokenNotConfigured，得到 %v", err)
	}
}

// TestProxyRotateTokenEncryptedAtRest 是本功能的保密红线：
// settings 表里绝不允许出现令牌明文，读回必须经主密钥解密。
func TestProxyRotateTokenEncryptedAtRest(t *testing.T) {
	d := openTestDB(t)
	withMasterKey(t)

	const secret = "rid=SECRET-ROTATE-TOKEN-12345"
	if err := d.SetProxyProviderToken(secret); err != nil {
		t.Fatalf("SetProxyProviderToken: %v", err)
	}
	if !d.ProxyProviderTokenSet() {
		t.Fatal("写入后应报告已配置")
	}

	var stored string
	if err := d.QueryRow(`SELECT value FROM settings WHERE key=$1`, SettingProxyProviderToken).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stored, secret) {
		t.Fatal("令牌明文不得落库")
	}
	if !strings.HasPrefix(stored, proxyTokenCipherPrefix) {
		t.Fatalf("落库值必须带密文标记，实际前缀 %q", stored[:min(8, len(stored))])
	}

	got, err := d.ProxyProviderToken()
	if err != nil {
		t.Fatalf("解密读回失败: %v", err)
	}
	if got != secret {
		t.Fatal("解密值与原文不一致")
	}

	// 清空：回到未配置状态。
	if err := d.SetProxyProviderToken(""); err != nil {
		t.Fatalf("清空令牌: %v", err)
	}
	if d.ProxyProviderTokenSet() {
		t.Fatal("清空后应报告未配置")
	}
}

// TestProxyRotateTokenRejectsPlaintextWithoutMasterKey 钉住 fail-closed：
// 没主密钥时不许把令牌明文写进库。
func TestProxyRotateTokenRejectsPlaintextWithoutMasterKey(t *testing.T) {
	d := openTestDB(t)
	t.Setenv("ARTEX_MASTER_KEY_FILE", "")
	if err := d.SetProxyProviderToken("rid=NO-KEY-MUST-FAIL"); err == nil {
		t.Fatal("未配置主密钥时写入必须被拒绝")
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM settings WHERE key=$1`, SettingProxyProviderToken).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatal("被拒绝的写入不得落库")
	}
}

// TestProxyRotateMaxClampAndBaseURLValidation 覆盖数值钳制与地址校验。
func TestProxyRotateMaxClampAndBaseURLValidation(t *testing.T) {
	d := openTestDB(t)

	if err := d.SetSetting(SettingProxyRotateMaxPerTask, "0"); err != nil {
		t.Fatal(err)
	}
	if got := d.ProxyRotateMaxPerTask(); got != DefaultProxyRotateMaxPerTask {
		t.Fatalf("非正值应回落默认，得到 %d", got)
	}
	if err := d.SetSetting(SettingProxyRotateMaxPerTask, "99999"); err != nil {
		t.Fatal(err)
	}
	if got := d.ProxyRotateMaxPerTask(); got != proxyRotateMaxPerTaskHardLimit {
		t.Fatalf("超硬上限应钳制，得到 %d", got)
	}
	if err := d.SetSetting(SettingProxyRotateMaxPerTask, "3"); err != nil {
		t.Fatal(err)
	}
	if got := d.ProxyRotateMaxPerTask(); got != 3 {
		t.Fatalf("合法值应原样返回，得到 %d", got)
	}

	for _, bad := range []string{"", "ftp://127.0.0.1:18082", "not-a-url", "http://"} {
		if err := d.SetProxyProviderBaseURL(bad); err == nil {
			t.Fatalf("非法供应商地址 %q 必须被拒绝", bad)
		}
	}
	const mock = "http://127.0.0.1:18082/getapi2"
	if err := d.SetProxyProviderBaseURL(mock); err != nil {
		t.Fatalf("合法回环 mock 地址应接受: %v", err)
	}
	if got := d.ProxyProviderBaseURL(); got != mock {
		t.Fatalf("读回地址 = %q，期望 %q", got, mock)
	}
}
