package server

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// TestLLMProfileDTOAPIKeySet 角色策略页的「可用性」前提：DTO 只暴露密钥是否
// 存在的布尔位，区分无密钥（真不可用）与 pool_exclude（仅不参与轮询）。
func TestLLMProfileDTOAPIKeySet(t *testing.T) {
	cases := []struct {
		name string
		p    *db.LLMProfile
		want bool
	}{
		{"密文存在（线上主形态）", &db.LLMProfile{APIKeyCipher: "v1:abc", APIKeyHint: "…a3f2"}, true},
		{"仅 hint（无主密钥的明文部署兜底）", &db.LLMProfile{APIKeyHint: "…0001"}, true},
		{"密文与 hint 皆空（无密钥）", &db.LLMProfile{}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.p.ID = 7
			tc.p.Name = "p"
			dto := llmProfileDTO(tc.p)
			if dto.APIKeySet != tc.want {
				t.Fatalf("APIKeySet = %v, want %v", dto.APIKeySet, tc.want)
			}
			// 序列化结果里只能出现布尔位，绝不能带任何密钥字段。
			raw, err := json.Marshal(dto)
			if err != nil {
				t.Fatal(err)
			}
			s := string(raw)
			if !strings.Contains(s, `"api_key_set":`+boolLit(tc.want)) {
				t.Fatalf("JSON 缺 api_key_set 或取值不符：%s", s)
			}
			for _, leak := range []string{"api_key_cipher", `"api_key":`, "v1:abc"} {
				if strings.Contains(s, leak) {
					t.Fatalf("DTO 泄露密钥字段 %q：%s", leak, s)
				}
			}
		})
	}
}

func boolLit(b bool) string {
	if b {
		return "true"
	}
	return "false"
}
