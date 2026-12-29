package core

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"testing"

	panel "github.com/wyx2685/v2node/api/v2board"
	xraytls "github.com/xtls/xray-core/transport/internet/tls"
)

func buildPanelECHFixture(t *testing.T, outerSNI string) (echKeyB64 string, echConfigListB64 string, privBytes []byte) {
	t.Helper()
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate x25519 key: %v", err)
	}
	pubBytes := priv.PublicKey().Bytes()
	privBytes = priv.Bytes()
	const configID byte = 42

	var cfgData []byte
	cfgData = append(cfgData, configID)
	cfgData = binary.BigEndian.AppendUint16(cfgData, 0x0020) // DHKEM(X25519, HKDF-SHA256)
	cfgData = binary.BigEndian.AppendUint16(cfgData, 32)
	cfgData = append(cfgData, pubBytes...)
	suites := []uint16{0x0001, 0x0001, 0x0001, 0x0002, 0x0001, 0x0003}
	cfgData = binary.BigEndian.AppendUint16(cfgData, uint16(len(suites)*2))
	for _, s := range suites {
		cfgData = binary.BigEndian.AppendUint16(cfgData, s)
	}
	cfgData = append(cfgData, 0) // maximum_name_length
	cfgData = append(cfgData, byte(len(outerSNI)))
	cfgData = append(cfgData, []byte(outerSNI)...)
	cfgData = binary.BigEndian.AppendUint16(cfgData, 0) // extensions

	var echConfig []byte
	echConfig = binary.BigEndian.AppendUint16(echConfig, 0xfe0d)
	echConfig = binary.BigEndian.AppendUint16(echConfig, uint16(len(cfgData)))
	echConfig = append(echConfig, cfgData...)

	var echConfigList []byte
	echConfigList = binary.BigEndian.AppendUint16(echConfigList, uint16(len(echConfig)))
	echConfigList = append(echConfigList, echConfig...)

	var panelKeys []byte
	panelKeys = binary.BigEndian.AppendUint16(panelKeys, uint16(len(echConfig)))
	panelKeys = append(panelKeys, echConfig...)
	panelKeys = binary.BigEndian.AppendUint16(panelKeys, 1) // num_keys
	panelKeys = append(panelKeys, configID)
	panelKeys = binary.BigEndian.AppendUint16(panelKeys, 32)
	panelKeys = append(panelKeys, privBytes...)

	return base64.StdEncoding.EncodeToString(panelKeys), base64.StdEncoding.EncodeToString(echConfigList), privBytes
}

func TestPrepareECHServerKeys_PanelFormatAndXrayCompatibility(t *testing.T) {
	echKey, _, privBytes := buildPanelECHFixture(t, "cdn.example.com")

	xrayB64, err := PrepareECHServerKeys(panel.TlsSettings{
		Ech:           "custom",
		EchServerName: "cdn.example.com",
		EchKey:        echKey,
	})
	if err != nil {
		t.Fatalf("PrepareECHServerKeys failed: %v", err)
	}
	if xrayB64 == "" {
		t.Fatal("expected non-empty xray ECHServerKeys")
	}

	// 验证 Xray-core 原生 ConvertToGoECHKeys 能够无错解析且私钥字节完全一致
	raw, err := base64.StdEncoding.DecodeString(xrayB64)
	if err != nil {
		t.Fatalf("decode converted key: %v", err)
	}
	goKeys, err := xraytls.ConvertToGoECHKeys(raw)
	if err != nil {
		t.Fatalf("xray ConvertToGoECHKeys failed: %v", err)
	}
	if len(goKeys) != 1 {
		t.Fatalf("expected 1 ECH key, got %d", len(goKeys))
	}
	if string(goKeys[0].PrivateKey) != string(privBytes) {
		t.Fatal("private key mismatch after conversion")
	}

	// 再次调用应命中缓存并返回一致结果
	cachedB64, err := PrepareECHServerKeys(panel.TlsSettings{
		Ech:    "custom",
		EchKey: echKey,
	})
	if err != nil || cachedB64 != xrayB64 {
		t.Fatalf("cache lookup mismatch: err=%v", err)
	}

	// 原生 Xray 格式输入也应直接兼容通过
	nativeB64, err := PrepareECHServerKeys(panel.TlsSettings{
		Ech:    "custom",
		EchKey: xrayB64,
	})
	if err != nil || nativeB64 != xrayB64 {
		t.Fatalf("native xray ECHServerKeys passthrough failed: err=%v", err)
	}
}

func TestPrepareECHServerKeys_NonCustomAndMismatchRejected(t *testing.T) {
	// 非 custom 模式应返回空串不报错
	for _, mode := range []string{"", "none", "cloudflare"} {
		out, err := PrepareECHServerKeys(panel.TlsSettings{Ech: mode})
		if err != nil || out != "" {
			t.Fatalf("mode=%q expected empty/nil, got %q / %v", mode, out, err)
		}
	}

	// 篡改私钥 1 字节必须被公私钥匹配校验拦截
	echKey, _, _ := buildPanelECHFixture(t, "front.example.net")
	raw, _ := base64.StdEncoding.DecodeString(echKey)
	raw[len(raw)-1] ^= 0xff
	badKey := base64.StdEncoding.EncodeToString(raw)
	if _, err := PrepareECHServerKeys(panel.TlsSettings{Ech: "custom", EchKey: badKey}); err == nil {
		t.Fatal("expected mismatch error when private key is corrupted")
	}
}

func TestBuildShadowsocks_ObfsHTTPCompatibility(t *testing.T) {
	nodeInfo := &panel.NodeInfo{
		Id:   10,
		Type: "shadowsocks",
		Common: &panel.CommonNode{
			Protocol:        "shadowsocks",
			ServerPort:      18388,
			Cipher:          "aes-256-gcm",
			Obfs:            "http",
			Network:         "http",
			NetworkSettings: json.RawMessage(`{"host":"cdn.test.local"}`),
		},
	}
	in, err := buildInbound(nodeInfo, "ss-obfs-test")
	if err != nil {
		t.Fatalf("buildInbound shadowsocks obfs failed: %v", err)
	}
	if in == nil {
		t.Fatal("expected non-nil inbound config")
	}
}
