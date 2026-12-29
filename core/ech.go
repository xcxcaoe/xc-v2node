package core

import (
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"

	panel "github.com/wyx2685/v2node/api/v2board"
)

const maxECHKeyCacheEntries = 512

var (
	echKeyCache      sync.Map // [32]byte sha256 -> string (base64 Xray ECHServerKeys)
	echKeyCacheCount atomic.Int64
)

// PrepareECHServerKeys 将面板下发的自定义 ECH 密钥（支持 shuv2b/gvboard 格式、Xray 原生格式与 PEM 格式）
// 验证并转换为 Xray-core TLSConfig.ECHServerKeys 所需的 Base64 编码，内置线程安全缓存避免重复解码与校验。
func PrepareECHServerKeys(tlsSettings panel.TlsSettings) (string, error) {
	if !strings.EqualFold(strings.TrimSpace(tlsSettings.Ech), "custom") {
		return "", nil
	}
	rawKey := strings.TrimSpace(tlsSettings.EchKey)
	if rawKey == "" {
		return "", errors.New("custom ECH enabled but tls_settings.ech_key is empty")
	}

	sum := sha256.Sum256([]byte(rawKey))
	if cached, ok := echKeyCache.Load(sum); ok {
		return cached.(string), nil
	}

	converted, err := convertPanelECHKeyToXrayBase64(rawKey)
	if err != nil {
		return "", err
	}

	if echKeyCacheCount.Load() >= maxECHKeyCacheEntries {
		echKeyCache.Range(func(k, _ any) bool {
			echKeyCache.Delete(k)
			return true
		})
		echKeyCacheCount.Store(0)
	}
	if _, loaded := echKeyCache.LoadOrStore(sum, converted); !loaded {
		echKeyCacheCount.Add(1)
	}
	return converted, nil
}

// convertPanelECHKeyToXrayBase64 解析并验证 ECH 私钥+配置，输出 Xray ConvertToGoECHKeys 格式的 Base64：
// Repeated entry: uint16(len(sk)) || sk || uint16(len(echConfig)) || echConfig
func convertPanelECHKeyToXrayBase64(input string) (string, error) {
	trimmed := strings.TrimSpace(input)
	if len(trimmed) > 131072 {
		return "", errors.New("ech_key oversized")
	}

	var raw []byte
	if strings.Contains(trimmed, "-----BEGIN") {
		block, _ := pem.Decode([]byte(trimmed))
		if block == nil || len(block.Bytes) == 0 {
			return "", errors.New("invalid PEM in ech_key")
		}
		raw = block.Bytes
	} else {
		var err error
		raw, err = base64.StdEncoding.DecodeString(trimmed)
		if err != nil {
			raw, err = base64.RawStdEncoding.DecodeString(trimmed)
			if err != nil {
				return "", fmt.Errorf("invalid base64 in ech_key: %w", err)
			}
		}
	}

	// 1) 优先匹配面板 shuv2b/gvboard Helper::generateEchKeyPair 格式：
	//    uint16(len(echConfig)) || echConfig(0xfe0d...) || uint16(numKeys=1) || uint8(configID) || uint16(32) || sk[32]
	if xrayBytes, ok, err := tryParsePanelMarshalECHKeys(raw); ok {
		if err != nil {
			return "", err
		}
		return base64.StdEncoding.EncodeToString(xrayBytes), nil
	}

	// 2) 兼容 Xray 原生 ECHServerKeys 格式：
	//    repeated { uint16(len(sk)) || sk || uint16(len(echConfig)) || echConfig }
	if err := validateXrayECHServerKeys(raw); err == nil {
		return base64.StdEncoding.EncodeToString(raw), nil
	}

	return "", errors.New("unrecognized ech_key format (expected panel MarshalECHKeys or Xray ECHServerKeys)")
}

func tryParsePanelMarshalECHKeys(raw []byte) ([]byte, bool, error) {
	// 最小长度：2(cfgLen) + 4(ver+len) + 2(numKeys) + 1(cfgID) + 2(skLen) + 32(sk)
	if len(raw) < 43 {
		return nil, false, nil
	}
	cfgLen := int(binary.BigEndian.Uint16(raw[0:2]))
	if cfgLen < 12 || 2+cfgLen+2 > len(raw) {
		return nil, false, nil
	}
	echConfig := raw[2 : 2+cfgLen]
	// 校验单条 ECHConfig 版本 0xfe0d 与内部长度一致
	if echConfig[0] != 0xfe || echConfig[1] != 0x0d {
		return nil, false, nil
	}
	innerLen := int(binary.BigEndian.Uint16(echConfig[2:4]))
	if innerLen+4 != len(echConfig) {
		return nil, true, fmt.Errorf("invalid ECHConfig inner length: got %d, want %d", innerLen+4, len(echConfig))
	}

	rest := raw[2+cfgLen:]
	numKeys := int(binary.BigEndian.Uint16(rest[0:2]))
	if numKeys != 1 {
		return nil, true, fmt.Errorf("unsupported ECH key count: %d", numKeys)
	}
	if len(rest) != 2+1+2+32 {
		return nil, true, fmt.Errorf("invalid panel ECH key trailer length: %d", len(rest))
	}
	cfgID := rest[2]
	if cfgID != echConfig[4] {
		return nil, true, fmt.Errorf("ECH config_id mismatch: key=%d config=%d", cfgID, echConfig[4])
	}
	skLen := int(binary.BigEndian.Uint16(rest[3:5]))
	if skLen != 32 {
		return nil, true, fmt.Errorf("unsupported ECH private key length: %d", skLen)
	}
	sk := rest[5:37]

	// 校验 X25519 私钥与 ECHConfig 内嵌公钥数学匹配，防止错配配置导致上线握手全部失败
	if err := verifyECHKeyMatchesConfig(sk, echConfig); err != nil {
		return nil, true, err
	}

	// 组装为 Xray ConvertToGoECHKeys 格式：uint16(len(sk)) || sk || uint16(len(echConfig)) || echConfig
	out := make([]byte, 0, 2+len(sk)+2+len(echConfig))
	out = binary.BigEndian.AppendUint16(out, uint16(len(sk)))
	out = append(out, sk...)
	out = binary.BigEndian.AppendUint16(out, uint16(len(echConfig)))
	out = append(out, echConfig...)
	return out, true, nil
}

func verifyECHKeyMatchesConfig(sk []byte, echConfig []byte) error {
	// ECHConfig layout:
	// [0..1] version=0xfe0d
	// [2..3] length
	// [4]    config_id
	// [5..6] kem_id (0x0020 = DHKEM(X25519, HKDF-SHA256))
	// [7..8] public_key len (32)
	// [9..40] public_key bytes
	if len(echConfig) < 41 {
		return errors.New("ECHConfig too short for X25519 public key")
	}
	kemID := binary.BigEndian.Uint16(echConfig[5:7])
	if kemID != 0x0020 {
		return nil // 非 X25519 KEM 跳过 X25519 派生校验
	}
	pubLen := int(binary.BigEndian.Uint16(echConfig[7:9]))
	if pubLen != 32 || len(echConfig) < 9+pubLen {
		return fmt.Errorf("invalid X25519 public key length in ECHConfig: %d", pubLen)
	}
	expectedPub := echConfig[9 : 9+32]
	priv, err := ecdh.X25519().NewPrivateKey(sk)
	if err != nil {
		return fmt.Errorf("invalid X25519 ECH private key: %w", err)
	}
	derivedPub := priv.PublicKey().Bytes()
	for i := 0; i < 32; i++ {
		if derivedPub[i] != expectedPub[i] {
			return errors.New("ECH private key does not match public key in ECHConfig")
		}
	}
	return nil
}

func validateXrayECHServerKeys(raw []byte) error {
	if len(raw) < 16 {
		return errors.New("xray ECHServerKeys too short")
	}
	off := 0
	count := 0
	for off < len(raw) {
		if off+2 > len(raw) {
			return errors.New("truncated sk length")
		}
		skLen := int(binary.BigEndian.Uint16(raw[off : off+2]))
		off += 2
		if skLen == 0 || off+skLen+2 > len(raw) {
			return errors.New("truncated sk body")
		}
		sk := raw[off : off+skLen]
		off += skLen

		cfgLen := int(binary.BigEndian.Uint16(raw[off : off+2]))
		off += 2
		if cfgLen < 12 || off+cfgLen > len(raw) {
			return errors.New("truncated config body")
		}
		cfg := raw[off : off+cfgLen]
		off += cfgLen

		if cfg[0] != 0xfe || cfg[1] != 0x0d {
			return errors.New("invalid ECHConfig version in xray ECHServerKeys")
		}
		if len(sk) == 32 {
			if err := verifyECHKeyMatchesConfig(sk, cfg); err != nil {
				return err
			}
		}
		count++
	}
	if count == 0 {
		return errors.New("empty xray ECHServerKeys")
	}
	return nil
}
