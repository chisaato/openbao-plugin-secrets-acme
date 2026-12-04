package acme

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// rsaCertFor 生成指定模长位数的 RSA 自签证书（CN=example.com）。
func rsaCertFor(t *testing.T, bits int) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example.com"},
		DNSNames:     []string{"example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// ecdsaCertFor 生成指定曲线的 ECDSA 自签证书（CN=example.com）。
func ecdsaCertFor(t *testing.T, curve elliptic.Curve) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example.com"},
		DNSNames:     []string{"example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestParseCertAlgorithmsECDSA(t *testing.T) {
	certPEM := ecdsaCertFor(t, elliptic.P256())
	keyAlg, sigAlg := parseCertAlgorithms(certPEM)
	require.Equal(t, "ECDSA P-256", keyAlg)
	require.Equal(t, "ECDSA-SHA256", sigAlg)
}

func TestParseCertAlgorithmsECDSAP384(t *testing.T) {
	certPEM := ecdsaCertFor(t, elliptic.P384())
	keyAlg, sigAlg := parseCertAlgorithms(certPEM)
	require.Equal(t, "ECDSA P-384", keyAlg)
	require.Equal(t, "ECDSA-SHA384", sigAlg)
}

func TestParseCertAlgorithmsRSA(t *testing.T) {
	certPEM := rsaCertFor(t, 3072)
	keyAlg, sigAlg := parseCertAlgorithms(certPEM)
	require.Equal(t, "RSA 3072", keyAlg)
	require.Equal(t, "SHA256-RSA", sigAlg)
}

// 解析失败返回空串对（与 parseCertDates 容错语义一致）。
func TestParseCertAlgorithmsGarbage(t *testing.T) {
	keyAlg, sigAlg := parseCertAlgorithms("not a pem")
	require.Empty(t, keyAlg)
	require.Empty(t, sigAlg)

	keyAlg, sigAlg = parseCertAlgorithms("")
	require.Empty(t, keyAlg)
	require.Empty(t, sigAlg)
}
