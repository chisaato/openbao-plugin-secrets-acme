package acme

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"time"
)

// parseCertDates 解析 PEM 证书中的生效时间和失效时间 (RFC3339 格式)
func parseCertDates(certPEM string) (string, string) {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		return "", ""
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", ""
	}
	return cert.NotBefore.UTC().Format(time.RFC3339), cert.NotAfter.UTC().Format(time.RFC3339)
}

// certValidity 解析 PEM 证书并返回 time.Time 类型的 NotBefore 和 NotAfter
func certValidity(certPEM string) (time.Time, time.Time) {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		return time.Time{}, time.Time{}
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return time.Time{}, time.Time{}
	}
	return cert.NotBefore.UTC(), cert.NotAfter.UTC()
}

// certKeyAlgorithm 描述证书公钥的算法与位数/曲线：ECDSA 按曲线命名
// （如 "ECDSA P-256"、"ECDSA P-384"），RSA 按模长位数（如 "RSA 3072"），
// Ed25519 固定命名；其他类型返回 "Unknown"。
func certKeyAlgorithm(cert *x509.Certificate) string {
	switch pub := cert.PublicKey.(type) {
	case *ecdsa.PublicKey:
		return fmt.Sprintf("ECDSA %s", pub.Curve.Params().Name)
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d", pub.N.BitLen())
	case ed25519.PublicKey:
		return "Ed25519"
	default:
		return "Unknown"
	}
}

// parseCertAlgorithms 解析 PEM 证书的公钥算法（key_algorithm）与签名算法
// （signature_algorithm，标准库 SignatureAlgorithm.String() 文案，如
// "ECDSA-SHA256"、"SHA256-RSA"）。解析失败返回空串对，与 parseCertDates
// 的容错语义一致（调用方以 omitempty/空值省略展示）。
func parseCertAlgorithms(certPEM string) (string, string) {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		return "", ""
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", ""
	}
	return certKeyAlgorithm(cert), cert.SignatureAlgorithm.String()
}
