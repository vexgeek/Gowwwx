package monitor

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/likexian/whois"
	whoisparser "github.com/likexian/whois-parser"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"golang.org/x/net/publicsuffix"
)

var (
	httpRequestDuration = promauto.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "http_request_duration_seconds",
			Help:    "Duration of HTTP checks in seconds",
			Buckets: prometheus.DefBuckets,
		},
		[]string{"domain"},
	)
)

// CheckHTTP 检查 HTTP/HTTPS 状态码及响应时间，支持关键字匹配
func CheckHTTP(ctx context.Context, targetURL string, expectedMatch string) (int, time.Duration, error) {
	start := time.Now()

	client := &http.Client{}

	req, err := http.NewRequestWithContext(ctx, "GET", targetURL, nil)
	if err != nil {
		return 0, 0, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Monitor")

	resp, err := client.Do(req)
	if err != nil {
		return 0, 0, err
	}
	defer resp.Body.Close()

	duration := time.Since(start)

	domainLabel := targetURL
	if u, err := url.Parse(targetURL); err == nil && u.Host != "" {
		domainLabel = u.Host
	}
	httpRequestDuration.WithLabelValues(domainLabel).Observe(duration.Seconds())

	if expectedMatch != "" {
		bodyBytes, err := io.ReadAll(resp.Body)
		if err != nil {
			return resp.StatusCode, duration, fmt.Errorf("failed to read response body: %v", err)
		}
		bodyStr := string(bodyBytes)
		if !strings.Contains(bodyStr, expectedMatch) {
			return resp.StatusCode, duration, fmt.Errorf("response body does not contain expected match: %s", expectedMatch)
		}
	}

	return resp.StatusCode, duration, nil
}

// CheckSSLCert 检查 SSL 证书过期时间
func CheckSSLCert(ctx context.Context, domain string) (time.Time, error) {
	// 如果传入的是完整 URL，提取主机名
	if strings.HasPrefix(domain, "http://") || strings.HasPrefix(domain, "https://") {
		u, err := url.Parse(domain)
		if err == nil && u.Host != "" {
			domain = u.Host
		}
	}

	// 移除可能存在的端口号
	if idx := strings.Index(domain, ":"); idx != -1 {
		domain = domain[:idx]
	}

	dialer := &tls.Dialer{
		Config: &tls.Config{
			InsecureSkipVerify: true, // 忽略证书链验证，只关心过期时间
			ServerName:         domain,
		},
	}
	conn, err := dialer.DialContext(ctx, "tcp", domain+":443")
	if err != nil {
		return time.Time{}, err
	}
	defer conn.Close()

	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		return time.Time{}, fmt.Errorf("failed to cast to tls.Conn")
	}

	certs := tlsConn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return time.Time{}, fmt.Errorf("no certificates found for %s", domain)
	}

	// 返回第一个证书的过期时间（通常是叶子证书）
	return certs[0].NotAfter, nil
}

// CheckDomainExpiry 查询域名过期时间
func CheckDomainExpiry(ctx context.Context, domain string) (time.Time, error) {
	// 移除前缀
	if strings.HasPrefix(domain, "http://") || strings.HasPrefix(domain, "https://") {
		u, err := url.Parse(domain)
		if err == nil && u.Host != "" {
			domain = u.Host
		}
	}

	// 移除可能存在的端口号
	if idx := strings.Index(domain, ":"); idx != -1 {
		domain = domain[:idx]
	}

	// 提取主域名进行 whois 查询 (例如将 www.google.com 转换为 google.com)
	eTLDPlusOne, err := publicsuffix.EffectiveTLDPlusOne(domain)
	if err == nil {
		domain = eTLDPlusOne
	}

	type whoisResult struct {
		result string
		err    error
	}
	ch := make(chan whoisResult, 1)

	go func() {
		client := whois.NewClient()
		// 如果 ctx 有超时时间，设置给 client，否则默认 10s
		if deadline, ok := ctx.Deadline(); ok {
			client.SetTimeout(time.Until(deadline))
		} else {
			client.SetTimeout(10 * time.Second)
		}
		result, err := client.Whois(domain)
		ch <- whoisResult{result, err}
	}()

	var result string
	select {
	case <-ctx.Done():
		return time.Time{}, ctx.Err()
	case res := <-ch:
		if res.err != nil {
			return time.Time{}, fmt.Errorf("whois query failed: %v", res.err)
		}
		result = res.result
	}

	parsed, err := whoisparser.Parse(result)
	if err != nil {
		return time.Time{}, fmt.Errorf("whois parse failed: %v", err)
	}

	if parsed.Domain == nil {
		return time.Time{}, fmt.Errorf("domain info not found in whois response")
	}

	if parsed.Domain.ExpirationDateInTime != nil {
		return *parsed.Domain.ExpirationDateInTime, nil
	}

	if parsed.Domain.ExpirationDate != "" {
		parsedTime, err := time.Parse(time.RFC3339, parsed.Domain.ExpirationDate)
		if err == nil {
			return parsedTime, nil
		}
	}

	return time.Time{}, fmt.Errorf("expiration date not found or parse failed")
}
