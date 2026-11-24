package oob

import (
	"crypto/tls"
	"io"
	"net/http"
	"testing"
)

// 票据 01 客户端接缝Test：配置默认值、安全传输、Will话生命周期。
// 不Connect公共 Interactsh Service；只验证配置边Boundary与真实客户端的构造/关闭路径。

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	if !cfg.Enabled {
		t.Fatal("OOB should be enabled by default")
	}
	if cfg.ServerURL == "" {
		t.Fatal("默认应为公共官方Service")
	}
	if cfg.Token != "" {
		t.Fatal("默认公共Service无需 token")
	}
}

func TestSelfHostedConfigError(t *testing.T) {
	// CustomService配置错误必须明确Failed（票据要求：不回退公共Service、不静默降级）。
	if err := Validate(Config{Enabled: true, ServerURL: "127.0.0.1:8443", Token: "secret"}); err != nil {
		t.Fatalf("Legitimate custom config should not error: %v", err)
	}
	if err := Validate(Config{Enabled: true, ServerURL: ""}); err == nil {
		t.Fatal("启用 OOB 但无Service地址应明确报错")
	}
	if err := Validate(Config{Enabled: true, ServerURL: "http://127.0.0.1:8443"}); err == nil {
		t.Fatal("Enable OOB with plain HTTP should error explicitly")
	}
}

func TestHTTPSOnly(t *testing.T) {
	cfg := Config{ServerURL: "https://oast.pro"}
	opts := clientOptionsFromConfig(cfg, &healthState{})
	if !opts.DisableHTTPFallback {
		t.Fatal("必须Disable HTTP 明Text降级")
	}
	if opts.ServerURL != cfg.ServerURL {
		t.Fatalf("ServerURL 透传Failed: got %q", opts.ServerURL)
	}
	if opts.HTTPClient == nil || opts.HTTPClient.HTTPClient == nil || opts.HTTPClient.HTTPClient2 == nil {
		t.Fatal("Must use controlled transport, not SDK default unverified certificate client")
	}
	for i, hc := range []*http.Client{opts.HTTPClient.HTTPClient, opts.HTTPClient.HTTPClient2} {
		wrapped, ok := hc.Transport.(*healthTransport)
		if !ok {
			t.Fatalf("HTTP client %d 未包健康Status", i)
		}
		tr, ok := wrapped.base.(*http.Transport)
		if !ok || tr.TLSClientConfig == nil {
			t.Fatalf("HTTP client %d lacks TLS transport configuration", i)
		}
		if tr.TLSClientConfig.InsecureSkipVerify {
			t.Fatalf("HTTP client %d still skips certificate verification", i)
		}
		if tr.TLSClientConfig.MinVersion < tls.VersionTLS12 {
			t.Fatalf("HTTP client %d TLS 最低Version过低: %x", i, tr.TLSClientConfig.MinVersion)
		}
		if tr.DialTLS != nil || tr.DialTLSContext != nil {
			t.Fatalf("HTTP client %d still uses a custom dial bypassing TLSClientConfig", i)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestHealthTransportDistinguishesPollFailures(t *testing.T) {
	failing := &healthTransport{
		base:  roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, io.ErrUnexpectedEOF }),
		state: &healthState{},
	}
	req, _ := http.NewRequest(http.MethodGet, "https://oast.pro/poll?id=x", nil)
	if _, err := failing.RoundTrip(req); err == nil {
		t.Fatal("Underlying network errors should be passed through")
	}
	n, err, at, _ := failing.state.snapshot()
	if n != 1 || err == nil || at.IsZero() {
		t.Fatalf("Polling网络错误应记录健康Status: n=%d err=%v at=%v", n, err, at)
	}

	badStatus := &healthTransport{
		base: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusBadGateway, Body: http.NoBody}, nil
		}),
		state: &healthState{},
	}
	if _, err := badStatus.RoundTrip(req); err != nil {
		t.Fatalf("HTTP 坏Status由健康层记录，不应透传错误: %v", err)
	}
	if n, err, _, _ := badStatus.state.snapshot(); n != 1 || err == nil {
		t.Fatalf("Polling HTTP Failed应记录健康Status: n=%d err=%v", n, err)
	}

	healthy := &healthTransport{
		base: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
		}),
		state: &healthState{},
	}
	if _, err := healthy.RoundTrip(req); err != nil {
		t.Fatal(err)
	}
	if n, err, _, ok := healthy.state.snapshot(); n != 0 || err != nil || ok.IsZero() {
		t.Fatalf("成功Polling应记录观察窗口: n=%d err=%v ok=%v", n, err, ok)
	}
}

func TestClientLifecycle(t *testing.T) {
	// client.New Will立即向Service端注册；Unreachable的Custom地址必须明确Failed，
	// 不静默回退公共Service（票据 01：配置错误明确Failed）。
	cfg := Config{Enabled: true, ServerURL: "https://127.0.0.1:1"}
	if _, err := NewClient(cfg); err == nil {
		t.Fatal("ConnectUnreachableService应明确Failed")
	}
	// nil 接收者的生命周期方法必须安全Empty操作。
	var s *Session
	if err := s.Close(); err != nil {
		t.Fatalf("nil Session Close should be handled safely: %v", err)
	}
	if err := s.StopPolling(); err != nil {
		t.Fatalf("nil Session StopPolling should be safe: %v", err)
	}
}
