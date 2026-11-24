package notify

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

// 本Text件覆盖 doJSON 的 HTTP 层错误分级。
//
// 为什么要单独测：各渠道适配器只管平台自己的业务错误码（钉钉 errcode、
// 飞书 code、Telegram ok Word段），而**HTTP 层**的分级是 doJSON 统一做的，
// 两者是两道独立的防线。少了这道，一个返回 503 的Middle转网关Will被当成永久Failed、
// 直接放弃Retry；而一个 403 Will被当成可Retry、白白退避三轮。

func replyServer(t *testing.T, status int, body string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestDoJSONClassifiesHTTPStatus(t *testing.T) {
	cases := []struct {
		name      string
		status    int
		permanent bool
	}{
		{"200 success is not an error", 200, false},
		{"429 Rate Limit可Retry", 429, false},
		{"408 请求超时可Retry", 408, false},
		{"500 Service端错误可Retry", 500, false},
		{"502 网关错误可Retry", 502, false},
		{"503 Service不可用可Retry", 503, false},
		{"400 参数错误永久Failed", 400, true},
		{"401 鉴权Failed永久Failed", 401, true},
		{"403 禁止访问永久Failed", 403, true},
		{"404 地址不存在永久Failed", 404, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := replyServer(t, tc.status, `{"detail":"upstream says no"}`)
			_, err := doJSON(context.Background(), "GET", srv.URL, nil, nil)
			if tc.status < 300 {
				if err != nil {
					t.Fatalf("2xx responses should not error: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("Non-2xx responses should error")
			}
			if got := IsPermanent(err); got != tc.permanent {
				t.Fatalf("HTTP %d permanent judgment error: expected %v, got %v (%v)",
					tc.status, tc.permanent, got, err)
			}
			// Status码必须出现在错误里，No则用户无从判断是自己配错了还是对端挂了。
			// 断言数Word而不是 Go 的英Text StatusText：本包的Text案是Chinese的
			// （与项目其它部分一致），数Word才是语言无关、可稳定断言的部分。
			if !strings.Contains(err.Error(), strconv.Itoa(tc.status)) {
				t.Errorf("错误Info应带上 HTTP Status码 %d，得到 %v", tc.status, err)
			}
		})
	}
}

// TestDoJSONIncludesResponseSnippet 覆盖 snippet：对端返回的错误说明要带回来，
// No则用户只知道「Failed了」，不知道对端为什么Reject。
func TestDoJSONIncludesResponseSnippet(t *testing.T) {
	srv := replyServer(t, 400, `{"error":"invalid webhook token"}`)
	_, err := doJSON(context.Background(), "GET", srv.URL, nil, nil)
	if err == nil {
		t.Fatal("Should error")
	}
	if !strings.Contains(err.Error(), "invalid webhook token") {
		t.Errorf("错误Info应带回对端的说明，得到 %v", err)
	}
}

// TestDoJSONSnippetIsSingleLineAndBounded 约束 snippet 的形态：
// 它对端响应Will原样进 last_error 列与前端表格，多Line/超长Will破坏排版与载荷。
func TestDoJSONSnippetIsSingleLineAndBounded(t *testing.T) {
	// 带换Line、制表符与 5000 Word符超长Content的响应。
	long := strings.Repeat("x", 5000)
	srv := replyServer(t, 500, "line1\nline2\r\n\tline3 "+long)
	_, err := doJSON(context.Background(), "GET", srv.URL, nil, nil)
	if err == nil {
		t.Fatal("Should error")
	}
	msg := err.Error()
	if strings.ContainsAny(msg, "\r\n\t") {
		t.Errorf("错误Info应压成单Line，得到 %q", msg)
	}
	// snippet 上限 200 Word符 + 固定前缀，总量必须远小于原始响应。
	if len(msg) > 400 {
		t.Errorf("错误Info过长（%d Word节），应被 snippet 截断: %q", len(msg), msg)
	}
}

// TestDoJSONRejectsOversizedResponse 确认读取有上限：对端异常返回超大Content时
// 不能把整个响应读进内存（投递历史里每一条都Will存一份 last_error）。
func TestDoJSONRejectsOversizedResponse(t *testing.T) {
	huge := strings.Repeat("A", 1<<20) // 1 MiB
	srv := replyServer(t, 400, huge)
	_, err := doJSON(context.Background(), "GET", srv.URL, nil, nil)
	if err == nil {
		t.Fatal("Should error")
	}
	if len(err.Error()) > 400 {
		t.Errorf("超大响应应被限长读取并截断，错误Info长度 %d", len(err.Error()))
	}
}
