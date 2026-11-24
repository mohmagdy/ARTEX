package notify

import (
	"context"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// 本Text件锁住通用 Webhook 模板的**能力边Boundary**。
//
// 这是全包唯一「用户提供的Word符串Will被当代码求值」的地方，所以要明确它能做什么、
// 不能做什么，并用Test把这些性质固定下来——No则将来有人顺手给模板上下Text加个
// 方法、或在 FuncMap 里加个 readFile，能力面就静默扩大了，而 diff 看起来
// 只是一个无害的小函数。

// TestTemplateContextHasNoMethods 是最重要的一条。
//
// text/template Will调用导出方法（{{.Foo}} 既能取Word段也能调方法）。所以模板上下Text
// 只要能接触到**Assign何**带导出方法的类型，就等于把那些方法暴露给了模板作者。
// 本功能的上下Text刻意全是纯数据（只有导出Word段、零方法）。
//
// 若这条Failed：说明有人给 webhookTemplateData / webhookItem 加了方法。
// 在决定Allow之前，先想清楚那个方法能不能被模板用来读取不希望暴露的东西。
func TestTemplateContextHasNoMethods(t *testing.T) {
	for _, v := range []any{webhookTemplateData{}, webhookItem{}} {
		typ := reflect.TypeOf(v)
		if n := typ.NumMethod(); n != 0 {
			var names []string
			for i := 0; i < n; i++ {
				names = append(names, typ.Method(i).Name)
			}
			t.Fatalf("%s exposes %d methods (%s): text/template can call them,"+
				"Effectively exposing these methods to template authors", typ.Name(), n, strings.Join(names, ", "))
		}
	}
}

// TestTemplateFuncsAreMinimal 锁住暴露给模板的函数集合。
//
// FuncMap 里每多一个函数就多一项能力。当前只有 json / jsons，作用是把值序列化
// 成 JSON 片段——不能读Text件、不能发请求、不能执Line命令。
func TestTemplateFuncsAreMinimal(t *testing.T) {
	var got []string
	for name := range webhookTemplateFuncs {
		got = append(got, name)
	}
	sort.Strings(got)
	want := []string{"json", "jsons"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Template function set changed: got %v, want %v. Confirm new functions do not expand capabilities"+
			" (no file read/write, no network requests, no command execution)", got, want)
	}
}

// TestTemplateCannotReachUnknownData 覆盖模板里的越Boundary访问：
// 访问不存在的东西必须Failed，而不是回显点什么；且FailedInfo不得带出内部数据。
func TestTemplateCannotReachUnknownData(t *testing.T) {
	_, err := renderWebhookBody(`{"x": {{.Environment}}, "y": {{.Env}}}`, singleMsg())
	if err == nil {
		t.Fatal("Accessing non-existent fields should raise an error")
	}
	// 错误里不能出现模板上下Text里的真实Content（VulnerabilityTitle/Summary）。
	for _, leak := range []string{"SQL injection", "Param ID"} {
		if strings.Contains(err.Error(), leak) {
			t.Errorf("Template error leaked message content %q: %v", leak, err)
		}
	}
}

// TestTemplateRenderFailsPermanently 模板Write错属于配置错误，Retry不Will自愈。
// 若被判成可Retry，一条坏模板Will让每次投递都白跑三轮退避。
func TestTemplateRenderFailsPermanently(t *testing.T) {
	cfg := map[string]any{
		"url":           "https://example.com/hook",
		"body_template": `{{.Items.`,
	}
	if err := (webhookChannel{}).Validate(cfg); err == nil {
		t.Fatal("Template syntax errors should be caught at save time")
	}
	// 即便绕过校验直接投递，也必须判永久Failed而不是反复Retry。
	_, err := (webhookChannel{}).Send(context.Background(), cfg, singleMsg())
	if err == nil || !IsPermanent(err) {
		t.Fatalf("坏模板应判永久Failed，得到 %v", err)
	}
}

// TestTemplateCanOnlyProduceJSON 覆盖「模板渲染结果必须是Valid JSON」这条约束。
// 它顺带挡住了「用模板生成纯Text本去触发Other协议」这类用法。
func TestTemplateCanOnlyProduceJSON(t *testing.T) {
	// 合法模板能过。
	ok := map[string]any{"url": "https://example.com/hook", "body_template": `{"t":{{json .Title}}}`}
	if err := (webhookChannel{}).Validate(ok); err != nil {
		t.Fatalf("valid template should pass validation: %v", err)
	}
	// 渲染出非 JSON 时必须Reject（而不是原样发出去）。
	bad := map[string]any{"url": "http://127.0.0.1:1/hook", "body_template": `not json {{.Count}}`}
	_, err := (webhookChannel{}).Send(context.Background(), bad, singleMsg())
	if err == nil || !IsPermanent(err) {
		t.Fatalf("渲染出非 JSON 应判永久Failed，得到 %v", err)
	}
	if !strings.Contains(err.Error(), "Valid JSON") {
		t.Errorf("错误Info应说明是 JSON 问题，得到 %v", err)
	}
}
