package report

import (
	"strings"
	"testing"
)

func TestMarkdownRendersDeliverableSkeleton(t *testing.T) {
	md := Markdown(Input{Findings: []Finding{{
		Name:        "a.example.com 存在订单InterfacePrivilege escalation read他人敏感InfoVulnerability",
		VulnClass:   "Privilege escalation (IDOR)",
		Severity:    "high",
		Assets:      []string{"a.example.com"},
		Description: "订单Interface只校验登录态，不校验订单归属。攻击者修改订单号即可读取他人订单。",
		Steps: []Step{{
			Role:     "proof",
			Note:     "Reading A's order with B's token",
			URL:      "https://api.example.com/api/orders/1001",
			Request:  "GET /api/orders/1001 HTTP/1.1\r\nHost: api.example.com\r\nCookie: token=B\r\n\r\n",
			Response: "HTTP 200\r\nContent-Type: application/json\r\n\r\n{}",
		}},
		Impact:      "1. Read phone number and address from another user's order.",
		Remediation: "1. Validate order.user_id by session user when querying orders.",
	}}})

	for _, want := range []string{
		"# a.example.com 存在订单InterfacePrivilege escalation read他人敏感InfoVulnerability",
		"## Vulnerability Level\n\nHigh",
		"## Vulnerability Type\n\nPrivilege escalation (IDOR)",
		"## Vulnerability-impacted assets\n\na.example.com",
		"## Vulnerability URL\n\nhttps://api.example.com/api/orders/1001",
		"## Vulnerability Description\n\n订单Interface只校验登录态",
		"## Vulnerability Reproduction Steps (POC)",
		"### Step 1（Verify）",
		"Reading A's order with B's token",
		"```http\nGET /api/orders/1001 HTTP/1.1",
		"```http\nHTTP 200",
		"## Vulnerability Impact\n\n1. Read phone number and address from another user's order.",
		"## Remediation Advice\n\n1. Validate order.user_id by session user when querying orders.",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("report missing %q\n---\n%s", want, md)
		}
	}

	for _, unwanted := range []string{"Task objective", "Task ID", "Generation time", "Test Asset范围", "Pending supplement", "Unbound", "I used"} {
		if strings.Contains(md, unwanted) {
			t.Errorf("report must not contain %q\n---\n%s", unwanted, md)
		}
	}
}

func TestMarkdownOmitsEmptySections(t *testing.T) {
	md := Markdown(Input{Findings: []Finding{{
		VulnClass:   "Info泄露",
		Severity:    "low",
		Description: "Interface返回内部Version号。",
	}}})

	for _, unwanted := range []string{"## Vulnerability Level\n\n\n", "## Test account and session context", "## Vulnerability复现步骤", "## Vulnerability Impact", "## Remediation Advice", "## Vulnerability-impacted assets", "## Vulnerability URL"} {
		if strings.Contains(md, unwanted) {
			t.Errorf("empty section %q must be omitted\n---\n%s", unwanted, md)
		}
	}
	for _, want := range []string{"# Info泄露", "## Vulnerability Level\n\nLow", "## Vulnerability Description"} {
		if !strings.Contains(md, want) {
			t.Errorf("report missing %q\n---\n%s", want, md)
		}
	}
}

func TestMarkdownDedupesVulnerabilityURLsInStepOrder(t *testing.T) {
	md := Markdown(Input{Findings: []Finding{{
		Name:     "x",
		Severity: "medium",
		Steps: []Step{
			{URL: "https://api.example.com/a", Role: "baseline"},
			{URL: "https://api.example.com/b", Role: "proof"},
			{URL: "https://api.example.com/a", Role: "verification"},
		},
	}}})

	start := strings.Index(md, "## Vulnerability URL")
	if start < 0 {
		t.Fatalf("missing URL section\n%s", md)
	}
	block := md[start:]
	if end := strings.Index(block, "\n## "); end >= 0 {
		block = block[:end]
	}
	if strings.Count(block, "https://api.example.com/a") != 1 {
		t.Errorf("duplicate URL must collapse once\n%s", block)
	}
	if strings.Index(block, "/a") > strings.Index(block, "/b") {
		t.Errorf("URLs must keep step order\n%s", block)
	}
}

func TestMarkdownSeparatesMultipleFindings(t *testing.T) {
	md := Markdown(Input{Findings: []Finding{
		{Name: "low one", Severity: "low"},
		{Name: "critical one", Severity: "critical"},
	}})

	if strings.Index(md, "# critical one") > strings.Index(md, "# low one") {
		t.Errorf("findings must be sorted critical first\n%s", md)
	}
	if !strings.Contains(md, "---\n") {
		t.Errorf("findings must be separated\n%s", md)
	}
}

func TestMarkdownFallsBackToPoCWithoutBindings(t *testing.T) {
	md := Markdown(Input{Findings: []Finding{{
		Name:     "x",
		Severity: "high",
		PoC:      "curl -i https://a.example.com/api/orders/1001",
	}}})

	if !strings.Contains(md, "## Vulnerability reproduction steps (POC)\n\n```\ncurl -i https://a.example.com/api/orders/1001\n```") {
		t.Errorf("unbound finding must keep its PoC text\n%s", md)
	}
	for _, unwanted := range []string{"Unbound", "Pending supplement", "No traffic"} {
		if strings.Contains(md, unwanted) {
			t.Errorf("missing data must stay unannotated, found %q\n%s", unwanted, md)
		}
	}
}

func TestMarkdownPrefersBoundPacketsOverPoCText(t *testing.T) {
	md := Markdown(Input{Findings: []Finding{{
		Name:     "x",
		Severity: "high",
		PoC:      "legacy poc text",
		Steps:    []Step{{Role: "proof", URL: "https://a.example.com/x", Request: "GET /x HTTP/1.1\r\nHost: a.example.com"}},
	}}})

	if strings.Contains(md, "legacy poc text") {
		t.Errorf("bound findings render packets, not the old PoC text\n%s", md)
	}
	if !strings.Contains(md, "### Step 1（Verify）") {
		t.Errorf("bound step missing\n%s", md)
	}
}
