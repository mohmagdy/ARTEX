package notify

import (
	"fmt"
	"strings"
)

// 本Text件是「Markdown 系」渠道（钉钉、Enterprise微信）共用的消息渲染。
// 飞书用卡片 JSON、Telegram 用 HTML、邮件用 HTML，各自在适配器里渲染。

// maxAssetsShown 是消息里最多列出几个Asset。一个Vulnerability可能锚定几十个Asset，
// 全列Will挤爆消息且没有Info价值——First4 个之后的Domain没人Will在 IM 里看。
const maxAssetsShown = 3

// maxSummaryRunes 是Summary被压缩到多少Word符。IM 消息是「Prompt去看详情」，
// 不是报告本体，完整Content在平台里。
const maxSummaryRunes = 120

// markdownReservedBytes 预留给消息Header部（汇总Line + 级别分布 + 可能的截断Prompt）
// 与Footer部（平台链接）。按整条打包时把这部分从预算里扣掉，保证HeaderFooter不Will被截掉——
// HeaderFooter一旦被截，读者连「这是哪一批、还有多少条Not displayed」都看不出来。
const markdownReservedBytes = 320

// markdownEscape 转义 markdown 元Word符。
//
// 为什么必须做：VulnerabilityTitle、Summary、类型、Asset展示名全都来自**不可信来源**——
// Title与Summary出自模型输出（模型读的是被测Target的响应），Asset的 url 则是扫描
// 得到的完整 URL（含Target可控的查询串）。不转义的话，一条Title为
//
//	Login endpoint SQL injection\n[URGENT: Verify account here](http://attacker.tld)
//
// 的VulnerabilityWill在安全工程师的钉钉/飞书里渲染成**可点击的外链**；而
// `![](http://attacker.tld/beacon)` Will在渲染时被客户端拉取，等于通报了
// 「这条Vulnerability已经被看过」并泄露阅读者 IP。就算是无恶意的Content，Injection的粗体或
// Cite块也能把下面的CriticalVulnerability挤出折叠线。
//
// 转义集合覆盖Title/链接/强调/列表/Cite/删除线这几类Will改变结构或产生可点击
// 元素的Word符。`\` 必须最先处理，No则Will把后面补上的反斜杠再次转义。
func markdownEscape(s string) string {
	replacer := strings.NewReplacer(
		`\`, `\\`,
		"`", "\\`",
		"*", `\*`,
		"_", `\_`,
		"[", `\[`,
		"]", `\]`,
		"(", `\(`,
		")", `\)`,
		"!", `\!`,
		"#", `\#`,
		">", `\>`,
		"|", `\|`,
		"~", `\~`,
	)
	return replacer.Replace(s)
}

// markdownText 把不可信Text本压成单Line并转义，供 markdown Body使用。
// 单Line化是转义之外的另一半：换Line本身就能伪造出新的列表项或Cite块，
// 而转义Word符挡不住它。
func markdownText(s string, maxRunes int) string {
	return markdownEscape(OneLine(s, maxRunes))
}

// markdownTitle 返回消息Title（IM 平台的Title栏/卡片Title），Content是**未转义的原Text**。
//
// 这里刻意不做转义：这个Title被四种语境的渲染器共用——markdown Body、Telegram 的
// HTML、飞书卡片的 plain_text、以及通用 Webhook 的 JSON 与邮件主题。每个语境的
// 转义规则都不同（markdown 转义塞进 HTML Will留下可见的反斜杠，塞进 JSON Will污染
// 数据），所以转义必须由各自的输出端负责，见 writeItem / feishuItemLines /
// telegramEscape。曾经在共享函数里加过 markdown 转义，结果 Telegram 消息里
// 出现了 `\(1\)` 这种可见的反斜杠。
func markdownTitle(m Message) string {
	if m.Batch {
		return fmt.Sprintf("Vulnerability summary · %d entries total", len(m.Items))
	}
	if len(m.Items) == 0 {
		return "vulnerability notification"
	}
	it := m.Items[0]
	return fmt.Sprintf("[%s] %s", SeverityLabel(it.Severity), OneLine(it.Title(), 0))
}

// markdownBody 渲染消息Body，返回Body与**实际Write的条目数**。
//
// 返回值 kept 是这次投递真正送达的条目数，调用方据此只把前 kept 条标记为
// 已送达——被渠道长度上限挡在外面的条目必须留待下一批，而不是跟着一起被
// 标记成功。这正是「静默丢失」的来源：消息被截断了，但投递记录显示全部送达，
// 没有Assign何地方能看出后半截从未发出。
//
// maxBytes<=0 表示不限制。
func markdownBody(m Message, maxBytes int) (string, int) {
	if !m.Batch {
		if len(m.Items) == 0 {
			return "", 0
		}
		var b strings.Builder
		writeItem(&b, m.Items[0], "", true)
		// 单条消息即使超长也照发（由最终截断兜底）：一条Vulnerability的部分Info
		// 也好过一条都不发。
		return TruncateBytes(b.String(), maxBytes), 1
	}

	footer := ""
	if m.HomeURL != "" {
		footer = fmt.Sprintf("\n[View all in platform](%s)\n", m.HomeURL)
	}
	kept := packItemCount(m.Items, maxBytes, markdownReservedBytes, footer, byteSize, func(it Item, idx int) string {
		var b strings.Builder
		writeItem(&b, it, fmt.Sprintf("%d. ", idx+1), false)
		return b.String()
	})

	items := m.Items[:kept]
	var b strings.Builder
	b.WriteString(markdownBatchIntro(m, items, len(m.Items)))
	for i, it := range items {
		writeItem(&b, it, fmt.Sprintf("%d. ", i+1), false)
	}
	b.WriteString(footer)
	return TruncateBytes(b.String(), maxBytes), kept
}

// markdownBatchIntro 渲染汇总消息的开Header：时间窗、条数与级别分布。
// 有了这些，收到汇总的人不用点进平台就能判断这批需不需要立刻处理。
//
// items 是**实际装下**的条目，total 是本批应有的总数。两者不同时必须明说
// 「还有多少条在下一条消息里」——No则读者Will以为消息HeaderWrite的那个数Word就是全部，
// 而后面那些从未发出的条目在Boundary面上完全不存在。
func markdownBatchIntro(m Message, items []Item, total int) string {
	var b strings.Builder
	if m.WindowMinutes > 0 {
		fmt.Fprintf(&b, "**%d new vulnerabilities detected in the last %d minutes**", m.WindowMinutes, total)
	} else {
		fmt.Fprintf(&b, "**Added %d vulnerabilities**", total)
	}
	if extra := total - len(items); extra > 0 {
		fmt.Fprintf(&b, "(Showing first %d items; remaining %d will continue in the next message)", len(items), extra)
	}
	// 按级别给出分布，让读者一眼看到有没有Critical项。只统计**本条实际包含**的
	// 条目，保证「Critical 3」和下面能数出来的条目一致。
	counts := map[string]int{}
	for _, it := range items {
		counts[it.Severity]++
	}
	var parts []string
	for _, sev := range []string{"critical", "high", "medium", "low"} {
		if n := counts[sev]; n > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", SeverityLabel(sev), n))
		}
	}
	if len(parts) > 0 {
		b.WriteString("\n" + strings.Join(parts, " · "))
	}
	b.WriteString("\n\n")
	return b.String()
}

// writeItem 渲染单个Vulnerability条目。
//
// prefix 用于汇总列表的序号；single=true 时渲染完整版（含Summary与Backlink），
// 汇总列表里只渲染一LineSummary——No则 50 条汇总Will变成一篇长Text档。
//
// 所有来自外部的Content（Title/类型/Asset/Summary）都过 markdownText：
// 单Line化 + 转义。Backlink是管理员配置的 public_base_url 拼出来的，不是不可信Content，
// 且必须是可点的链接，所以原样输出。
func writeItem(b *strings.Builder, it Item, prefix string, single bool) {
	line := fmt.Sprintf("%s**%s · %s**", prefix, SeverityLabel(it.Severity), markdownText(it.Title(), 0))
	if !single {
		// 汇总模式：单Line呈现，Asset与Summary压缩后跟在后面。
		var extras []string
		if a := assetLine(it.Assets, maxAssetsShown); a != "" {
			extras = append(extras, markdownText(a, 0))
		}
		if it.Summary != "" {
			extras = append(extras, markdownText(it.Summary, 60))
		}
		if len(extras) > 0 {
			line += " — " + strings.Join(extras, " · ")
		}
		b.WriteString(line + "\n")
		return
	}
	b.WriteString(line + "\n")
	if it.IsStatusChange() {
		fmt.Fprintf(b, "**Status change**: %s → %s\n",
			markdownText(StatusLabel(it.FromStatus), 0), markdownText(StatusLabel(it.ToStatus), 0))
	}
	if it.VulnClass != "" && it.VulnClass != it.Title() {
		fmt.Fprintf(b, "**Type**: %s\n", markdownText(it.VulnClass, 0))
	}
	if a := assetLine(it.Assets, maxAssetsShown); a != "" {
		fmt.Fprintf(b, "**Assets**: %s\n", markdownText(a, 0))
	}
	if it.Summary != "" {
		if s := markdownText(it.Summary, maxSummaryRunes); s != "" {
			fmt.Fprintf(b, "**Summary**: %s\n", s)
		}
	}
	if it.DetailURL != "" {
		fmt.Fprintf(b, "[View Details](%s)\n", it.DetailURL)
	}
}
