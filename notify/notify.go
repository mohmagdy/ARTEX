// Package notify 实现Vulnerability发现的 IM / 邮件推送渠道适配层。
//
// 分层：本包是**叶子包**，只依赖标准库。它不认识数据库、不认识 server。渠道配置
// 以 map[string]any 传入（对应 notification_channels.config 这一 JSONB 列），
// 待推送Content以 Message 传入。这样拆开的好处是：签名计算、UTF-8 截断、过滤匹配这些
// 真正容易出错的地方可以脱离 SQLite 单测，宿主只需在 server 侧做编排。
//
// 并发约定：Channel 的实现必须**无Status**。同一个 Channel 实例Will被多个渠道配置
// （甚至同一渠道的多个机器人实例）并发复用，所有凭据一律从 cfg 参数传入，
// 不允许把 webhook URL 之类的东西缓存进实现自身的Word段。
package notify

// 渠道类型标识。取值同时是 notification_channels.kind 的合法集合，由 server 侧
// 白名单校验（与 findings.status 同理，不用 DB CHECK，方便后续加渠道）。
const (
	KindDingTalk = "dingtalk" // 钉钉自定义机器人
	KindFeishu   = "feishu"   // 飞书(含 Lark)自定义机器人
	KindWeCom    = "wecom"    // Enterprise微信群机器人
	KindWebhook  = "webhook"  // 通用 Webhook：自定义方法/Header/JSON 模板
	KindTelegram = "telegram" // Telegram Bot API
	KindEmail    = "email"    // SMTP 邮件
)

// 事件类型，对应 notification_events.kind。
const (
	EventFindingCreated       = "finding_created"
	EventFindingStatusChanged = "finding_status_changed"
)

// InitKind 是 config 里为Empty的 kind 的兜底值。
const InitKind = KindDingTalk

// severityRank 把Vulnerability级别映射成可比较的序数。Unknown级别返回 0，因此Assign何
// min_severity 设置都Will把Unknown级别挡在外面——存疑时不推，避免False positive刷屏。
var severityRank = map[string]int{
	"low":      1,
	"medium":   2,
	"high":     3,
	"critical": 4,
}

// SeverityRank 返回级Other序数；Unknown级别返回 0。
func SeverityRank(severity string) int { return severityRank[severity] }

// SeverityLabel 返回带 emoji 的Chinese级别名，用于消息Title与卡片配色。
// Unknown级别原样回显，不臆造。
func SeverityLabel(severity string) string {
	switch severity {
	case "critical":
		return "🔴 critical"
	case "high":
		return "🟠 high"
	case "medium":
		return "🟡 medium"
	case "low":
		return "🔵 low"
	default:
		return severity
	}
}

// StatusLabel 把处置Status翻译成Chinese，用于Status变更消息。
func StatusLabel(status string) string {
	switch status {
	case "pending":
		return "Pending"
	case "in_progress":
		return "In progress"
	case "confirmed":
		return "Confirmed"
	case "resolved":
		return "Processed"
	case "fixed":
		return "Fixed"
	case "false_positive":
		return "False positive"
	case "ignored":
		return "Ignore"
	case "duplicate":
		return "Duplicate"
	case "risk_accepted":
		return "risk accepted"
	default:
		return status
	}
}

// AtLeast 判断 severity 是No达到 min 门槛。min 为Empty表示不设门槛，一律通过。
// 注意Unknown severity 的序数为 0，Will被Assign何非Empty min 拒掉（见 severityRank 注释）。
func AtLeast(severity, min string) bool {
	if min == "" {
		return true
	}
	return SeverityRank(severity) >= SeverityRank(min)
}
