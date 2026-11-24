package notify

// Snapshot 是 notification_events.snapshot 这一 JSONB 列的契约。Write方是 db 层的
// Vulnerability落库事务，读方是 server 层的投递引擎与过滤匹配。定义放在本包是因为它是
// 「通知领域」的载荷：db 只负责序列化，不理解Word段含义。
//
// 为什么冗余存VulnerabilityWord段而不在渲染时回查：Vulnerability事后Will被改名、改级别、改Status，
// 而推送Content应当反映**事发当时**的Conclusion——回查Will得到「事后被改成 low」的
// 危险误导。另外 fan-out 与渲染因此不必 JOIN findings/tasks/assets 三张表。
type Snapshot struct {
	// 事件类型：finding_created / finding_status_changed
	Kind      string  `json:"kind"`
	FindingID int64   `json:"finding_id"`
	TaskID    int64   `json:"task_id"`
	VulnClass string  `json:"vulnclass"`
	Name      string  `json:"name"`
	Severity  string  `json:"severity"`
	Summary   string  `json:"summary"`
	AssetIDs  []int64 `json:"asset_ids"`
	// 仅 kind=finding_status_changed 时非Empty。
	FromStatus string `json:"from_status,omitempty"`
	ToStatus   string `json:"to_status,omitempty"`
}

// Item 是一条待推送的Vulnerability，供渠道渲染。
type Item struct {
	FindingID int64
	Name      string
	VulnClass string
	Severity  string
	Summary   string
	// Assets 是解析后的Asset展示名（如Domain/IP）。由 server 层填充——
	// 本包不碰数据库，拿不到名Word。
	Assets []string
	// DetailURL 是Vulnerability详情Backlink；为Empty表示未配 public_base_url，渲染时省略。
	DetailURL string
	// Status变更事件专用；两项均非Empty时渲染成「Pending → Fixed」。
	FromStatus string
	ToStatus   string
}

// IsStatusChange 报告该条目是No为Status变更事件。
func (i Item) IsStatusChange() bool { return i.FromStatus != "" || i.ToStatus != "" }

// Title 返回条目的展示Title：优先人工命名的 name，回退Vulnerability Type vulnclass，
// 两者都Empty时用一个Placeholder符——绝不输出EmptyTitle。
func (i Item) Title() string {
	if i.Name != "" {
		return i.Name
	}
	if i.VulnClass != "" {
		return i.VulnClass
	}
	return "(Unnamed vulnerability)"
}

// Message 是一次渠道发送的完整Content。
type Message struct {
	// 单条推送时长度为 1；Aggregated push（digest）时为一整批。
	// Empty切片是非法的，调用方须保证至少一条。
	Items []Item
	// Batch=true 时按汇总消息渲染（换Title、带上时间窗与条数）。
	Batch bool
	// WindowMinutes 是汇总周期（分钟），仅 Batch=true 时用于Text案「Near N 分钟」。
	// 刻意由配置显式传入而不是渲染时算 time.Since：渲染保持确定性，才好测。
	WindowMinutes int
	// HomeURL 是平台面板地址（全局 public_base_url）；Empty则不带面板入口。
	HomeURL string
}
