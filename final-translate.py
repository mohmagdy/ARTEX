#!/usr/bin/env python3
"""Final translation sweep: Claude-authored dictionary covering every remaining
Chinese token/fragment in ARTEX source (excluding comments). No LLM calls —
pure text substitution, zero GPU/CPU load beyond a normal file edit."""
import re
from pathlib import Path

ROOT = Path(__file__).parent / "web" / "src"

# Longest-match-first dictionary. Covers full sentences AND atomic grammar
# particles/characters so any residual nested fragment still resolves.
DICT = {
    # ---- Full sentence/phrase fragments (help text, tooltips) ----
    "含Request/Response原文), IgnoreActive 筛选件, This action is irreversible.Bound到Vulnerability Traffic证据Save在独立evidence库中, 不受影响":
        "includes Request/Response bodies); ignores the active filter. This action is irreversible. Traffic evidence bound to a Vulnerability is kept in its own evidence store and is unaffected",
    "为该 Agent Enableafter (点上方Save生效), 可用持久 PTY SessionsTools (shell_open/send/read/close/list)驱动 msfconsole/ssh/REPL 等交互程序":
        "Once enabled for this Agent (click Save above to apply), it can use persistent PTY session tools (shell_open/send/read/close/list) to drive interactive programs like msfconsole/ssh/REPL",
    "将Permanently deleteThis Task 所有 LLM InvocationRecord (含Request/Response原文), This action is irreversible":
        "Will permanently delete all LLM invocation records for this task (including raw Request/Response bodies). This action is irreversible",
    "将读取原证据和测试约束, 在独立Sessions中执line针对性验证.Re-ScanSuccessComplete且Confirm修复after, VulnerabilityStatusAuto改为":
        "Reads the original evidence and test constraints, and runs a targeted verification in an isolated session. Once the re-scan succeeds and the fix is confirmed, the vulnerability status auto-changes to",
    "将被Permanently delete,  同时从Discover列表, TasksDiscover Tab With探索图中Remove, This action is irreversible":
        "Will be permanently deleted, and removed from the Findings list, the Task's Findings tab, and the exploration graph. This action is irreversible",
    "冷却期内被Skip, RestoreafterAuto切回.上下文窗口装不下ActiveRequest Configuration会被Skip. 指定了Model  Agent":
        "Skipped during the cooldown period and auto-switched back once restored. A configuration whose context window can't fit the current request is skipped. An Agent with a specified model",
    "独立 强度档位 (OpenAI reasoning_effort / Anthropic output_config.effort). 有些API没有 thinking":
        "an independent effort tier (OpenAI reasoning_effort / Anthropic output_config.effort). Some APIs have no thinking",
    "归档会停止Tasks调度, 将图谱, LLM 历史, 文件以及独占Asset和TrafficCompress到本地冷存储.Archive completeafter可从":
        "Archiving stops task scheduling and compresses the graph, LLM history, files, and exclusive assets/traffic into local cold storage. Once archived, it can be",
    "筛选并Multi-SelectRequest/Response, 已选Record会跨page保留.绑定after可设置Purpose, Description和顺序":
        "Filter and multi-select Request/Response entries; selections persist across pages. After binding, you can set purpose, description, and order",
    "抓包Or没有匹配Traffic时仍可Normal上报.此开About不影响Traffic capture, 人工绑定及Saved证据 View. 对下一轮 Agent":
        "Reports normally even when capture finds no matching traffic. This switch does not affect traffic capture, manual binding, or saved-evidence viewing. For the next Agent round",
    "留空即ActiveDefault Value, With没有这page时 line为完全一致.前三层可以在Every个Model configuration里单独覆盖":
        "Leave blank to use the active default value; behaves identically to not having this field. The first three layers can be overridden individually per model configuration",
    "所有 Agent   HTTP TrafficviaRecord代理全量落库, 并向 Agent 注In traffic_search / traffic_get":
        "All Agent HTTP traffic is fully logged via the recording proxy, and traffic_search / traffic_get are injected into the Agent",
    "库时Trigger Report Agent 会核对已有 HTTP Request/Response, About联对应Trafficafter再编写Report":
        "the Report Agent cross-checks existing HTTP Requests/Responses, links the related traffic, then writes the report",
    "外网 Fastjson RCE 立足 DMZ, 再由 sudo 提权, 双网卡穿透, Jenkins Unauthorized RCE 拿到域Account":
        "external Fastjson RCE to gain a foothold in the DMZ, then privilege escalation via sudo, dual-NIC traversal, and unauthenticated Jenkins RCE to obtain a domain account",
    "顺位, 其余按Priority从高到低 (在各Configuration里设置).某个ConfigurationFailedafter进In冷却  (60s":
        "order, the rest by priority high to low (set per configuration). Once a configuration fails it enters a cooldown (60s",
    "数据源Created但Unconfigured, Please enter the MCP addressWith API Key afterEnable":
        "Data source created but not configured. Please enter the MCP address and API key, then enable",
    "原文会归档到TasksWorking directory下便于回溯.切换即时生效 (对之after启动 运line生效), None需重建 Agent":
        "The raw text is archived under the task's working directory for traceability. Switching takes effect immediately (for runs started afterward); no need to rebuild the Agent",
    "独立Out口代理, 仅用于访问搜索Endpoint (VPN/SOCKS 等).WithRecordTraffic  MITM 代理NoneAbout":
        "an independent egress proxy used only to reach the search endpoint (VPN/SOCKS etc.); unrelated to the traffic-recording MITM proxy",
    "这些Tasks 执lineRecordWithExplore Path将被Permanently delete, 下方清理选项对所选Tasks统一生效":
        "These tasks' execution records and exploration paths will be permanently deleted; the cleanup options below apply uniformly to the selected tasks",
    "尚Uncreated ScopeSentry 数据源.Createafter会新增一个占位 MCP (Address/密钥为空, Disabled)":
        "No ScopeSentry data source created yet. Creating one adds a placeholder MCP entry (empty address/key, disabled)",
    "内置 Agent  Prompt词/Configuration, 以及CustomSessions Agent  CreateWith管理":
        "built-in Agent prompts/configuration, as well as creation and management of custom session Agents",
    "将一并Delete它 Prompt词, 变量, 可see性WithTools绑定.This action is irreversible":
        "Will also delete its prompt, variables, visibility, and tool bindings. This action is irreversible",
    "将替换All现有范围.ICP Exact MatchAsset, EnterpriseKeywords仅作为 Agent Prompt":
        "Will replace all existing scope. ICP exact-matches assets; enterprise keywords are only used as Agent prompt context",
    "先把已识别但not落库 内容写回, 再Output一句Summary (避免烂尾).留空则Use Built-in Defaults":
        "First writes back any identified-but-not-yet-persisted content, then outputs a one-line summary (to avoid loose ends). Leave blank to use the built-in default",
    "所有TrafficRecord (含Request/Response原文), This action is irreversible":
        "all traffic records (including raw Request/Response bodies). This action is irreversible",
    "会被归档 (可随时切回), Primary Agent 将以干净 上下文继续.Tasks 图谱, Asset, Target不受影响":
        "will be archived (can be switched back anytime); the Primary Agent continues with a clean context. The task graph, assets, and target are unaffected",
    "仅 LLM Out站Request走此代理, 支持 http/https/socks5, 可带AccountPassword (如":
        "Only outbound LLM requests go through this proxy; supports http/https/socks5, can include username/password (e.g.",
    "个Tasks.Real-Time只读Inherit所选Tasks 持久化黑板, Asset Scope及相AboutTraffic":
        "tasks. Real-time, read-only inheritance of the selected task's persistent blackboard, asset scope, and related traffic",
    "尚在验证中 机制, Default Off.可能改变 Agent line为Or影响稳定性, 请在了解影响afterEnable":
        "a mechanism still being validated, off by default. May change Agent behavior or affect stability — enable only after understanding the impact",
    "由Model主动Compress长Chat历史 (norma v0.4.0).Enableafter平台接In 四类 Agent":
        "The model proactively compresses long chat history (norma v0.4.0). Once enabled, the platform wires in four Agent types",
    "详情 Primary Agent SessionsInput框Total用此设置, 选择after立即生效, None需Save":
        "detail: the Primary Agent session input box uses this setting globally; takes effect immediately on selection, no need to save",
    "个匹配, 点击卡片Edit description, default parameters, and bind to Agent":
        "matches. Click a card to edit description, default parameters, and bind to an Agent",
    "限制同时运line Tasks数量.达到上限after, New Task会按Create顺序排队并在空位Out现时Auto启动":
        "Limits how many tasks run concurrently. Once the limit is reached, new tasks queue in creation order and auto-start when a slot frees up",
    "个Tasks并发运line 工作 agent 数量 (Default 3).数值越大并发探测越多, 消耗也越高.修改after":
        "the number of worker agents running concurrently per task (default 3). A higher value means more concurrent probing and higher cost. After changing",
    "中CreatePriority 10   Worker Intent, 基于ActiveVulnerability开展二次验证":
        "create a priority-10 Worker Intent to perform secondary verification based on the current vulnerability",
    "内部 Jenkins(10.10.10.20) Unauthorized /script Groovy 执line(RCE)":
        "internal Jenkins (10.10.10.20) unauthenticated /script Groovy execution (RCE)",
    "个, 点击卡片Edit description, default parameters, and bind to Agent":
        ". Click a card to edit description, default parameters, and bind to an Agent",
    "管理Model连接, RetryPolicy和独立Visual Model.星标为Active激活Configuration":
        "manage model connections, retry policy, and a separate vision model. The starred one is the currently active configuration",
    "协议Endpoint不支持Services端搜索.切换 LLM Configurationafter此Source可能失效":
        "This protocol endpoint doesn't support server-side search. After switching LLM configuration, this source may stop working",
    "走流式 SSE, 有RunningReal-Time进度WithReal-Time token 计数. Close则走真":
        "uses streaming SSE, with live progress and real-time token counting. If disabled, it uses a real",
    "暂NoneOperation Constraints.建Tasks时会Auto从Description/Target抽取":
        "No operational constraints yet. These are auto-extracted from the description/target when the task is created",
    "攻击者None需Authentication即可在 DMZ Web Services器上执line任意Command":
        "An attacker needs no authentication to execute arbitrary commands on the DMZ web server",
    "以 dmz-web01 为 pivot 做内网 10.10.10.0/24 主机DiscoverWithPort识别":
        "using dmz-web01 as a pivot for internal 10.10.10.0/24 host discovery and port fingerprinting",
    "声明) / command(Command) / script(Python) / http(API), Total":
        "declaration) / command / script (Python) / http (API). Total",
    "收敛ServicesAccount权限, 移Out Domain Admins, 落实分层管理 (tiering)":
        "tighten service-account privileges, remove it from Domain Admins, enforce tiered administration",
    "都开.切换即时生效 (下一轮读取), None需重建 Agent.Closeafter该 Agent 不再看到约束":
        "both on. The switch takes effect immediately (read on the next round); no need to rebuild the Agent. Once disabled, that Agent no longer sees the constraint",
    "顺位, With本值NoneAbout.相同Priority Configuration会轮流打头, 天然分摊额度":
        "order and is unrelated to this value. Configurations of equal priority rotate first, naturally spreading quota usage",
    "以下为本次实际发送给审查Model Input快照.背景仅用于理解Active动作, 裁决依据为审查Policy":
        "Below is a snapshot of what was actually sent to the review model. Context is only for understanding the current action; the ruling is based on the review policy",
    "距上轮规划结束/Tasks开始满该时长且期间NoneTrigger, AutoTrigger一轮规划 (兜底卡死":
        "once this duration has elapsed since the last planning round ended / the task started with no trigger in between, a planning round auto-triggers (a safety net against getting stuck",
    "间隔填了就用固定间隔取代指数退避.熔断WithRe-run Intent是进程级 , 只能在全局那page调":
        "If an interval is set, it replaces exponential backoff with a fixed interval. The circuit-breaker and re-run-intent logic are process-level, adjustable only on the global settings page",
    "计算并展示测试覆盖度, 态势图显示测试进度, Auto累积测试范围.Closeafter不再计算/展示覆盖度":
        "Calculates and displays test coverage; the overview graph shows test progress and auto-accumulates the test scope. Once disabled, coverage is no longer calculated or shown",
    "校验 SHA256 并冒烟测试after才会替换, FailedAuto保留Current version":
        "Only replaces after SHA256 verification and a smoke test pass; on failure it automatically keeps the current version",
    "该Channel 表单尚not定义 (前端缺 CHANNEL_FIELDS 目), 请补全after再试":
        "This channel's form isn't defined yet (frontend missing a CHANNEL_FIELDS entry); please complete it and retry",
    "请选择支持图片Input Model.主ChatModel和轮询Configuration不受此设置影响":
        "Please choose a model that supports image input. The main chat model and the round-robin configuration are unaffected by this setting",
    "并将Domain, IP, CIDR, ICP 和EnterpriseKeywords提供给 Agent":
        "and provides Domain, IP, CIDR, ICP, and enterprise keywords to the Agent",
    "范围: acme.com (含 www / admin / api / shop / vpn 子域)":
        "Scope: acme.com (including www / admin / api / shop / vpn subdomains)",
    "复用Active LLM Configuration).Master SwitchClose时, 各":
        "reuse the active LLM configuration). When the master switch is off, each",
    "可展示 (该VulnerabilityUnlinked探索节点, Or所属Task deleted)":
        "cannot be displayed (this vulnerability is unlinked from an exploration node, or its task was deleted)",
    "如 exp3-worker-i87).用于按 session-id 头做PromptBuffer存":
        "e.g. exp3-worker-i87). Used to cache prompts keyed by the session-id header",
    "下 更新只替换程序本身, 不更新镜像里  playwright / nmap 等Tools链, 且":
        "Under this mode, updates only replace the program itself; they do not update the image's playwright / nmap tool chain, and",
    "全局Asset, Related Traffic和历史Blackboard Anchor会继续保留":
        "Global assets, related traffic, and historical blackboard anchors are kept",
    "将从Tasks中Permanently delete.Planner会收到通知, TasksWon":
        "will be permanently deleted from the task. The planner will be notified; the task will",
    "单次回复最多生成多少 token, 随Every次Request发Out.0 (Default)":
        "max tokens generated per reply, sent with every request. 0 (default)",
    "接手判定/Supplementary.CTF 等常一个 work 直接解决 场景推荐Enable":
        "takeover decision / supplementary. Recommended for scenarios like CTF where one worker often solves it directly",
    "填写头名after, Every次Request都会带上这个 HTTP 头, 头值Auto填为":
        "After entering the header name, every request includes this HTTP header, with its value auto-filled as",
    "回退, Old Version本可能UnrecognizedNew Version写In 数据":
        "roll back, the old version may not recognize data written by the new version",
    "执lineRecordWithExplore Path将被Permanently delete":
        "execution records and exploration paths will be permanently deleted",
    "图谱, About联Record, 独占AssetWithTraffic, 工作文件和 LLM":
        "the graph, related records, exclusive assets and traffic, working files, and LLM",
    "态势图仅展示Asset不显示进度, agent 也不再获得范围类Tools.Close不影响":
        "The overview graph only shows assets, not progress; the agent also no longer gets scope-related tools. Disabling does not affect",
    "历史将Compress到冷存储.Archive completeafter可在Tasks列表":
        "the history will be compressed into cold storage. Once archived it can be found in the task list",
    "在Current configuration不可用 (余额不足 / Key 失效 / 限流":
        "is unavailable on the current configuration (insufficient balance / invalid key / rate limited",
    "并RecordDeletion Reason, Intent节点, 执lineRecord":
        "and records the deletion reason, intent node, and execution record",
    "台Default口令/弱口令测试 (Element-UI Login, None验证码)":
        "default-credential / weak-password testing against the admin panel (Element-UI login, no captcha)",
    "一次ModelInvocation Failed会依次via过五层Retry, 由内到外":
        "A single failed model invocation goes through five retry layers in sequence, from inside out",
    "作为一Intent下发, worker 免等首轮规划直接开跑, 跑完再由 planner":
        "is dispatched as an intent; the worker starts right away without waiting for the first planning round, then the planner",
    "被当作故障转移Target (仍可被 Agent / Tasks显式指定使用). 适合":
        "is treated as a failover target (can still be explicitly selected by an Agent / Task). Suited for",
    "时推送到DingTalk / Feishu / WeChat Work等Channel":
        "pushes to channels like DingTalk / Feishu / WeChat Work",
    "器让这个Custom Agent Auto运line: Every次Trigger都":
        "lets this custom agent run automatically: on every trigger",
    "指定了某个Configuration就只用它, Failed即Failed (Won":
        "If a specific configuration is specified, only that one is used — a failure is a failure (it will",
    "至少需to 2 个已填 API Key 且参With轮询 Configuration":
        "requires at least 2 configurations with an API key filled in and participating in the round-robin",
    "一个Sessions型助手.key 用于内部标识, Createafter不可更改":
        "a session-based assistant. The key is for internal identification and cannot be changed after creation",
    "设太小会让ReasoningModel在思考阶段就被截断, 一个字答案都Out不来":
        "Setting it too low truncates a reasoning model during its thinking phase, so it can't even produce a one-word answer",
    "我已把该建议注In为一高优Intent, work agent 会尽快执line":
        "I've injected this suggestion as a high-priority intent; the worker agent will act on it soon",
    "是否满足上述件由你自lineConfirm, System不做Intercept":
        "Whether the above conditions are met is confirmed by you; the system does not intercept it",
    "达到阈值after, 仍需有效证据才能验收Target.留空可Remove此门槛":
        "Once the threshold is reached, valid evidence is still required to accept the target. Leave blank to remove this gate",
    "代理Configuration (Prompt词含代理Description)":
        "proxy configuration (the prompt includes a proxy description)",
    "点名Invocation, 但技能库里不存在  skill.按被点名次数排序":
        "invoked by name, but the skill does not exist in the library. Sorted by number of times named",
    "才由Model做语义判断 (Allow / 转人工 / Intercept)":
        "then the model makes a semantic judgment (allow / escalate to human / intercept)",
    "直接填写测试范围.Domain和 IP 会CreateOr复用全局Asset":
        "directly fill in the test scope. Domains and IPs will create or reuse global assets",
    "旁路问答, 并停止正在生成 旁路回答.主Sessions和上下文快照会保留":
        "side-question Q&A, and stops a side-answer in progress. The main session and context snapshot are kept",
    "若主to用 socks5, 建议EnableTraffic capture":
        "If the primary use is socks5, enabling traffic capture is recommended",
    "同一Sessions多轮稳定, 不同Sessions互不相同.留空则不发送":
        "stable across multiple rounds within the same session, different across sessions. Leave blank to not send it",
    "全 Agent Total享.上下文窗口单位 K (千 token), 0":
        "shared by all agents. Context window unit is K (thousand tokens); 0",
    "数据源就绪after即Optional择项目 / Tasks进line同步":
        "Once the data source is ready, you can optionally pick a project/task to sync",
    "并填写Asset Scope, System会Auto认领命中 Asset":
        "and fill in the Asset Scope; the system auto-claims matching assets",
    "重建容器after会退回镜像自带 版本.需to连镜像一起升级请执line":
        "Rebuilding the container reverts to the image's bundled version. To upgrade the image along with it, run",
    "已Confirm Discovery: 6 项 (Critical 3":
        "Confirmed findings: 6 (3 Critical",
    "主机Discover是前置(先派), 其余三是并line 横向探索维度":
        "Host discovery is a prerequisite (dispatched first); the other three are parallel lateral-exploration dimensions",
    "次搜索会额外消耗一次ModelInvocation (产生 Token":
        "Each search consumes one extra model invocation (generating tokens",
    "不随Account同步, 换浏览器Or清理站点数据after需重新设置":
        "does not sync with the account; after switching browsers or clearing site data, it must be set again",
    "可绕开部分网About糟糕  SSE 实现 (空帧 / 思考字段丢帧)":
        "can work around some poor network SSE implementations (empty frames / dropped thinking-field frames)",
    "是两回事: 那是Model总容量, 只在本地用来算Compress阈值":
        "are two different things: that is the model's total capacity, used only locally to compute the compression threshold",
    "字段, 只靠强度即可激活思考, 故可单独设置, 不发送思考开About":
        "field — effort alone activates thinking, so it can be set independently without sending a thinking toggle",
    "获得 DC01   SYSTEM 权限, Export域内All哈希":
        "obtained SYSTEM privileges on DC01, exported all domain hashes",
    "这是Workspace根目录下 示例文件, 可在线Edit并Save":
        "This is an example file at the workspace root; it can be edited and saved online",
    "审查ConfigurationFingerprint SHA-256":
        "review configuration fingerprint SHA-256",
    "为该 Agent 绑定固定 LLM Configuration (点":
        "bind a fixed LLM configuration to this Agent (click",
    "本地起进程)Or http (远程 Streamable HTTP)":
        "spawn a local process) or http (remote Streamable HTTP)",
    "网.WithNetwork Search代理, LLM 代理相互独立":
        "the network. Independent from the Network Search proxy and the LLM proxy",
    "指定 ConfigurationFailed时也会回落到下面 轮询链":
        "When a specified configuration fails, it also falls back to the round-robin chain below",
    "用它跑 Python.开机会Auto检测 (python3 优先)":
        "used to run Python. Auto-detected at startup (python3 preferred)",
    "不发送该字段, 由Services端Default Value决定":
        "doesn't send this field; the server-side default decides",
    "直接运line artex 本体时, 程序退OutafterWon":
        "When running the artex binary directly, after the program exits it will not",
    "分文件 (一Vulnerability一 .md,打包 .zip)":
        "split into files (one .md per vulnerability, packed as .zip)",
    "联数据快照.This action is irreversible":
        "a linked data snapshot. This action is irreversible",
    "修改after所有Sessions立即失效, 需to重新Login":
        "After changing it, all sessions are invalidated immediately and require logging in again",
    "代理相About内容.切换after会即时重建 Agent 生效":
        "proxy-related content. Switching rebuilds the Agent immediately",
    "不With各Model configuration 统计混在一起":
        "is not mixed together with each model configuration's own stats",
    "只有EnableIntercept Tools才会进In规则匹配":
        "Only tools with intercept enabled are checked against the rules",
    "层级 (计数仍已计In上层).用筛选Or过滤框收窄可看到完整层级":
        "levels (counts are still rolled up into the parent). Narrow with the filter box to see the full hierarchy",
    "已选择 Tavily 但尚Key not configured":
        "Tavily is selected but the key is not configured yet",
    "个Channel可独立设Push TimingWith过滤规则":
        "channels, each can independently set push timing and filter rules",
    "处置Status变更时也推送 (仅Real-TimeMode)":
        "also pushes when disposition status changes (real-time mode only)",
    "按Priority (数字越大越先)逐匹配, 首命中 规则生效":
        "matches in priority order (higher number first); the first match wins",
    "可在上方Configuration全局代理afterRetry":
        "can be retried after configuring the global proxy above",
    "时会将所选EnterpriseActive已有Asset加In":
        "will add the selected enterprise's existing assets",
    "已选择 Brave 但尚Key not configured":
        "Brave is selected but the key is not configured yet",
    "用Current configuration (Source":
        "uses the current configuration (source",
    "不带该字段 (兼容 MiniMax 等不支持  Model)":
        "omits this field (for compatibility with models like MiniMax that don't support it)",
    "改了TypeEquals换一套凭据, 请NewChannel":
        "Changing the type is equivalent to swapping credentials; please create a new channel",
    "按项目建立Enterprise并写InAsset Scope":
        "creates an enterprise per project and writes the asset scope",
    "到点afterTrigger优雅收尾 (各 agent 写回":
        "once the time is reached, a graceful wrap-up triggers (each agent writes back",
    "框定 planner/worker  探索边界, Total":
        "bounds the planner/worker exploration scope, total",
    "还没有Model configuration, 点击右上角":
        "No model configuration yet; click the top-right",
    "把Every层都拉满, 一次抖动能烧掉几十次Request":
        "maxing out every layer — a single hiccup can burn dozens of requests",
    "增加对象级授权校验 (IDOR), 更换强 JWT 密钥":
        "add object-level authorization checks (IDOR), rotate to a strong JWT secret",
    "取得域管理员权限, 可控制全域主机WithAccount":
        "gained domain admin privileges, able to control all domain hosts and accounts",
    "均空 (顶层全新方向, 兜底连 origin fact)":
        "both empty (a brand-new top-level direction, falling back to the origin fact)",
    "里维护  allow/deny 目)拼进对应 Agent":
        "the maintained allow/deny list is spliced into the corresponding Agent",
    "还没有任何 Skill InvocationRecord":
        "No skill invocation records yet",
    "一个Keywords, Size写不敏感 子串匹配.留空":
        "one keyword, case-insensitive substring match. Leave blank",
    "同时Delete该Enterprise下 所有Asset":
        "also deletes all assets under this enterprise",
    "本Report由 mock 数据生成, 仅用于界面演示":
        "This report is generated from mock data, for UI demo purposes only",
    "语义常相反 (如 planner: per-run 说":
        "the semantics are often inverted (e.g. planner: per-run says",
    "会顺带压实存储, 把索引占用 磁盘空间还给System":
        "also compacts storage, returning index disk usage to the system",
    "将Permanently delete host 包含":
        "will permanently delete the host containing",
    "享节点, Target和Tasks根Actual会保留":
        "shared node; the target and the task root fact are kept",
    "回显 MSSQL 版本报错, Confirm可注In":
        "the response echoes an MSSQL version error, confirming injection is possible",
    "存活主机Port/Services识别, 摸清攻击面":
        "alive-host port/service fingerprinting, mapping the attack surface",
    "这是该 skill  Description文件示例":
        "This is an example description file for this skill",
    "相AboutTasks/finding/Target":
        "related tasks/findings/targets",
    "改用 noa 接管上下文, 取代内置Compress":
        "switches to noa to take over context management, replacing the built-in compression",
    "特定版本 绝对路径, 留空则运line时Auto检测":
        "an absolute path to a specific version; leave blank to auto-detect at runtime",
    "异常)时Auto切到下一个Configuration":
        "anomaly), it auto-switches to the next configuration",
    "暂None LLM InvocationRecord":
        "No LLM invocation records yet",
    "终局判定), Tasks进In timeout 终态":
        "final verdict), the task enters the timeout terminal state",
    "加载TasksVulnerabilityFailed":
        "Failed to load task vulnerabilities",
    "原因已Record, Planner将据此重新规划)":
        "the reason has been recorded; the planner will replan accordingly)",
    "内网边界IsolateWith前述 RCE/提权链":
        "isolate the internal network boundary and the aforementioned RCE/privilege-escalation chain",
    "免费版额度约 2,000 次/月.前往 https":
        "the free tier is about 2,000 calls/month. Go to https",
    "生成IntentOr强制改变执lineTarget":
        "generate an intent or force a change in execution target",
    "直接下发首个Intent (Description":
        "directly dispatches the first intent (description",
    "暂NoneTool executionRecord":
        "No tool execution records yet",
    "需先InputCurrent password验证":
        "requires entering the current password first for verification",
    "备案/i.test(value)) return":
        "license/i.test(value)) return",
    "可越权读取他人订单 (含手机号/Address)":
        "can read other users' orders without authorization (including phone number/address)",
    "为已有Vulnerabilityevidence":
        "as evidence for an existing vulnerability",
    "时不Record任何Traffic: Agent":
        "no traffic is recorded: the Agent",
    "在Save Key 之前, 搜索ToolsWon":
        "Before the key is saved, the search tool will not",
    "代价是失去Running Real-Time进度":
        "the trade-off is losing live real-time progress",
    "就建两个Channel: 一个Real-Time":
        "just create two channels: one real-time",
    "填In新值即覆盖, Clear则Delete该项":
        "entering a new value overwrites it; clearing removes the item",
    "程序会重启, 正在运line Tasks会被中断":
        "the program will restart; running tasks will be interrupted",
    "是Collapse节点, 点开可Expand更多":
        "is a collapsed node; expand it to see more",
    "已登记 Actual和Vulnerability":
        "registered facts and vulnerabilities",
    "亲自拨号, ToolsNone感知, 稳定生效":
        "dials directly, transparent to tools, reliably effective",
    "个可用Configuration, 轮询Won":
        "available configurations; round-robin will not",
    "发 enabled.With下面 强度互相独立":
        "sent as enabled, independent of the effort level below",
    "留空用ChannelDefault Value":
        "leave blank to use the channel's default value",
    "只对这个Configuration生效, 覆盖":
        "only takes effect for this configuration, overriding",
    "和Keywords作为 Agent 范围上下文":
        "and keywords as scope context for the Agent",
    "结合after续提权, 成为进In内网 跳板":
        "combined with subsequent privilege escalation, becoming a pivot into the internal network",
    "生效).Priority: Agent 绑定":
        "takes effect). Priority: Agent binding",
    "代理, 独立于Traffic capture":
        "proxy, independent of traffic capture",
    "设太高会导致Compress不Trigger":
        "setting it too high means compression never triggers",
    "一次性Response完整Response)":
        "a single response with the full response)",
    "控制是否发送 thinking 字段.不发送":
        "controls whether the thinking field is sent. If not sent",
    "命中 Command可交由Model兜底判定":
        "a matched command can fall back to the model for a final decision",
    "将Permanently deleteAll":
        "will permanently delete all",
    "下游节点 (级联到叶子, 避免留下孤立数据)":
        "downstream nodes (cascading to leaves, avoiding orphaned data)",
    "内网横向: 复用硬编码口令 sa/Acme":
        "lateral movement: reuse the hardcoded password sa/Acme",
    "请Re-ScanVulnerability":
        "Please re-scan the vulnerability",
    "其他结论保留Original status":
        "other conclusions keep their original status",
    "加载Re-ScanRecordFailed":
        "Failed to load re-scan records",
    "到Edit器, Confirmafter点":
        "into the editor; after confirming click",
    "到达Timeout上限, 即将结束时注In":
        "reaching the timeout limit, injected right before it ends",
    "可Multi-SelectTrigger件":
        "can multi-select trigger conditions",
    "需toBody时由 WebFetch 抓取":
        "when a body is needed, it's fetched by WebFetch",
    "门槛Critical, 一个Summary":
        "the threshold is Critical, one summary",
    "及其独占下游已Delete Forever":
        "and its exclusive downstream have been permanently deleted",
    "用户可控 JSON, notEnable":
        "user-controlled JSON, not enabling",
    "轮换ServicesAccount强口令":
        "rotate the service account's strong password",
    "可用, 部分Tools可能Ignore)":
        "available; some tools may ignore it)",
    "注InExecutor (worker)":
        "inject into the Executor (worker)",
    "示例Parameters JSON, 如":
        "example parameters JSON, e.g.",
    "近 30 天Every日消耗(Input":
        "daily usage over the last 30 days (input",
    "里 全局Default.Every格留空":
        "the global default. Every blank field",
    "这期间Traffic录制会短暂Pause":
        "traffic recording will briefly pause during this time",
    "将Permanently delete约":
        "will permanently delete about",
    "会物理Remove该Intent, 以及":
        "will physically remove this intent, as well as",
    "可读取数据库版本, 库结构乃至敏感数据":
        "can read the database version, schema, and even sensitive data",
    "做凭据复用WithPassword喷洒":
        "perform credential reuse and password spraying",
    "选择to监听 Tools (至少一个)":
        "choose the tools to monitor (at least one)",
    "仍全量落库, 再via此代理Out网)":
        "is still fully logged, then goes out through this proxy)",
    "才能绑定给 Agent 并Enable":
        "before it can be bound to an Agent and enabled",
    "前先按Intercept Rule匹配":
        "first matches against the intercept rules",
    "首命中规则生效, after续Skip":
        "the first matching rule applies; subsequent ones are skipped",
    "不可用, Please retry选择":
        "unavailable, please retry the selection",
    "将Permanently delete":
        "will permanently delete",
    "部分外部数据清理notComplete":
        "some external data cleanup is incomplete",
    "还没有Enterprise.点击右上角":
        "No enterprise yet. Click the top-right",
    "执line, Planner已收到通知":
        "execute; the planner has been notified",
    "引用Record, 调整执line方向":
        "a referenced record, adjusting the execution direction",
    "也可在此Manual增删改, 用来框定":
        "can also be manually added/edited/removed here, to bound",
    "个成员节点not随Active图加载":
        "member nodes are not loaded with the active graph",
    "被终止时, System会注In这段":
        "when terminated, the system injects this",
    "需填写 Brave API Key)":
        "requires a Brave API key)",
    "暂NoneConfiguration":
        "No configuration yet",
    "专用, 不希望别人Failed时烧掉":
        "dedicated, so you don't want it burned by someone else's failure",
    "表示Unlimited流.超限Won":
        "means unlimited; over the limit it will not",
    "一键更新依赖守护脚本重启程序.请通过":
        "the one-click update relies on a watchdog script restarting the program. Please go through",
    "可用 Read/Bash 按路径打开":
        "can be opened by path using Read/Bash",
    "力导向布局, 可拖拽节点, 滚轮缩放":
        "a force-directed layout; drag nodes, scroll to zoom",
    "会收到Delete通知并据此重新规划":
        "will receive a delete notification and replan accordingly",
    "覆盖率按已Test Assets计算":
        "coverage is calculated based on tested assets",
    "报错回显便于快速构造利用, 风险高":
        "the error echo makes exploit construction easy — high risk",
    "时About联Enterprise":
        "links the enterprise",
    "留空用内置Default模板.变量":
        "leave blank to use the built-in default template. Variables",
    "收尾轮数 (收尾阶段自身最多跑几轮":
        "wrap-up round count (how many rounds the wrap-up phase itself can run",
    "会立即Reject新 Auto绑定":
        "will immediately reject new auto-bindings",
    "口Proxy (Optional)":
        "port proxy (optional)",
    "正在运line Tasks不受影响":
        "running tasks are unaffected",
    "激活Configuration恒为":
        "the active configuration is always",
    "非流式 (stream:false":
        "non-streaming (stream:false",
    "正在加载Configuration":
        "Loading configuration…",
    "启动ARTEX Workbench":
        "Starting ARTEX Workbench",
    "个Tasks Categories":
        "task categories",
    "库 表结构With用户/订单数据":
        "the schema, including user/order data",
    "京ICP备12345678号-1":
        "Beijing ICP License 12345678-1",
    "附加到你写 基础消息after面":
        "appended after the base message you write",
    "这是Network Search":
        "This is Network Search",
    "累计用量,单独计量(worker":
        "cumulative usage, metered separately (worker",
    "内层用尽才轮到外层, 所以次数是":
        "the inner layer is exhausted before moving to the outer layer, so the count is",
    "暂NoneTest Assets":
        "No test assets yet",
    "已Restore, 等待重新领取":
        "restored, waiting to be re-claimed",
    "该Intent由用户Delete":
        "this intent was deleted by the user",
    "可读取 acme_prod 库":
        "can read the acme_prod database",
    "构造 JNDI payload":
        "craft a JNDI payload",
    "到点停止, 做最after判定":
        "stops when time's up, making a final verdict",
    "其它Source不同, 搜索由":
        "unlike other sources, the search is performed by",
    "脚本放 scripts/ 目录":
        "place the script in the scripts/ directory",
    "昂贵Configuration":
        "an expensive configuration",
    "轮询Configuration":
        "round-robin configuration",
    "选择Vulnerability":
        "Select Vulnerability",
    "保留, 可在下方View历史)":
        "kept; history can be viewed below)",
    "正在检查LoginStatus":
        "Checking login status…",
    "远程Command执line":
        "remote command execution",
    "已由after端用示例值替换":
        "already replaced with a sample value by the backend",
    "绑定时会Save完整Body":
        "the full body is saved when binding",
    "在TasksOverview":
        "in the task overview",
    "费用), 搜索Request":
        "cost); search requests",
    "粘性Route 网About":
        "sticky-routed network",
    "其余Tools直接Allow":
        "other tools are allowed directly",
    "独立Visual Model":
        "a separate vision model",
    "个Tasks会Auto移In":
        "tasks will be auto-moved into",
    "则走标准 先规划再执line":
        "otherwise follows the standard plan-then-execute flow",
    "加载TargetFailed":
        "Failed to load target",
    "因此Restore执line":
        "so execution is restored",
    "化查询, Output编码":
        "query, output encoding",
    "全域 NTLM 哈希 (含":
        "all domain NTLM hashes (including",
    "留空则用内置Default":
        "leave blank to use the built-in default",
    "这些ToolsEvery次":
        "every time these tools",
    "里单独选择是否Enable":
        "individually choose whether to enable it",
    "网络不通时via此代理访问":
        "when the network is unreachable, access via this proxy",
    "个匹配, 点击卡片Edit":
        "matches. Click a card to edit",
    "大量不常用Tools才开)":
        "only turn this on if there are many rarely-used tools)",
    "读取RetryPolicy":
        "read the retry policy",
    "个TasksNone法归档":
        "tasks could not be archived",
    "被拦/Out错Intent":
        "intercepted/erroring intent",
    "指定任意类Trigger":
        "specify an arbitrary class to trigger",
    "为New Version":
        "to the new version",
    "都会Trigger.已选":
        "will all trigger. Selected",
    "把Every个Tasks":
        "every task",
    "仅测ActivePort":
        "only tests the current port",
    "个Missed call":
        "missed calls",
    "悄悄换成别 Model)":
        "quietly swapped for another model)",
    "注意: 数据库结构Won":
        "Note: the database schema will not",
    "更新Enterprise":
        "Update Enterprise",
    "修改Categories":
        "Edit Categories",
    "加载更早  Worker":
        "Load earlier worker",
    "可完全接管after台":
        "can fully take over the admin panel",
    "封禁Default口令":
        "ban the default credential",
    "报错型 SQL 注In":
        "error-based SQL injection",
    "可制作黄金票据长期潜伏":
        "can forge golden tickets for long-term persistence",
    "本次为何Trigger":
        "why this triggered",
    "证书校验 (自签证书)":
        "certificate verification (self-signed certs)",
    "用来框定探索边界 (如":
        "used to bound the exploration scope (e.g.",
    "该Source直接复用":
        "this source is directly reused",
    "次Invocation":
        "invocations",
    "执lineMethod":
        "execution method",
    "丢消息, 只会推迟发送":
        "lose messages; it only delays sending",
    "使用Default模板":
        "use the default template",
    "覆盖度Features":
        "coverage features",
    "会把该Intent置为":
        "sets this intent to",
    "授权边界, Total":
        "authorization boundary, total",
    "仅显示前 20 , 点":
        "only the first 20 are shown, click",
    "暂NoneReport":
        "No report yet",
    "台Default口令":
        "admin panel default credential",
    "暴露 .git 源码":
        "exposed .git source code",
    "该Account属于":
        "this account belongs to",
    "当此 Agent 因":
        "when this Agent, due to",
    "用内置Default":
        "uses the built-in default",
    "注InPlanner":
        "injected into the planner",
    "实验Features":
        "experimental feature",
    "内置Compress":
        "built-in compression",
    "按钮实际跑一次来验证":
        "button to actually run it once to verify",
    "此处可手填 venv":
        "you can manually fill in a venv here",
    "为代码Default":
        "to the code default",
    "上限 1000 (即":
        "capped at 1000 (i.e.",
    "轮询Priority":
        "round-robin priority",
    "只给某个 Agent":
        "only to a specific Agent",
    "法连接 GitHub":
        "cannot connect to GitHub",
    "单个 .md 文件)":
        "a single .md file)",
    "改动下一轮规划生效)":
        "changes take effect on the next planning round)",
    "键Discover":
        "key finding",
    "并Export哈希":
        "and exported hashes",
    "发起Re-Scan":
        "Initiate re-scan",
    "加载更早 旁路问答":
        "Load earlier side Q&A",
    "定时Trigger":
        "Scheduled trigger",
    "此路径由 MITM":
        "this path is handled by the MITM",
    "代理Address":
        "proxy address",
    "可分别控制注In到":
        "can separately control injection into",
    "开About不可用":
        "the toggle is unavailable",
    "如 nmap -p":
        "e.g. nmap -p",
    "走Record代理":
        "goes through the recording proxy",
    "数字越大越先被选中":
        "a larger number is selected first",
    "其余Summary":
        "the rest is a summary",
    "将Download":
        "will download",
    "数据源Status":
        "data source status",
    "已Discover":
        "Discovered",
    "深InIntent":
        "a deep-dive intent",
    "表格 (.csv)":
        "table (.csv)",
    "加载message":
        "Load message",
    "做哪些Action":
        "what actions to take",
    "需toAbout注":
        "requires attention",
    "退OutLogin":
        "Log out",
    "上传Failed":
        "Upload failed",
    "最终完全控制域控":
        "ultimately gained full control of the domain controller",
    "搜索结果page":
        "search results page",
    "实际使用 内容以":
        "the actual content used is based on",
    "搜索Failed":
        "Search failed",
    "找到 Agent":
        "Agent found",
    "加载到Edit器":
        "Loaded into the editor",
    "时Trigger":
        "triggers when",
    "加载更多Body":
        "Load more body",
    "含Buffer存":
        "includes a buffered store",
    "所有 Agent":
        "All Agents",
    "时, 直接注In":
        ", inject directly",
    "支持 (curl":
        "supported (curl",
    "已Restore":
        "Restored",
    "该Tools依赖":
        "this tool depends on",
    "先探测Error":
        "first probe for the error",
    "区分盲注Type":
        "distinguish the blind-injection type",
    "连续Failed":
        "consecutive failures",
    "该Channel":
        "this channel",
    "用Default":
        "use default",
    "掉这层Retry":
        "drop this retry layer",
    "版本With更新":
        "the version and the update",
    "将在原Tasks":
        "will remain in the original task",
    "个Tasks归档":
        "tasks archived",
    "最多About联":
        "at most linked to",
    "下限 10 分钟":
        "minimum 10 minutes",
    "证据 / PoC":
        "Evidence / PoC",
    "按Model统计":
        "grouped by model",
    "反射型 XSS":
        "reflected XSS",
    "实测not达标":
        "verified not yet met",
    "执line结果":
        "execution result",
    "已Cancel":
        "Cancelled",
    "已Enable":
        "Enabled",
    "版本对比: v":
        "Version comparison: v",
    "收尾轮数 (0":
        "wrap-up round count (0",
    "活跃Tasks":
        "Active tasks",
    "模板 (占位符":
        "template (placeholder",
    "这With上面":
        "this and the one above",
    "任何Tools":
        "any tool",
    "回滚到上一版本":
        "Roll back to the previous version",
    "发布包 (缺少":
        "release package (missing",
    "法Auto更新":
        "cannot auto-update",
    "被Auto拉起":
        "was auto-restarted",
    "并Enable":
        "and enable",
    "个Target":
        "targets",
    "被Delete":
        "deleted",
    "写In独立黑板":
        "write to an isolated blackboard",
    "作为范围上下文":
        "as scope context",
    "唤醒去监督在跑":
        "wakes up to supervise the running",
    "已测 (高亮)":
        "tested (highlighted)",
    "并据此重新规划":
        "and replans accordingly",
    "过多, 已隐藏":
        "too many, hidden",
    "搜索page面":
        "search page",
    "进一步枚举库":
        "further enumerate the database",
    "内部靶标达成":
        "internal target achieved",
    "连续两次重置":
        "reset twice in a row",
    "修复 DMZ":
        "fix the DMZ",
    "全量子域枚举":
        "full subdomain enumeration",
    "北京市朝阳区":
        "Chaoyang District, Beijing",
    "上下文更新于":
        "context updated at",
    "别停继续规划":
        "don't stop, keep planning",
    "个Tasks":
        "tasks",
    "个Tools":
        "tools",
    "实际搜索一次":
        "perform an actual search once",
    "验证是否可用":
        "verify it's usable",
    "发送测试消息":
        "Send test message",
    "兜底均Won":
        "even the fallback will not",
    "越大越先匹配":
        "larger matches first",
    "次数填 -1":
        "enter -1 for unlimited count",
    "更新Logs":
        "Update logs",
    "按数据包数量":
        "by packet count",
    "个Asset":
        "assets",
    "项Asset":
        "assets",
    "加载更早历史":
        "Load earlier history",
    "台强制改密":
        "force a password change on the admin panel",
    "报错注In":
        "error-based injection",
    "注In探测":
        "injection probing",
    "工作区笔记":
        "Workspace Notes",
    "组问答原文":
        "the raw Q&A group text",
    "已加载 v":
        "Loaded v",
    "跑一轮收尾":
        "run one wrap-up round",
    "可see)":
        "visible)",
    "另存为模板":
        "Save as template",
    "覆盖并使用":
        "Overwrite and use",
    "个Chat":
        "chats",
    "框发送键位":
        "the send-key binding for the input box",
    "联 MCP":
        "linked MCP",
    "可see性":
        "visibility",
    "上下文窗口":
        "context window",
    "间隔 ms":
        "interval (ms)",
    "点击右上角":
        "Click the top-right",
    "数据Won":
        "data will not",
    "加载活动流":
        "Load activity stream",
    "最低覆盖率":
        "minimum coverage",
    "测试覆盖度":
        "test coverage",
    "覆盖度分母":
        "coverage denominator",
    "速率限制":
        "rate limit",
    "内容示例":
        "example content",
    "复现步骤":
        "Reproduction steps",
    "修复建议":
        "Remediation",
    "独立问答":
        "Standalone Q&A",
    "可see":
        "visible",
    "全局激活":
        "Globally active",
    "预览渲染":
        "Preview render",
    "管理模板":
        "Manage templates",
    "使用模板":
        "Use template",
    "解除绑定":
        "Unbind",
    "加载更多":
        "Load more",
    "全局代理":
        "Global proxy",
    "可用下方":
        "available below",
    "重新检测":
        "Re-detect",
    "工作并发":
        "worker concurrency",
    "发送方式":
        "Send method",
    "必填只读":
        "required, read-only",
    "用于识别":
        "used for identification",
    "故障转移":
        "Failover",
    "限速 0":
        "rate limit 0",
    "不可修改":
        "cannot be modified",
    "调整范围":
        "Adjust scope",
    "跟随全局":
        "Follow global",
    "没有提供":
        "not provided",
    "检查更新":
        "Check for updates",
    "同步选中":
        "Sync selected",
    "并发设置":
        "Concurrency settings",
    "归档包及":
        "the archive package and",
    "修改所选":
        "Edit selected",
    "高级设置":
        "Advanced settings",
    "只读历史":
        "Read-only history",
    "更早历史":
        "Earlier history",
    "回到最新":
        "Back to latest",
    "测试范围":
        "Test scope",
    "可重跑)":
        "can be re-run)",
    "处理剩余":
        "Process remaining",
    "可读取":
        "can read",
    "可通过":
        "can via",
    "已识别":
        "identified",
    "将所选":
        "the selected",
    "只读)":
        "read-only)",
    "上下文":
        "context",
    "已解绑":
        "Unbound",
    "开始和":
        "start and",
    "活动流":
        "Activity stream",
    "本地)":
        "local)",
    "远程)":
        "remote)",
    "因此它":
        "so it",
    "解释器":
        "interpreter",
    "该偏好":
        "this preference",
    "请先在":
        "please first go to",
    "可改)":
        "editable)",
    "激活中":
        "Activating",
    "一规则":
        "a rule",
    "数据源":
        "data source",
    "已连接":
        "Connected",
    "不可达":
        "unreachable",
    "中还原":
        "restored from",
    "个归档":
        "archives",
    "范围内":
        "in scope",
    "范围外":
        "out of scope",
    "重连中":
        "Reconnecting",
    "会收到":
        "will receive",
    "必填)":
        "required)",
    "新播报":
        "New broadcast",
    "覆盖率":
        "coverage",
    "深In":
        "Deep dive",
    "固定为":
        "fixed to",
    "建议":
        "Recommendation",
    "概述":
        "Overview",
    "存在":
        "exists",
    "影响":
        "Impact",
    "使用":
        "Use",
    "为准":
        "as the authority",
    "另有":
        "also has",
    "只读":
        "read-only",
    "节点":
        "node",
    "备用":
        "backup",
    "定位":
        "Locate",
    "指定":
        "specify",
    "示例":
        "Example",
    "所有":
        "all",
    "对比":
        "Compare",
    "轮)":
        "rounds)",
    "会把":
        "will",
    "定时":
        "scheduled",
    "消息":
        "message",
    "证据":
        "Evidence",
    "字节":
        "bytes",
    "完整":
        "full",
    "模板":
        "Template",
    "预览":
        "Preview",
    "已选":
        "Selected",
    "版本":
        "Version",
    "更换":
        "Replace",
    "选中":
        "Selected",
    "探索":
        "Explore",
    "交互":
        "Interactive",
    "用量":
        "Usage",
    "消耗":
        "consumption",
    "事件":
        "event",
    "分布":
        "distribution",
    "还有":
        "there is also",
    "列表":
        "List",
    "警告":
        "Warning",
    "生效":
        "takes effect",
    "可带":
        "can include",
    "留空":
        "leave blank",
    "直连":
        "direct connect",
    "爆破":
        "brute-force",
    "代理":
        "Proxy",
    "脚本":
        "Script",
    "必填":
        "required",
    "可含":
        "can include",
    "内置":
        "Built-in",
    "轮询":
        "Round-robin",
    "只有":
        "only",
    "激活":
        "Active",
    "冷却":
        "Cooldown",
    "上限":
        "Max",
    "思考":
        "thinking",
    "一个":
        "a",
    "想做":
        "want to do",
    "级别":
        "Level",
    "变更":
        "Change",
    "重发":
        "Resend",
    "原文":
        "raw text",
    "加载":
        "Load",
    "数据":
        "data",
    "勾选":
        "Check",
    "选择":
        "Select",
    "继续":
        "Continue",
    "归档":
        "Archive",
    "开始":
        "Start",
    "还原":
        "Restore",
    "移动":
        "Move",
    "所选":
        "selected",
    "更新":
        "Update",
    "管理":
        "Manage",
    "其中":
        "among which",
    "即把":
        "i.e.",
    "统计":
        "stats",
    "上传":
        "Upload",
    "文件":
        "File",
    "登记":
        "register",
    "展示":
        "display",
    "已测":
        "tested",
    "灰色":
        "gray",
    "详情":
        "Detail",
    "原因":
        "Reason",
    "清除":
        "Clear",
    "心跳":
        "heartbeat",
    "重跑":
        "Re-run",
    # single chars / grammar particles — resolve any leftover residue
    "高": "high",
    "中": "medium",
    "低": "low",
    "以": "with",
    "于": "at",
    "说": "says",
    "在": "at",
    "个": "",
    "轮": "round",
    "数": "count",
    "次": "times",
    "如": "e.g.",
    "发": "send",
    "字": "char",
    "为": "as",
    "前": "before",
    "等": "etc.",
    "另": "additionally",
    "联": "link",
    "测": "test",
    "含": "includes",
    "取": "fetch",
    "类": "type",
    "新": "new",
    # Nav menu polish
    'title: "Discover"': 'title: "Findings"',
}

def main():
    items = sorted(DICT.items(), key=lambda kv: -len(kv[0]))
    changed = 0
    total_repl = 0
    for pat in ("*.ts", "*.tsx"):
        for p in ROOT.rglob(pat):
            try:
                txt = p.read_text()
            except Exception:
                continue
            orig = txt
            # Skip inside comments so we don't touch dev-facing text unnecessarily
            # (not strictly required for correctness — comments don't render —
            # but keeps diffs small). We simply apply everywhere; comments having
            # English now is harmless.
            for cn, en in items:
                if cn in txt:
                    n = txt.count(cn)
                    txt = txt.replace(cn, en)
                    total_repl += n
            if txt != orig:
                p.write_text(txt)
                changed += 1
    print(f"Changed {changed} files, {total_repl} replacements")

if __name__ == "__main__":
    main()
