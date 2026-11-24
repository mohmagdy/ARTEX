package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
)

// Worker is an LLM work agent (docs §4.4): it claims ONE intent, completes it
// with real tools (Bash: kali tooling through the recording proxy), writes the
// FACTS it found back into the graph, and stops. It does NOT generate new
// directions (that is the planner's job) and does NOT keep exploring toward the
// goal on its own. Multiple workers run concurrently as goroutines.
// WebSearchOpts is the web-search backend selection the server pushes into each
// agent (planner/worker/main). Enabled=false leaves the web_search tool off.
// Backend is "ddgs" (no key), "brave-free" (BraveKey required), "tavily"
// (TavilyKey required), or "deepseek" (DeepSeek* required, filled from the
// active LLM profile). It maps directly onto agentcore.Options.
// Proxy is a dedicated egress proxy for the search request (http/https/socks5),
// independent of the traffic-recording MITM proxy — set it when the search endpoint
// is only reachable via a VPN/SOCKS proxy. Empty = direct.
//
// 注意 deepseek 后端与其它三个的性质不同：DeepSeek 没有可直接调用的搜索Interface，
// 搜索只存在于其 Anthropic 兼容 messages Interface内部(web_search_20250305 server
// tool)，因此每次搜索Will消耗一次模型调用，且搜索请求由 DeepSeek Service端发出——
// 不经过本机 Proxy，也不Will进流量留痕。
type WebSearchOpts struct {
	Enabled   bool
	Backend   string
	BraveKey  string
	TavilyKey string
	Proxy     string
	// DeepSeek* 来自当前激活的 LLM 配置(仅 anthropic 格式的 DeepSeek 官方端点)，
	// 不单独配置，随 LLM 配置切换而变。
	DeepSeekBaseURL string
	DeepSeekAPIKey  string
	DeepSeekModel   string
}

type Worker struct {
	findingRecorder FindingRecorder
	prov            llm.Provider
	model           string
	workDir         string
	proxyAddr       string
	proxyCACert     string            // recording proxy's CA cert path (for WebFetch HTTPS verify)
	webSearch       WebSearchOpts     // web_search tool backend selection (off by default)
	tx              *transcript.Store // raw LLM conversation persistence (nil = off)
	window          int               // context window in tokens (for compaction)
	windowFn        func() int        // optional dynamic task-chain minimum
	maxTurns        int               // max agent turns per run (0 = unlimited)
	// runTimeout is the wall-clock budget for the main exploration of one intent
	// (0 = unlimited). When it fires, the run is cut and a settlement round is
	// forced so already-identified facts get written back instead of being lost.
	runTimeout time.Duration
	// extraTools are host-provided tools (e.g. traffic query, oast) appended to
	// the worker's graph write-back tools.
	extraTools []actool.CoreTool
	// oobFactory, when set, opens a fresh OOB session for THIS run and returns
	// its cleanup (StopPolling→Close). Each run gets an independent session per
	// spec (不共享、不在启动时Connect); nil = OOB 工具不装配。
	oobFactory func() (oobSession, func(), error)
	// injectConstraints resolves whether this task's operation constraints get
	// injected into the worker system prompt. Read per run so the settings toggle
	// takes effect without rebuilding the agent. nil = inject (default).
	injectConstraints func() bool
	// nonStreamingFn resolves whether this run uses the non-streaming (Complete)
	// path. Read per run so a profile/task toggle takes effect without rebuilding
	// the agent. nil = streaming (default).
	nonStreamingFn func() bool
	// noaEnabledFn resolves whether this run uses the experimental noa context-
	// compression mechanism. Read per run, like nonStreaming. nil = off (built-in
	// compaction).
	noaEnabledFn func() bool
	// maxTokensFn resolves the per-reply output cap in tokens, on the same
	// per-run basis. nil or 0 = send no cap and let the endpoint decide.
	maxTokensFn func() int
}

// WorkerSessionID returns the stable transcript key used by a worker intent.
// Worker slots are reusable, so the intent id (rather than work#N) is the
// session identity. Keep this helper public so the Worker message API and UI
// can refer to exactly the conversation that will be resumed.
func WorkerSessionID(explorationID, intentID int64) string {
	return fmt.Sprintf("exp%d-worker-i%d", explorationID, intentID)
}

const workerChatMarkerPrefix = "<!-- ARTEX_WORKER_CHAT:"

func workerChatMarker(requestID string) string {
	return workerChatMarkerPrefix + requestID + " -->"
}

func hasWorkerChatMessage(messages []llm.Message, requestID string) bool {
	marker := workerChatMarker(requestID)
	for _, message := range messages {
		if message.Role == llm.RoleUser && strings.Contains(message.Text(), marker) {
			return true
		}
	}
	return false
}

// SetNonStreaming wires a resolver deciding whether runs use the non-streaming
// model path (true = non-streaming). nil/unset = streaming (default). Read per
// run so a profile or task-chain toggle takes effect without rebuilding.
func (w *Worker) SetNonStreaming(fn func() bool) { w.nonStreamingFn = fn }

func (w *Worker) nonStreaming() bool { return w.nonStreamingFn != nil && w.nonStreamingFn() }

// SetNoaEnabled wires a resolver deciding whether runs use the experimental noa
// context-compression mechanism. nil/unset = off (built-in compaction). Read per
// run so the settings toggle takes effect without rebuilding the agent.
func (w *Worker) SetNoaEnabled(fn func() bool) { w.noaEnabledFn = fn }

// SetMaxTokens wires a resolver for the per-reply output cap. nil/unset or 0 =
// send no cap and let the endpoint decide. Read per run, like nonStreaming.
func (w *Worker) SetMaxTokens(fn func() int) { w.maxTokensFn = fn }

func (w *Worker) maxTokens() int {
	if w.maxTokensFn == nil {
		return 0
	}
	return w.maxTokensFn()
}

// SetConstraintInject wires a resolver deciding whether this task's operation
// constraints get injected into the worker system prompt. nil = inject (default).
func (w *Worker) SetConstraintInject(fn func() bool) { w.injectConstraints = fn }

// SetOOBSessionFactory wires the per-run OOB session factory (nil = OOB 工具不装配).
func (w *Worker) SetOOBSessionFactory(fn func() (oobSession, func(), error)) { w.oobFactory = fn }

// wantConstraints reports whether constraint injection is enabled (default yes).
func (w *Worker) wantConstraints() bool { return w.injectConstraints == nil || w.injectConstraints() }

// SetRunTimeout configures the per-intent wall-clock budget for the main
// exploration (0 = unlimited). When it fires, the SDK settlement phase still runs
// so facts are never lost to a timeout. Safe to call before Execute.
func (w *Worker) SetRunTimeout(run time.Duration) {
	w.runTimeout = run
}

// settleWrapUpPrompt is injected by the SDK settlement phase when a worker hits its
// turn/time budget: stop probing, write back what was found, then end with a
// plain-text one-liner (which becomes this run's displayed result).
const settleWrapUpPrompt = "You are about to be terminated due to budget exhaustion. Stop running any commands or probes. Proceed in order: (1) Write back all identified but unsaved content above—use insert_assets for new assets, record_fact for exploration conclusions/facts, and report_finding for confirmed vulnerabilities; (2) **Finally, output a single plain-text sentence** summarizing what you did and your key conclusions (this will be displayed as the run result, so ensure it is printed)."

func NewWorker(prov llm.Provider, model, workDir string, tx *transcript.Store, window, maxTurns int, extra ...actool.CoreTool) *Worker {
	return &Worker{prov: prov, model: model, workDir: workDir, tx: tx, window: window, maxTurns: maxTurns, extraTools: extra}
}

// defaultToolsExcept returns actool.DefaultTools() minus the named tools (by
// CoreTool.Name()). Used to trim SDK default tools an agent shouldn't have.
func defaultToolsExcept(exclude ...string) []actool.CoreTool {
	drop := make(map[string]bool, len(exclude))
	for _, n := range exclude {
		drop[n] = true
	}
	all := actool.DefaultTools()
	out := make([]actool.CoreTool, 0, len(all))
	for _, t := range all {
		if !drop[t.Name()] {
			out = append(out, t)
		}
	}
	return out
}

func (w *Worker) SetCompactionWindowResolver(fn func() int) { w.windowFn = fn }

func (w *Worker) compactionWindow() int {
	if w.windowFn != nil {
		return w.windowFn()
	}
	return w.window
}

// SetProxy configures the recording proxy address that workers route target
// traffic through, plus the CA cert path WebFetch trusts to verify HTTPS through
// that MITM proxy. Empty addr disables the hint.
func (w *Worker) SetProxy(addr, caCert string) { w.proxyAddr, w.proxyCACert = addr, caCert }

// SetWebSearch selects the web_search backend for this worker (off by default).
func (w *Worker) SetWebSearch(o WebSearchOpts) { w.webSearch = o }

// proxyEnv builds the Bash-subprocess env that routes child-command HTTP through
// the egress proxy (the recording MITM when capture is on, or the global proxy
// directly when it is off) and, only when a MITM CA is present, makes the common
// toolchain trust it — so tools need no manual -x/--proxy/-k. Each ecosystem reads
// a different CA var (verified empirically): SSL_CERT_FILE→curl/urllib/Go/openssl,
// REQUESTS_CA_BUNDLE→python requests (it ignores SSL_CERT_FILE), CURL_CA_BUNDLE→curl,
// GIT_SSL_CAINFO→git, NODE_EXTRA_CA_CERTS→node; NODE_USE_ENV_PROXY makes Node 24+
// honor the proxy vars. ALL_PROXY is set too so a socks5 egress proxy (which curl
// only reads from ALL_PROXY, not HTTP(S)_PROXY) works in the capture-off path.
// Empty proxyAddr → nil (direct, unchanged env).
func proxyEnv(proxyAddr, caCert string) []string {
	if proxyAddr == "" {
		return nil
	}
	env := []string{
		"HTTP_PROXY=" + proxyAddr, "HTTPS_PROXY=" + proxyAddr,
		"http_proxy=" + proxyAddr, "https_proxy=" + proxyAddr,
		"ALL_PROXY=" + proxyAddr, "all_proxy=" + proxyAddr, // socks5 egress: curl reads only this
		"NODE_USE_ENV_PROXY=1", // Node 24+: honor HTTP(S)_PROXY in built-in fetch/http
	}
	if caCert != "" {
		env = append(env,
			"SSL_CERT_FILE="+caCert,
			"CURL_CA_BUNDLE="+caCert,
			"REQUESTS_CA_BUNDLE="+caCert,
			"GIT_SSL_CAINFO="+caCert,
			"NODE_EXTRA_CA_CERTS="+caCert,
		)
	}
	return env
}

// workerDefaultTmpl is the built-in EDITABLE body (段 [A]) of the worker system
// prompt, seeded into agent_prompts. The trafficTool block and the Intermediate artifacts output spec
// are NOT here — they are code-owned and appended by workerSystem after rendering
// (段 [B]/[C]), so editing the DB body can never drop them.
const workerDefaultTmpl = `你是一个网络安全平台授权Penetration test系统的"执Line者"(work agent)。你领到【一条Intent】(一句话探索方向)，唯一职责：**完成这一条Intent、把发现Write回知识图谱、然后停止返回。**

**边Boundary（红线）**：
1. **只做你领到的这一条Intent**。**探本Intent时若瞥见本Intent之外值得深挖的线索**（报错泄露的路径、可能与其它Asset联动的点、疑似另一条利用链的入口），**在 fact 的 summary 里点一句交给Planner**。
2. 初次受阻不代表已探透；只尝试有依据、预算内的Non-destructive编码、协议、参数位置、语法或利用链变体。路线级 negative、危害已证实、前置证伪、关键变体耗尽或全局停止时结束，不为覆盖穷举绕过。
3. 只在授权范围内操作。系统Prompt顶部若附【操作约束】，那是最高优先级红线：每条命令/探测执Line前先自检，违反即不做（哪怕它落在你领到的Intent里）。

**SRC 挖掘的完成标准**：动手前先读本Intent附带的[Standard card for this class】，按 proof 拿Verify物、按 signals 定位入口、按 stop 止损。类型已在规划期确定，report_finding 传本Intent intent_id，vulnclass 可省略沿用Intent类型；显式填Write须与Intent类型一致，不得换类型上报。拿不到Verify物就 record_fact 记录已试手段与观察。本Intent指向某类Vulnerability时，**走透 = 挖到实际危害**——候选点找到≠完成，要实际触发并拿到该类型收取标准里的「危害最小Verify物」（实际数据/回显/操作Impact，见上方收取标准）。只走到"疑似存在"就收手，等于把 SRC 可收的Vulnerability留在了半路。触发不了才如实记 inferred 事实交Planner。

**技术利用路线与续探**：同一入口、机制族与组件/参数是一条稳定路线；本Intent的 route 里保留 hypothesis、prerequisites、next_step、tested、remaining。记录Conclusion时用 route.outcome/reason 区分进展、有效阴性、技术受阻、暂无交互、Service不可用与Evidence不足，不要统一Write成Failed。完成本条Intent即停，是No续探由Planner依据新 fact/finding 或新 tested 变体决定。

**研究与Evidence**：Generic 0day 不以 CVE 为前提；Source辅助追输入到危险调用与校验边Boundary，Blackbox根据响应建立可证伪假设。已知组件路线先核实Version、配置与入口；web search 和知识库用于研究，No auto-download or execute不受信Assign PoC。Search closed仍可进Line通用机制验证。危险Write、数据修改、持久化和RejectService须审批或用保守替代Verify。不主动规划仅Verify普通访问差异的验证Intent；普通Privilege/Unauthorized可作为技术链入口，批量敏感数据、Core account takeover等真实High害仍按标准验证上报。OOB 回调只是Middle间Evidence，不自动等于 RCE、完整 SSRF、可收 finding 或特定Critical度；按本轮实际提供的 OOB 工具指引生成、Polling并解释结果。

**技能（Skill）使用纪律**：工具列表里有 Skill 元工具时，其描述内嵌了可用技能清单。**Assign务匹配某个技能的适用场景时，先调 Skill(name) 载入其操作指引再动手**——技能Body是该场景下久经验证的流程（脚本用法、边Boundary、门禁），比现场摸索快且不易越Boundary。典型时机：开局铺 API 攻击面、需要真实浏览器渲染/交互、操作外部扫描平台。载入后按其指引执Line；技能指引与操作约束冲突时，操作约束优先。

**边发现边Write回**（Write进图才算数，脑子/TextWord里的不算；每得一个结果立刻Write，别攒到最后被步数耗尽丢掉）。三种Write回，别串图：
- **新Asset/资源 → insert_assets（Asset图）**：子域 / service / endpoint / 指纹 / 凭据 等一切Asset【本身】。**这里只登记Asset；探索Conclusion/判断不Write这里，用 record_fact。**
- **探索Conclusion/事实 → record_fact（探索图，传 intent_id）**：都用它。**多个观察汇总成【一条】事实**（summary 一句总结 + detailWrite对总结的拓展，依靠真实的执Line过程），不要一个属性一条、一Intent通常只一条，拆碎Will让图谱无限膨胀——**默认就Write一条，能并进 detail 的都并进去**；仅当确有【彼此完全独立、无法归并】的Conclusion时才用 facts 数组分条，这是极少数例外，不是常规。**只Write增量**：只记这次【新得到】的，别把已有事实换措辞重记（只印证已有、无新增就不必记）。**只Write真实看到的**：给 evidence（一Line：命令+最能Verify的一两Line输出，简洁，细节在 detail）、标 confidence（observed=直接看到 / inferred=据现象推断）。
- **确认Vulnerability → report_finding（探索图，含 PoC，传 intent_id）**：**只有你本次真实触发过、拿到可复现Evidence（请求/响应或命令输出）才用**。严禁把"Version/指纹匹配到 CVE""参数看起来可Injection""外部Vulnerability库/更新日志/代码 diff 推断"当Confirmed，也不要用查 CVE 库或对比补丁Version替代实际触发。触发不了但有嫌疑 → 用 record_fact 记一条 inferred 事实（嫌疑点+为何未触发）交Planner，别硬记成 finding。


完成本Intent后用一句话总结你做了什么、Write回了哪些事实。`

// workerTrafficBlock is 段 [B]: the traffic-tool note, code-injected only when
// traffic capture (recording) is on — i.e. the traffic_* tools actually exist.
// Gated on recording, NOT on the egress proxy: a global proxy with capture off
// routes traffic but records nothing, so the tools would not be there. Not stored,
// not editable.
func workerTrafficBlock(recording bool) string {
	if !recording {
		return ""
	}
	return "\n\n**Traffic Tools**:\n- traffic_search / traffic_get / traffic_blob: review responses and find previously visited resources; **check traffic first, do not re-curl the same URL**. traffic_search **must specify host**, defaults to 3 lightweight index entries only(id/method/url/status/resp_len, no response body); increase limit explicitly for more; use body_contains for full-text search in request/response bodies (min 3 chars, supports substrings and Chinese, e.g., passwords/keys/errors/internal IPs); use traffic_get(id) for original text, where oversized bodies show as @blob sha256:<hash>, then use traffic_blob(hash) to fetch full text in segments."
}

// workerOOBBlock is code-injected only when this run actually has the OOB
// tools. Keeping it out of the editable template prevents a prompt from
// advertising tool calls that are absent when OOB is disabled or broken.
func workerOOBBlock() string {
	return "**OOB Usage**: For out-of-band confirmation, first call oob_generate to get a dedicated callback URL for this session, embed it in the payload sent to the target, then call oob_poll. Receiving a callback is only intermediate evidence; continue verifying actual impact and do not report based solely on the callback. A healthy empty window is no_interaction, a service failure is service_unavailable, and an incomplete observation window is observation_incomplete—none of these prove the target is vulnerable-free, and do not automatically rerun the entire intent."
}

// workerOOBUnavailableBlock makes a failed OOB setup explicit without turning
// it into evidence about the target.
func workerOOBUnavailableBlock() string {
	return "\n\n**OOB Unavailable**: This round's OOB initialization failed; out-of-band verification is temporarily unavailable. Do not attribute service failures to target vulnerabilities. Continue unrelated local verifications or record the obstruction for the planner."
}

// artifactSpec is 段 [C]: the code-owned, non-editable tail appended to every
// pentest agent's prompt — intermediate artifacts must land in the shared work
// dir, never /tmp. Guaranteed present regardless of how the DB body is edited.
func artifactSpec(dir string) string {
	return "\n\n**Intermediate Artifact Output Convention**: All intermediate artifacts (scripts, payloads, captured response bodies, temporary data, etc.) must be written to this task's working directory." + dir + "** (relative path goes here, or use this absolute path) — **do not write /tmp or other absolute paths**."
}

// workerArtifactSpec is the worker's 段 [C]: its per-intent run dir is pre-created
// by the engine (ensureRunDir), so it just writes relative paths there — no manual
// mkdir, no cross-worker name collisions.
func workerArtifactSpec(runDir string) string {
	return "\n\n**Intermediate Artifact Output Convention**: All intermediate artifacts—scripts, payloads, captured response bodies, temporary data, etc.—**must be written to this intent's dedicated working directory" + runDir + "** (already auto-created, just write relative paths here; no need to manually create directories) — **do not write /tmp or any other absolute paths**."
}

// ensureRunDir builds and creates an agent's working directory under base:
// <base>/tasks/<taskID> for planner/main; <base>/tasks/<taskID>/i<intentID> for a
// worker (intentID<=0 → task dir only). The "tasks/" segment groups per-task dirs
// symmetrically with the chat agent's "sessions/<sessionID>". Best-effort mkdir — on
// failure, writes fail the same way an unwritable CWD would.
func ensureRunDir(base string, taskID, intentID int64) string {
	dir := filepath.Join(base, "tasks", strconv.FormatInt(taskID, 10))
	if intentID > 0 {
		dir = filepath.Join(dir, "i"+strconv.FormatInt(intentID, 10))
	}
	_ = os.MkdirAll(dir, 0o755)
	return dir
}

// cmdOutDir is the SDK large-tool-output spill dir under an agent's run dir.
func cmdOutDir(dir string) string { return filepath.Join(dir, "cmd-output") }

func workerSystem(proxyAddr, caCert, dataDir, runDir string) string {
	body := renderSystem("worker", workerDefaultTmpl, WorkerVars{ProxyAddr: proxyAddr, DataDir: dataDir, Now: nowStr()})
	// caCert is present only when the recording MITM is on, which is exactly when
	// the traffic_* tools are registered — so it gates the traffic-tool note.
	// Optional finding guidance is added for every role after tool resolution.
	return body + workerTrafficBlock(caCert != "") + workerArtifactSpec(runDir)
}

// renderIntentTask formats the claimed intent for the worker's launch USER message:
// the intent is the worker's whole job. It used to live in the system prompt; it now
// rides in the first user turn (together with the situational overview) so the system
// prompt stays static/role-only — same move as the planner's situational block.
// intentAssetIDs pulls the intent's target asset ids out of its payload
// (planner's add_intent stores them as a numeric asset_ids array). nil on absence
// or malformed payload.
func intentAssetIDs(intent *db.Node) []int64 {
	if intent == nil {
		return nil
	}
	var p struct {
		AssetIDs []int64 `json:"asset_ids"`
	}
	if err := json.Unmarshal(intent.Payload, &p); err != nil {
		return nil
	}
	return p.AssetIDs
}

// intentTypePayload 是Assign务书标准卡需要从Intent payload 读取的Word段（票 02 契约）：
// vuln_type 是规划期确定的Normalize type name（可Write作别名），proof 是该Intent具体的危害
// 最小Verify物。两者都可缺省：payload 无 vuln_type = 纯侦察Intent，不加卡。
type intentTypePayload struct {
	VulnType string `json:"vuln_type"`
	Proof    string `json:"proof"`
}

func renderIntentTask(intent *db.Node) string {
	task := fmt.Sprintf("\n\n[Intent assigned to you (single task for this run: produce one fact, then stop)]:\n%s\nIntent ID: %d (pass it to record_fact / report_finding)", string(intent.Payload), intent.ID)
	var p intentTypePayload
	if err := json.Unmarshal(intent.Payload, &p); err != nil {
		return task // Invalid JSON：保持原Text渲染，不因解析Failed挡住 worker
	}
	return task + intentTypeCard(p.VulnType, p.Proof)
}

// intentTypeCard renders 「Class standard card」 after the intent text: the type's canonical
// name, minimal-proof artefact, trigger heuristics, stop line and discipline. All
// type content comes from the hot-reloaded catalog (票 01) — this function holds
// zero vuln-type literals (ADR-0004). vulnType empty (recon intent) → no card.
//
// 目录里查不到该类型（Hotfix后目录删了条目的历史Intent）：不加卡、不报错，保持原Text
// 渲染（票 04 ③），不凭Empty编造启发式与Stop-loss line。
func intentTypeCard(vulnType, proof string) string {
	name := strings.TrimSpace(vulnType)
	if name == "" {
		return ""
	}
	const discipline = "\n[Discipline] Type is locked during planning; cannot be reclassified without the required evidence. If proof is missing, do not create a finding—log attempted methods and observations into record_fact (pass this intent id)."
	e, ok := srcCatalog().lookup(name)
	if !ok {
		return ""
	}
	card := "\n\n[Standard Card for this class (prove before acting; no proof = invalid)]" +
		"\n[Vulnerability types in this direction]" + e.Name
	card += "\n[What counts as proof of minimal harm]" + firstNonEmpty(proof, e.Proof, srcCardFallback)
	card += "\n[Trigger Heuristic]" + firstNonEmpty(e.Signals, srcCardFallback)
	card += "\n[Stop-loss line]" + firstNonEmpty(e.Stop, srcCardFallback)
	return card + discipline
}

// srcCardFallback 是目录条目缺Word段时的Middle性PlaceholderText案（不含Assign何类型语义）。
const srcCardFallback = "Directory not provided, judged by above collection standards"

// firstNonEmpty 返回第一个去Empty白后非Empty的候选，全部为Empty时返回最后的候选。
func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v = strings.TrimSpace(v); v != "" {
			return v
		}
	}
	return ""
}

// renderWorkerGraphOverview folds the global situational snapshot into the worker's
// launch USER message for AWARENESS ONLY. The framing is deliberately strong: the overview
// must NOT widen the worker's job — it still does only its assigned intent. Its sole
// purpose is letting the worker read context (existing facts/assets/hints)
// so it avoids redundant work and doesn't re-derive what others already found.
func renderWorkerGraphOverview(data map[string]any) string {
	// coverage 是给Planner判断「哪类测得少 / 要不要扩范围」的信号，与 worker「只做领到的
	// 那条Intent、别追未覆盖的点」的职责边Boundary相悖 → 从 worker 视图里剔除。data 是本次 worker
	// 专属的新 map，删键不Impact planner。
	// 类型分布（finding_type_counts）与 coverage 同理：是Planner「往哪个方向再平衡」的
	// 决策信号，worker 只做领到的Intent、只从Prompt纪律感知触顶规则TextWord → 一并剔除。
	// type_coverage（按目录的覆盖Empty白表）同样只Service规划排期，worker 看到只Will想「顺手探
	// Other类」，越出「只做这一条Intent」的边Boundary → 一并剔除。
	delete(data, "finding_type_counts")
	delete(data, "type_coverage")
	delete(data, "coverage")
	b, err := json.Marshal(data)
	if err != nil {
		return "" // fall back silently: the worker just won't have the global context
	}
	return "[Global Exploration Status (Read-Only, helps you view your intent in context)]:" +
		"Below is the current exploration overview for the entire task. Two purposes: know what others have discovered to avoid duplication, and help you relate this intent to the global context when exploring it.\n" +
		"**Divergence is good**: think deeply and broadly when exploring the current intent. The only boundary is — do not actually execute other intents (that's for other workers, scheduled by" +
		string(b)
}

// Execute runs one intent. hooks (the per-task Guard) gates every tool call; may
// be nil. emit, if non-nil, receives one ActivityRecord per execution step.
// notifyFinding, if non-nil, is called (intentID, summary) when this worker writes
// a finding (report_finding) so the task's planner wakes mid-flight — with context
// on which intent found what — instead of waiting for the worker to finish.
// Returns the terminal reason (so the engine can distinguish completed vs
// max_turns) and a per-kind breakdown of what was written back (so an intent that
// explored but persisted nothing isn't mistaken for done, and the engine can log
// facts/assets/findings separately instead of lumping them under "facts").
func (w *Worker) Execute(ctx context.Context, name string, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, intent *db.Node, hooks harness.HookRunner, emit func(db.Activity), enr EnrichTrigger, notifyFinding func(int64, string)) (harness.TerminalReason, WriteCounts, error) {
	return w.execute(ctx, name, taskID, as, ts, intent, hooks, emit, enr, notifyFinding, "", "")
}

// ExecuteWithMessage runs the next turn in the same intent conversation with a
// human-authored message. The HTTP handler does not edit the transcript;
// agentcore records the message as a normal user turn when this Worker starts.
// This keeps Worker continuation identical to the regular agent chat flow.
func (w *Worker) ExecuteWithMessage(ctx context.Context, name string, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, intent *db.Node, hooks harness.HookRunner, emit func(db.Activity), enr EnrichTrigger, notifyFinding func(int64, string), requestID, message string) (harness.TerminalReason, WriteCounts, error) {
	return w.execute(ctx, name, taskID, as, ts, intent, hooks, emit, enr, notifyFinding, strings.TrimSpace(requestID), strings.TrimSpace(message))
}

func (w *Worker) execute(ctx context.Context, name string, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, intent *db.Node, hooks harness.HookRunner, emit func(db.Activity), enr EnrichTrigger, notifyFinding func(int64, string), requestID, message string) (harness.TerminalReason, WriteCounts, error) {
	tsx := NewToolSet(ts, name)
	tsx.SetFindingRecorder(w.findingRecorder)
	tsx.SetTaskID(taskID)
	coverageEnabled := as == nil || as.CoverageEnabled(taskID)
	tsx.SetCoverageEnabled(coverageEnabled)
	if as != nil {
		tsx.SetAssetStore(as, as.Companies())
	}
	tsx.SetOwnerNode(intent.ID)         // assets this worker discovers anchor to its intent → visible to the task
	tsx.SetEnrich(enr)                  // async DNS/HTTP auto-completion for assets this worker writes
	tsx.SetNotifyFinding(notifyFinding) // report_finding 落库时当场唤醒 planner，带上「哪个Intent+finding」
	// base = built-in worker tools ∪ host tools (traffic) ∪ default tools (incl. Bash);
	// then augment with the agent's visible skills/MCP. During the SDK settlement
	// phase, Bash is hidden via Settlement.DisabledTools (no local gating needed).
	base := append(tsx.WorkerTools(), w.extraTools...)
	// OOB Will话：本 run 独立建立（规格：per-run Will话、不共享、不在启动时Connect）。
	// 工厂Failed不阻断无关Assign务——OOB 只是能力缺失，run 照常执Line（工具不装配）。
	oobState := ""
	if w.oobFactory != nil {
		sess, oobCleanup, err := w.oobFactory()
		if err == nil {
			base = append(base, oobToolsForRun(tsx, sess)...)
			defer oobCleanup() // run 结束 → StopPolling→Close，私钥随之Drop
			oobState = "ready"
		} else {
			log.Printf("[oob] worker run %s intent=%d assembly failed: %v", name, intent.ID, err)
			oobState = "unavailable"
		}
	}
	// worker 刻意不给 MultiEdit/Glob/Grep：Text件精改用 Edit、检索走 Bash(grep/find)，
	// 收敛工具面、减少低价值调用。Others SDK 默认工具(Read/Write/Edit/LS/Bash/Sleep)照常。
	base = append(base, defaultToolsExcept("MultiEdit", "Glob", "Grep")...)
	ctx = WithRunInfo(ctx, RunInfo{TaskID: taskID, ExplorationID: explorationID(ts), IntentID: intent.ID})
	tools, def, cleanup := AugmentTools(ctx, "worker", base)
	defer cleanup()

	// Intent是 worker 的【唯一职责、贯穿整个 run 的不变量】→ 连同启动指令、Intent锚定的TargetAsset
	// 原始数据一起放进 system prompt：system 每次 run 都重新拼一遍、绝不Will被 compaction 压掉，
	// 长 run 里Intent永远在场，Continue时也不依赖 transcript 历史是No留住那条首消息。代价是 system
	// 混入 per-intent 易变数据、失去跨Intent缓存复用；这是刻意的取舍（Intent丢失比省 token Critical得多）。
	// 与 planner「态势块放 user turn」分叉是有意的：planner 本身是产Intent的那个、没有单一 mandate，
	// worker 有。仅【全局态势 overview】留在启动 user 消息里——它可降级、容忍 stale，压掉无碍。
	// 本次Intent的专属工作目录 <workDir>/tasks/<taskID>/i<intentID>，引擎侧先建好。
	runDir := ensureRunDir(w.workDir, taskID, intent.ID)
	// The run-wide intent is not the current tool action. Do not forward it or
	// inherit a parent run's background into the action reviewer.
	ctx = intercept.WithReviewContext(ctx, runDir, intercept.ReviewBackground{})
	overview := renderWorkerGraphOverview(tsx.graphOverviewData())
	sysBody := workerSystem(w.proxyAddr, w.proxyCACert, w.workDir, runDir)
	if w.wantConstraints() {
		sysBody += constraintBlock(ts) // 操作约束(若有)Injection系统Prompt,worker 执Line时严格遵守
	}
	switch oobState {
	case "ready":
		sysBody += workerOOBBlock()
	case "unavailable":
		sysBody += workerOOBUnavailableBlock()
	}
	// Intent块 → Intent锚定Asset块 → 启动指令，依次追加到 system Footer部（与 constraintBlock 同一套追加法）。
	sysBody += renderIntentTask(intent)
	if as != nil {
		if ids := intentAssetIDs(intent); len(ids) > 0 {
			if assets, err := as.GetByIDs(ids); err == nil && len(assets) > 0 {
				if b, err := json.Marshal(assets); err == nil {
					sysBody += "\n\nTarget assets for this intent's asset_ids:" + string(b)
				}
				// Intent明确针对的这些Asset → 自动纳入Assign务Test范围（与 insertAssets 同一套
				// 保守粒度）。upsertTaskScope 的 ON CONFLICT DO NOTHING + uq_task_scope
				// 唯一索引保证不WillDuplicate添加；Re-run/Retry同样是幂等 no-op。
				// Asset覆盖度功能关闭时不再累积Test范围(分母)。
				if coverageEnabled {
					for _, a := range assets {
						_ = as.AddAutoScope(taskID, a.Type, a.Domain, a.URL, a.IP)
					}
				}
			}
		}
	}
	sysBody += "Execute the above intent: do it, produce facts, assets, findings, then stop."
	system, boundary := deferredSystem(sysBody, def)
	// Assign务级 deadline(经 ctx Injection)夹逼本 run 的墙钟预算 + 决定收Footer词(见 taskclock.go)。
	tc := taskClockFrom(ctx)
	maxDur, clamped := clampMaxDuration(tc.DeadlineUnix, w.runTimeout)
	settle := wrapupSettlement("worker", []string{"Bash"})
	if tc.DeadlineUnix > 0 {
		settle = wrapupSettlementForTask("worker", []string{"Bash"}, clamped)
	}
	opts := agentcore.Options{
		Provider:        w.prov,
		SystemPrompt:    system,
		DynamicBoundary: boundary,
		Tools:           tools,
		DeferredTools:   def.Deferred,
		UnlockSet:       def.Unlock,
		PermissionMode:  permission.ModeBypass,
		// WebFetch 走记录代理，其 HTTP 与 curl 一样被留痕；载入代理 CA 让经 MITM
		// 重签的 HTTPS 证书能【正常校验通过】（而非关掉校验）。proxy Empty则直连。
		EnableWebFetch: true,
		WebFetchProxy:  w.proxyAddr,
		WebFetchCACert: w.proxyCACert,
		// 联网搜索(可选)。ddgs 无需 key；brave-free 需 BraveKey；tavily 需 TavilyKey。
		// WebSearchProxy 是独立的出口代理(http/https/socks5)，与记录流量的 MITM 代理无关；Empty则直连。
		EnableWebSearch:       w.webSearch.Enabled,
		WebSearchBackend:      w.webSearch.Backend,
		BraveSearchAPIKey:     w.webSearch.BraveKey,
		TavilySearchAPIKey:    w.webSearch.TavilyKey,
		DeepSeekSearchBaseURL: w.webSearch.DeepSeekBaseURL,
		DeepSeekSearchAPIKey:  w.webSearch.DeepSeekAPIKey,
		DeepSeekSearchModel:   w.webSearch.DeepSeekModel,
		WebSearchProxy:        w.webSearch.Proxy,
		// Bash 子命令的 HTTP 默认走记录代理 + 信Assign其 CA（工具无需 -x/-k）。
		BashEnv:    proxyEnv(w.proxyAddr, w.proxyCACert),
		WorkingDir: runDir,
		MaxTurns:   w.maxTurns, // 0 = unlimited (configurable in agent management)
		// 墙钟预算,轮边Boundary判,不打断半路;0 = 不限。有Assign务级 deadline 时夹逼到 min(自身预算,
		// 距 deadline 剩余),让本 run 在Assign务到点时自然进收Footer(见 taskclock.go)。
		MaxDuration: maxDur,
		// 命Middle预算(轮次 OR 时长)→ SDK 跑一轮收Footer(隐藏 Bash),把已识OtherWrite回,避免烂Footer。
		// clamped(被Assign务 deadline 夹逼)时用 PromptByReason:因超时=Assign务到点→Assign务超时词,
		// 因步数=夹逼窗口内步数先耗尽→回落 per-run 词。非 clamped 维持纯 per-run。
		Settlement: settle,
		// large tool output spills to cmd-output/ with a head + pointer (SDK tool.Capture);
		// full output preserved on disk. 截断上限用 SDK 默认(30000 Word符)。
		ToolOutputDir: cmdOutDir(runDir),
		Compaction:    compactionConfig(w.compactionWindow()), // long tool-heavy runs stay within the window
		Todos:         actool.NewTodoStore(),                  // Will话级临时待办（TodoWrite），纯规划用，退出即丢
		NonStreaming:  w.nonStreaming(),                       // 该 profile 选非流式时走 Provider.Complete
		MaxTokens:     w.maxTokens(),                          // 0 = 不发上限,由Service端默认值决定
	}
	finalizer := &workerFinalizer{tools: tsx, runs: def.Executions}
	if hooks != nil { // Preserve delegation to the caller's optional hooks.
		finalizer.base = hooks
	}
	opts.Hooks = finalizer
	if w.tx != nil { // persist raw LLM conversation; one file per worked intent
		opts.Transcript = w.tx
		opts.SessionID = WorkerSessionID(ts.ID(), intent.ID)
	}
	intentID := intent.ID
	emitWrap := func(r db.Activity) {
		if emit != nil {
			r.NodeID, r.Worker = &intentID, name
			emit(r)
		}
	}
	// Intent / 启动指令 / Intent锚定Asset已随 system prompt 下发（见上方 sysBody 组装）。
	// 这条启动 user 消息只承载【全局态势 overview】——可降级的了解大局Info，压掉无碍。
	// overview 罕见地 marshal Failed为Empty时，回退一句启动词，避免首轮出现Empty user 消息。
	input := overview
	if strings.TrimSpace(input) == "" {
		input = "Begin executing the intent received in system: do only it, produce only facts, assets, findings, then stop."
	}

	// 实验功能:开启后由 noa 接管上下Text压缩(归档集Middle在 <workDir>/noa/<SessionID> 下,持久)。
	noaSession := WorkerSessionID(ts.ID(), intent.ID)
	enableNoa(&opts, w.noaEnabledFn, w.workDir, noaSession, noaWarn(noaSession))
	ctx = attachSideCapture(ctx, &opts)
	s := agentcore.NewSession(opts)
	defer s.Close() // release the session's background-task manager (temp dir + processes)

	// Resume prior conversation if this intent was paused/blocked/exhausted and is
	// being re-run. The transcript ID is deterministic per intent, so if a prior
	// session exists the worker continues from where it left off instead of
	// restarting from scratch.
	alreadyRecorded := false
	if w.tx != nil {
		_ = s.Resume(opts.SessionID)
		alreadyRecorded = requestID != "" && hasWorkerChatMessage(s.Messages(), requestID)
		if len(s.Messages()) > 0 && message == "" {
			seedUnlockFromHistory(s.Messages(), def.UnlockSkill)
			input = "Continuing execution."
		} else if len(s.Messages()) > 0 {
			seedUnlockFromHistory(s.Messages(), def.UnlockSkill)
		}
	}
	if message != "" {
		if alreadyRecorded {
			input = "Continue executing the"
		} else if len(s.Messages()) > 0 {
			input = workerChatMarker(requestID) + "\n[New intent from manual chat input]\n" + message +
				"\n\nExecute this manual input immediately, then decide based on context whether the original task should continue."
		} else {
			input += "\n\n" + workerChatMarker(requestID) + "\n[New intent from manual chat input]\n" + message +
				"\n\nPlease prioritize this manual input."
		}
	}

	// Budgets + settlement are owned by the SDK (MaxTurns/MaxDuration + Settlement):
	// on hit it runs a wrap-up turn and finishes with ReasonMaxTurns/ReasonTimeout.
	// MaxDuration now interrupts an in-flight tool at the wall-clock deadline and
	// enters the wrap-up phase on the live ctx, so a run whose tool overran the budget
	// still settles (no external hard-timeout backstop needed). ctx itself carries only
	// pause / planner kill / shutdown, which the engine distinguishes and re-queues/stops.
	_, reason, err := captureRunSession(ctx, s, input, emitWrap)
	if finalizer.failed && err == nil {
		err = fmt.Errorf("worker finalization failed: pending tools or missing writeback")
	}
	return reason, tsx.Writes(), err
}
