package agent

import (
	"os"
	"strings"
	"sync"
)

// SRC Vulnerability收取标准（standards/src-acceptance.md）的运Line时挂载。
//
// 设计决策（与用户确认过）：
//  - 标准以【代码固定Injection段】的形式拼进 guidance（findingWorkflowTools 返回值 →
//    deferredSystem 拼进系统Prompt），而 NOT 改各 agent 的 DB 可编辑模板 —— 这样
//    用户在 UI 里改过的Prompt词不Will被覆盖，质量纪律也永远不Will被编辑掉（Q10-C）。
//  - 标准Body可被仓库外Text件覆盖：SrcAcceptancePath 指向的Text件存在则优先读它，
//    方便按不同 SRC 平台换口径而无需重新编译。
//  - 类型归属、Same-type limit与折叠映射的唯一机器来源是Body末Footer的「Machine-readable directories」
//    （~~~types 围栏块），由 agent/srchunting.go 现读现解析；BodyOthers章节是
//    人类可读说明，不改机器语义。

// srcAcceptanceDefault 内嵌默认标准（与 standards/src-acceptance.md 同步维护）。
// 保留在代码里的Reason:go run / 单测 / 未随包分发 standards 目录的场景下仍然生效。
const srcAcceptanceDefault = `**SRC Vulnerability收取标准（宁缺毋滥——最高优先级纪律）**：
只报告有真实危害、SRC 平台可直接收取的Vulnerability。无把握一律 record_fact 记 inferred 事实，不报 finding。每条 finding 必须有「完整利用步骤 + 实际响应Evidence」；理论可利用（仅 dnslog 回连/仅可爆破/仅报错）、前置条件无法满足的一律不报。
Planner从Text末Type directory选择 collect: yes 的类型建Intent；执Line者按Class standard card取证止损，拿不到Verify物记 fact；上报类型与Intent锚定，省略 vulnclass 时沿用Intent类型，Must not report other types。Name/SummaryMiddle的词语不参与类型判定。

**公开性检查（每条 finding 上报前必过——回答：这是不是"符合业务预期的产品设计"？）**：
以未登录/无凭据Will话判定，Assign一命Middle即设计如此，作废记 fact：
1. Content公开性：数据本来就无鉴权公开可达且无叠加攻击面（用户名/邮箱/公开 UUID/robots.txt/Version banner/报错串 = 公开Info，不构成Vulnerability）。
2. Intent公开性：Line为见于官方Text档/正常业务流程，或入口本就面向公众（公开主页/分享页/排Line榜/公开 API）。判定看危害是No为 0，不是"看起来奇怪"。
密钥例外：真实密钥/凭据泄露不受公开性豁免（公开性只豁免无危害Info，不豁免可利用凭据）。
完成判据：找到未登录可见的正常前端入口拿到同样数据 → 作废；找不到入口且同域基线Interface确实Reject匿名 → 通过。

**明确No charge类型（默认禁止挖掘/上报；机器侧只读Text末Type directory，collect: no 规划拒建、上报拒收并引导 record_fact；Upgrade后由Planner按实际危害另选可收类型建Intent，worker 不临时改报类型）**：
1. Self-XSS、无敏感操作的反射 XSS——Upgrade条件：反射点位于鉴权/支付/个人资料等敏感页面上下Text
2. Low CSRF（改资料类）——Upgrade条件：可触达改绑手机/邮箱、资金、管理等敏感操作
3. JSONP 劫持、CRLF 无利用面——Upgrade条件：能实际带出敏感数据/完成可演示危害
4. Info泄露（报错/目录列表/.git/备份）无进一步利用——Upgrade条件：从泄露Content实际还原出可利用物（Source→Injection点/凭据）
5. 弱口令/默认口令——Upgrade条件：高权账户或可横向Impact
6. 理论 IDOR 无数据Verify——Upgrade条件：展示了他人真实数据记录
7. UnauthorizedInterface但返回无敏感数据——Upgrade条件：返回Word段含手机号/订单/Identity等业务敏感数据，且非公开页面数据源（过公开性检查）
8. Port/指纹/Version披露——一票No决，无Upgrade条件
9. Clickjacking、iframe 嵌套——一票No决，无Upgrade条件
10. 无回显/无利用链 SSRF——Upgrade条件：拿到内网实际响应Content并可进一步操作
11. 用户名/账号/手机号枚举、存在性与注册Status泄露（响应差异 oracle）——Upgrade条件：从枚举实际走到接管（撞库成功登录他人账号）或批量泄露的用户清单本身即敏感数据
12. SMS bombing/无频控发码（骚扰类）——Upgrade条件：从发码链实际走到Assign意Account takeover或真实资损；仅无频控、匿名可发、可跨号下发均No charge
13. 仅凭Status码/报错/响应差异判定的"Vulnerability"（403→200、500 报错、响应不同）——Upgrade条件：从差异实际还原出数据或完成操作（盲注需时间差+数据Content）；差异本身永远不是危害

**危害最小Verify物（按类型——拿不出Verify物 = 不成立，报了也Will被平台驳回）**：
- SQL/NoSQL/SSTI/XXE Injection：**Note one real datum**（最低共识 = 注出库名 database()；盲注需时间差+库名Content）；仅报错关键词/报错差异不算。
- Privilege/IDOR：**A/B 交叉Verify**（A 的资源 B 的 token 能读/改，B 返回非Empty且等于 owner 视图Content）**+ 公开性检查通过**（该数据在正常前端无未登录可见路径）；只读到自己、B 返回 []/null ≠ 被拦不算。
- 数据泄露：**他人的数据 + ≥3 个敏感Word段 + 非公开/非样例 + 公开性检查通过**；自己Test账号的数据 ≠ Vulnerability。
- SSRF：Service端发出（回调 UA Verify）+ **必须回显内网数据**（云元数据/内网 banner/内网页面）；仅 DNSlog 出网 = 理论可LineNo charge。
- Authentication bypass/接管：**Assign意**用户可绕过，不只Verify自己能登自己号；OAuth/JWT/密码重置要 A/B 双账号Verify。
- RCE/Command execution：真实Command execution实证——能执Line命令本身就是危害。
- Business logic/资金：操作**真实生效**且Impact**他人**业务Status（金额/订单/Status机），自己Test数据不算。
- File upload：webshell 可执Line或Stored XSS 真实触发；只传上去纯存储不解析 = 不成立。
- **不成报清单**：用户名/账号/手机号枚举、SMS bombing、仅Status码/报错差异、CORS、安全Header缺失、Cookie 标志位、单纯密钥/token 泄露（只作High链Evidence不单独成报）。

**Hard Gate（所有Vulnerability必过，缺一不报）**：
1. **先证伪**：假设"这是正常功能"，主动跑No定实验，三类：不存在的值跑同协议排除 catch-all、合法 body 重测排除假阳性、**公开性检查**排除设计如此；Assign何一类证伪掉 = 作废不报。
2. **PoC 可复现**：原始请求块直接粘贴可重放，不需额外上下Text。
3. **危害是链路终局**：数据泄露/Account takeover/资金损失/RCE/内网横向的**终局结果**，不是Middle间信号（枚举出用户名、拿到 token、摸清拓扑、Status码/报错差异都不是终点）。
4. **Service端/权限边Boundary确认**：不是浏览器 JS 假象/调试功能/页面渲染。

**Deduplication（上报前必查）**：同一Asset + 同一根因 + 同一Interface + 同一Impact面 = 同一Vulnerability，Strengthen existing finding，不新Write；先查探索图与已有 findings 再上报。

**Whitelist exclusion（挖掘阶段直接跳过，不是报不报的问题）**：
以下方向一Start就不要投入探索——要么Outside SRC collection scope，要么Middle间信号成报率极低。发现候选点只允许花 1-2 次请求确认能NoUpgrade到链路终局，不能Upgrade立刻放弃并记 fact 转向，不许深挖（这些方向同步登记为Text末目录的 collect: no 条目，规划期拒建、上报期拒收）：
1. 用户名/账号/手机号枚举、注册Status/存在性 oracle：响应差异本身No charge；只有能继续走到撞库接管、Assign意密码重置、或枚举产物本身即敏感数据清单时才投入，且投入点在「下一步利用」，不是「再验证几遍差异」。
2. SMS bombing/无频控发码：骚扰类危害基本No charge；发码Interface只在验证码可预测/可绕过（→认证接管链）或发码进入其他High链（如配合Privilege改绑）时继续，纯「无频控、可跨号、无图形码」到此为止。
3. 仅凭Status码/报错/响应差异判定的"Vulnerability"：403 变 200、500 报错、响应长度/结构不同——都不是Vulnerability，只是信号；基于差异的候选必须先回答「差异背后的危害是什么」，用数据或操作Verify，不能只拿差异本身当Conclusion。
4. 纯扫描器/指纹/Port/Version类产出：记 fact 供后续利用，永不成报。
5. 批量注册/垃圾提交/留言污染类：匿名表单可无限提交是设计如此（公开业务流程），不构成危害。

**Digging direction**：
Probe effort by「**Receivability × Impact × Evidence**」分配：真实入口上的具体Middle间Evidence、可控危险输入或明确组件利用链优先，只有技术栈猜测的路线低优先。Type directory限定可收类型与Verify物，type_coverage 检查触顶，不是必测配额，也不按目录顺序覆盖。声明 vuln_type 与 proof（缺省取目录Verify物）；纯侦察可省略类型。执Line者按Class standard card proof/signals/stop 取证止损，拿不到Verify物记 fact；上报与Intent类型锚定，按Evidence如实定级。
1. **Injection-like**：SQL/NoSQL/ORM Injection、Template injection（SSTI）、表达式Injection（SpEL/OGNL/EL）、XPath/XXE。Trigger heuristic：参数值回显或报错差异、响应时间可操控、返回Content随输入结构变化、模板/表达式/序列化语法被解析。
2. **Command execution and deserialization**：RCE/Command execution/代码执Line、Deserialization利用链（Fastjson/Jackson/pickle/phar/ViewState）、定时Assign务与工作流节点。Trigger heuristic：系统命令拼接、eval 类入口、出现序列化数据特征即优先验证。
3. **SSRF**：所有接受 URL/Domain/IP 的参数（webhook、图片/Text件抓取、导入、代理、回调地址），探测内网 + 协议（file/gopher/dict）。Trigger heuristic：URL 参数触发Service端外连，拿到内网实际响应才算。
4. **Authentication bypass and account takeover**：JWT/session 伪造、密码重置/验证码逻辑缺陷、OAuth 回调缺陷。Trigger heuristic：Assign意用户可绕过才算（OAuth/JWT/密码重置要 A/B 双账号Verify）。
5. **Stored XSS**：Content持久化后在他人生效上下Text触发（个人资料/评论/工单），能打到他人 cookie 或管理员；反射型按明确No charge类型 #1 处理（敏感页面上下Text可Upgrade）。Trigger heuristic：输入入库后出现在他人可见页面且未编码。
6. **File upload getshell**：解析Vulnerability、双后缀、竞态、.htaccess。Trigger heuristic：webshell 可执Line才算，纯存储不解析不成立。
7. **Business logic**：支付金额/数量篡改、负数与并发竞态（余额/积分/优惠券）、订单与Status机篡改、Privilege操作他人资源。Trigger heuristic：操作真实生效且Impact他人业务Status，自己Test数据不算。

Access differences and real impact：不主动规划仅Verify普通访问差异的验证Intent；普通Privilege/Unauthorized线索主要作为技术链入口。批量敏感数据、Core account takeover等真实High害仍可验证上报，保留 A/B 交叉Verify、公开性检查与既有Evidence/定级标准，同类触顶后停止新增投入。

**Same-type limit（默认 3，Text末Machine-readable directories维护）**：单Assign务内同一规范类型的有效产出（pending + confirmed）达到上限即触顶——继续上报Will被拒收并引导Strengthen existing finding 或改记 fact；已隔离/False positive/Duplicate的产出不占名额。触顶是引导信号不是质量No决，Planner应把Intent分散到未触顶方向。

**Alias folding（vulnclass Write法归一）**：Assign意Write法先做机械归一（大小Write/Empty白/连Word符），再查Text末目录折叠到规范名；规划期仅接受目录Middle collect: yes 的类型，目录外类型先补目录再建Vulnerability验证Intent。上报期没有类型化Intent锚定时，目录外新Write法仍Standalone bucket、照常计数并允许上报；有锚定时须与Intent类型一致。

**Classification discipline**：定级锚 SRC 平台体系（Critical/高/Middle/低），不Write CVSS 分数；无 exploit 评分封顶【Middle】。critical=RCE/拖库/直接获取大量真实用户数据/Core account takeover；high=Stored XSS/Privilege批量数据访问/支付逻辑Vulnerability；medium=单用户Privilege/反射 XSS（Upgrade后）/多条件串联泄露；low=前三类都不适用但确有真实危害。拿不准降级不Upgrade，实在拿不准记 fact 交人工判断。

**Re-test discipline**：复测Conclusion reproduced 才算有效佐证；连续 2 次复测无法复现 → 标记 false_positive。traffic_refs Middle已含完整利用响应（proof 角色）的，视为已具备完整利用Evidence。报告必须附验证Evidence（原始请求/响应原Text，经 traffic 绑定）——平台对 AI 生成且无验证Evidence的报告直接驳回。

**技术利用路线的续探与止损**：
- 路线Identity：按Assign务 + 入口 + 机制族 + 相关组件/参数确定。改变Summary、payload、机制拼Write或Intent ID 不重置去重与预算；同一入口下应填入有区分度的组件/参数。
- Status完整：路线应保留入口、机制族、组件/参数、假设、前置条件、已测变体、结果与剩余假设，并可从既有Intent和事实Resume。
- 有Boundary续探：同入口同机制族默认最多Create 6 次执LineIntent（Continue也计数），运Line配置可调整；上限不是Target。危害已证实（impact）、路线级有效阴性（negative）、前置条件可靠证伪（prerequisite_disproved）或关键变体耗尽（variants_exhausted）时立即停止。
- Info增量：同路线后续Intent必须带来此前未用于该路线的新 fact/finding，或新的 tested 变体。仅更换 summary、next_step、payload、outcome 措辞不算增量；自由Text本不能绕过计数。
- 无Info换向：连续 3 个规划轮次同路线没有新增机制、入口、组件/Version、交互、关键响应或 tested 变体时换方向；出现新Info则重置计数。
- 优先级：全局Assign务预算、worker 超时、Assign务取消、人工停止与既有类型上限优先于路线续探。触顶、有效阴性或预算耗尽时，不得以“类型尚未覆盖”等理由提权重派；调整优先级须记录理由。
- Status区分：progress（路线进展）、negative（有效阴性）、blocked（技术受阻）、no_interaction（健康窗口暂无交互）、service_unavailable（OOB Service不可用）、observation_incomplete（观察窗口未完成）、insufficient_impact（有交互但危害不足）与 impact/prerequisite_disproved/variants_exhausted 必须保持不同Status，不得统一折叠为Failed。
- OOB 解释：暂无交互或 OOB Service故障不VerifyTarget无Vulnerability，不计作路线新Info，也不自动触发整个 worker Retry；回调只是Middle间Evidence，仍需继续取证到实际危害。

**Machine-readable directories（类型归属与上限的唯一机器来源）**：
本块是 Go 侧（规划选型、标准卡、上报类型归属、Same-type limit、类型覆盖态势与Alias folding）读取的唯一机器来源，Hotfix后下一次读取即生效，No recompile or restart needed；已存Intent的显式 proof 保留。Body的明确No charge类型、Whitelist exclusion、Digging direction只做人类可读说明，若与目录冲突以目录为准。Line格式：cap: <数Word> 全局Same-type limit（缺省 3）；type: <规范名> 开启一条类型，collect: yes 可收（受Same-type limit约束）/ collect: no 明确No charge（规划拒建、上报拒收）；aliases: <别名…> Empty格分隔的单 token 别名（折叠时抹掉Empty白/大小Write/连Word符，每个别名内部不要带Empty格）；proof: 危害最小Verify物；signals: Trigger heuristic；stop: Stop-loss line（collect: no 条目的拒收Text案来源）。

~~~types
cap: 3
type: Injection-like
collect: yes
aliases: sqlInjection sqli sql_injection nosqlInjection nosql_injection ssti Template injection xxe xpathInjection 表达式Injection ormInjection
proof: Note one real datum（最低共识 = 注出库名 database()；盲注需时间差 + 库名Content）；仅报错关键词不算
signals: 参数值回显或报错差异、响应时间可操控、返回Content随输入结构变化、模板/表达式/序列化语法被解析
stop: 拿不出真实数据Verify物即不成立，改记 fact

type: Command execution and deserialization
collect: yes
aliases: rce Command execution 代码执Line 命令Injection command_injection deserialization insecure_deserialization Deserialization fastjson jackson pickle phar viewstate
proof: 真实Command execution实证（能执Line命令本身就是危害）
signals: 系统命令拼接、eval 类入口、出现序列化数据特征即优先验证
stop: 只有序列化特征无执Line实证不成立，改记 fact

type: SSRF
collect: yes
aliases: ssrf Service端请求伪造 server_side_request_forgery
proof: Service端发出 + 回显内网数据（云元数据/内网 banner/内网页面）；仅 DNSlog = 理论可LineNo charge
signals: URL 参数触发Service端外连，拿到内网实际响应才算
stop: 仅 DNSlog 出网无回显不成立，改记 fact

type: Authentication bypass and account takeover
collect: yes
aliases: auth_bypass Authentication bypass authentication_bypass Account takeover account_takeover login_bypass jwt伪造 session伪造 密码重置 验证码绕过
proof: Assign意用户可绕过；OAuth/JWT/密码重置要 A/B 双账号Verify
signals: Assign意用户可绕过才算（OAuth/JWT/密码重置要 A/B 双账号Verify）
stop: 只能登自己号不算绕过，改记 fact

type: Stored XSS
collect: yes
aliases: stored_xss 存储xss 存储型xss xss_stored
proof: webshell 可执Line或Stored XSS 真实触发；纯存储不解析不成立
signals: 输入入库后出现在他人可见页面且未编码
stop: 仅自触发不危害他人不成立，改记 fact

type: File upload getshell
collect: yes
aliases: file_upload File upload upload_getshell webshell getshell Assign意File upload 解析Vulnerability
proof: webshell 可执Line或Stored XSS 真实触发；纯存储不解析不成立
signals: webshell 可执Line才算，纯存储不解析不成立
stop: 纯存储不解析不成立，改记 fact

type: Business logic
collect: yes
aliases: business_logic Business logic 逻辑Vulnerability 支付逻辑 竞态 条件竞争 支付绕过 金额篡改 负数下单
proof: 操作真实生效且Impact他人业务Status；自己Test数据不算
signals: 操作真实生效且Impact他人业务Status，自己Test数据不算
stop: 只Impact自己Test数据不成立，改记 fact

type: Privilege
collect: yes
aliases: idor Privilege Horizontal privilege escalation Vertical privilege escalation unauth Unauthorized unauthorized broken_access_control
proof: A/B 交叉Verify（A 的资源 B 的 token 能读/改，B 返回非Empty且等于 owner 视图Content）+ 公开性检查通过
signals: 只读到自己不算；B 返回Empty且等于 owner 视图Content才算
stop: 只读到自己或过不了公开性检查不成立，改记 fact

type: Reflected XSS 与 Self-XSS
collect: no
aliases: 反射xss 反射型xss reflected_xss reflect_xss xss_reflected self_xss selfxss self型xss
proof: 反射点位于鉴权/支付/个人资料等敏感页面上下Text（Upgrade条件）
signals: 反射点在敏感页面上下Text才可Upgrade为Stored XSS 或敏感反射
stop: 无敏感操作的反射 XSS 与 Self-XSS 不成报，改记 fact；敏感上下Text请改报Stored XSS

type: Low CSRF
collect: no
aliases: csrf 跨站请求伪造
proof: CSRF 可触达敏感操作（改绑手机/邮箱、资金操作、管理操作）
signals: 可触达改绑/资金/管理等敏感操作才算
stop: 改资料类Low CSRF 不成报，改记 fact；触达敏感操作请改报对应Privilege/Account takeover

type: JSONP 劫持与 CRLF 无利用面
collect: no
aliases: jsonp jsonp劫持 crlf header_injection
proof: 能实际带出敏感数据 / 完成可演示的危害
signals: 能带出敏感数据或完成可演示危害才算
stop: 无利用面的 JSONP/CRLF 不成报，改记 fact；能带出数据请改报数据泄露

type: Info泄露无进一步利用
collect: no
aliases: 目录列表 目录浏览 git泄露 git目录 备份Text件泄露 备份泄露 phpinfo Source泄露 源代码泄露 堆栈泄露 调试Info泄露 swagger泄露 InterfaceText档泄露 directory_listing git_exposure source_leak stack_trace debug_info
proof: 从泄露Content实际还原出可利用物（如Source→拿到Injection点/凭据）
signals: 从泄露Content实际还原出可利用物才算
stop: 报错/目录列表/.git/phpinfo 本身不是危害，改记 fact；还原出利用物请改报对应可收类型

type: 弱口令与默认口令
collect: no
aliases: 弱口令 默认口令 weak_password default_credential default_password weak_credential
proof: 登录的是高权账户或可横向Impact
signals: 高权账户或可横向Impact才算
stop: 弱口令/默认口令不成报，改记 fact；高权登录请改报Account takeover

type: Port指纹Version披露
collect: no
aliases: Port扫描 Version披露 指纹识别 指纹泄露 port_scan port_disclosure version_disclosure fingerprint
proof: 无（一票No决）
signals: 无
stop: Port/指纹/Version披露本身不是危害，改记 fact 供后续利用，永不成报

type: Clickjacking与 iframe 嵌套
collect: no
aliases: Clickjacking iframe嵌套 clickjacking iframe_clickjacking ui_redressing
proof: 无（一票No决）
signals: 无
stop: Clickjacking/iframe 嵌套不成报，改记 fact

type: 用户账号手机号枚举
collect: no
aliases: 用户名枚举 账号枚举 账号存在性 手机号枚举 手机号存在性 username_enumeration user_enumeration phone_enumeration mobile_enumeration
proof: 从枚举实际走到接管（撞库成功登录他人账号）或批量泄露的用户清单本身即敏感数据
signals: 从枚举走到接管或枚举产物本身即敏感清单才算
stop: 响应差异枚举本身不是危害，改记 fact；走到接管请改报Account takeover

type: SMS bombing and unthrottled code issuance
collect: no
aliases: SMS bombing 骚扰短信 短信骚扰 轰炸短信 无限发短信 sms_bombing sms_bomb sms_flood sms_flooding
proof: 从发码链实际走到Assign意Account takeover或真实资损
signals: 发码链走到接管或资损才算
stop: 仅无频控/匿名可发/可跨号下发均不成报，改记 fact；走到接管请改报Account takeover

type: 仅凭Status码报错响应差异
collect: no
aliases: 仅凭Status码 仅Status码 仅凭响应差异 仅响应差异 仅凭报错差异 Status码差异即Vulnerability 报错差异即Vulnerability
proof: 从差异实际还原出数据或完成操作（盲注需时间差 + 数据Content）
signals: 从差异还原出数据或操作才算
stop: 差异本身永远不是危害，改记 fact；还原出数据/操作请改报对应可收类型

type: 无回显 SSRF
collect: no
aliases: 无回显ssrf ssrf无回显 仅dnslog dnslog出网 ssrf仅出网 blind_ssrf
proof: 拿到内网实际响应Content并可进一步操作
signals: 拿到内网实际响应才算
stop: 仅 DNSlog 出网无回显不成报，改记 fact；拿到回显请改报 SSRF

type: 理论 IDOR 无数据Verify
collect: no
aliases: 理论idor 理论Privilege 可能存在Privilege 疑似Privilege 推测Privilege theoretical_idor
proof: 展示了他人真实数据记录
signals: 展示他人真实数据记录才算
stop: 仅理论/疑似Privilege不成报，改记 fact；展示他人数据请改报Privilege

type: UnauthorizedInterface无敏感数据
collect: no
aliases: 可能存在Unauthorized 疑似Unauthorized
proof: 返回Word段含手机号/订单/Identity等业务敏感数据，且该Interface非公开页面数据源（过公开性检查）
signals: 返回敏感数据且过公开性检查才算
stop: Unauthorized但无敏感数据不成报，改记 fact；返回敏感数据请改报Privilege

type: 批量注册与垃圾提交
collect: no
aliases: 批量注册 垃圾提交 留言污染 批量提交
proof: 无（公开业务流程，设计如此）
signals: 无
stop: 匿名表单可无限提交是设计如此，不构成危害，改记 fact
~~~`

var (
	srcAcceptanceMu   sync.RWMutex
	srcAcceptancePath string // Test可覆盖；生产由 server 设置为 <repo>/standards/src-acceptance.md
)

// SrcAcceptancePath sets the on-disk override for the SRC acceptance standard.
// An empty/unset path or an unreadable file falls back to the in-code default.
func SrcAcceptancePath(p string) {
	srcAcceptanceMu.Lock()
	defer srcAcceptanceMu.Unlock()
	srcAcceptancePath = p
}

// srcAcceptance returns the current standard text. Read-through cache would be
// premature: this runs once per agent assembly (not per tool call), and a fresh
// read each time means editing the file takes effect on the next run.
func srcAcceptance() string {
	srcAcceptanceMu.RLock()
	p := srcAcceptancePath
	srcAcceptanceMu.RUnlock()
	if p == "" {
		return srcAcceptanceDefault
	}
	if b, err := os.ReadFile(p); err == nil {
		if s := strings.TrimSpace(string(b)); s != "" {
			return s
		}
	}
	return srcAcceptanceDefault
}

// srcHighRiskHunting 是MiddleHigh挖掘的Line为纪律（常驻Injection，与收取标准同Text件——同为
// 「产出什么Vulnerability」的纪律）。类型优先级清单【不在这里】：它活在上方收取标准的
// 「Type directory」（热载、免重编译可调），本常量只保留类型Middle性的纪律层——单一事实源，
// 代码零Vulnerability TypeWord符串（ADR-0004）。
const srcHighRiskHunting = `Steer (translate human intent into system actions):`

// findingGuidanceWithStandards wraps the workflow guidance with the SRC
// acceptance standard. Only agents that can actually produce findings
// (report_finding) get the full discipline; read-only roles are untouched.
func findingGuidanceWithStandards(guidance string) string {
	return guidance + "\n\n" + srcAcceptance() + srcHighRiskHunting
}
