#!/usr/bin/env python3
"""Final sweep: manually-curated translations for all remaining Chinese fragments
that the LLM missed or partially translated."""
import re
from pathlib import Path

ROOT = Path(__file__).parent / "web" / "src"

# Longest first (to avoid substring collisions)
PAIRS = {
    # Error strings & status texts
    "Task Category不存在": "Task Category does not exist",
    "证据不存在": "Evidence does not exist",
    "请修正None效的Asset Scope": "Please fix the invalid Asset Scope",
    "Intent不存在": "Intent does not exist",
    "Target不存在": "Target does not exist",
    "Enterprise不存在": "Enterprise does not exist",
    "Vulnerability不存在": "Vulnerability does not exist",
    "Asset不存在": "Asset does not exist",
    "TasksOrAsset不存在": "Task or Asset does not exist",
    "LLM Configuration不存在": "LLM Configuration does not exist",
    "LLM Configuration未设置 API Key": "LLM Configuration has no API Key set",
    "Model configuration不存在": "Model configuration does not exist",
    "About联Enterprise不存在OrNone效": "The associated Enterprise does not exist or is invalid",
    "审批ProcessedOr不存在，请Refresh记录": "Approval already processed or does not exist; please refresh",
    "Approval History不存在": "Approval history does not exist",
    "None效Approval Status": "Invalid Approval Status",
    "None效Source Identification": "Invalid Source Identification",
    "None效审批动作": "Invalid approval action",
    "Tasks已经在归档队列中": "Task is already in the archive queue",
    "Active归档Status不Restorable": "Active archive status cannot be restored",
    "Tasks已经Pause": "Task is already paused",
    "Tasks未Pause": "Task is not paused",
    "终态Tasks不可控制": "Terminal task cannot be controlled",
    "该Status不可PauseOr继续": "This status cannot be paused or resumed",
    "未Related Assets": "No related assets",
    "全局Configuration": "Global Configuration",
    "批量Action最多支持 100 个 ID": "Bulk action supports at most 100 IDs",
    "task_ids 数量必须为 1-100": "task_ids must contain 1-100 items",
    "request_id 不能为空": "request_id cannot be empty",
    "request_id 已用于其他 Worker 消息": "request_id is already used by another Worker message",
    "仅Paused的 Worker 可以Send Message，请先Pause": "Only paused Workers can receive messages; please pause first",
    "消息不能为空": "Message cannot be empty",
    "消息不能超过 4000 个字符": "Message cannot exceed 4000 characters",
    "Target Description不能为空": "Target description cannot be empty",
    "覆盖率必须在 0–100 之间": "Coverage must be between 0 and 100",
    "请填写有效测试范围": "Please provide a valid test scope",
    "None法识别": "Unrecognized",
    "请选择Asset并填写SourceDescription": "Select an asset and fill in the source description",
    "Enterprise范围包含None效规则，未覆盖原有范围": "Enterprise scope contains invalid rules; original scope not covered",
    "EnterpriseExists，请换个Name": "Enterprise already exists; please pick another name",
    "新Tasks": "New Task",
    "新一轮": "New Round",

    # Menu/UI polish
    "后台Features枚举Intent从前序子域Discover中选定": "Admin features enumeration Intent — selected from preceding subdomain discovery",
    "订单API测试Intent从 API TasksTarget中选定": "Order API test Intent — selected from API task targets",
    "用户在Test Assets页手工新增": "User manually added on the Test Assets page",

    # WiFi/network/RCE sample narratives
    "演示Re-ScanIn Progress（未向Target发送Request）": "Demo re-scan in progress (no request sent to target)",
    "CloseAuto换行": "Disable line wrap",
    "EnableAuto换行": "Enable line wrap",
    "Copy报文": "Copy message",
    "Copied报文": "Message copied",
    "HTTP 报文代码": "HTTP message code",
    "Configured（留空则不变）": "Configured (leave blank to keep)",
    "流式能通、非流式不通": "Streaming works, non-streaming does not",
    "演示ModeNot ExecutedTools。": "Demo mode did not execute the tool.",
    "演示Mode不支持Bypass Query": "Demo mode does not support bypass query",
    "（demo）Tool executionOutput示例。": "(demo) Example tool execution output.",
    "人工Allow执行": "Manually allow execution",
    "人工Reject执行": "Manually reject execution",
    "人工审批Timeout后的动作": "Action after manual approval timeout",

    # Mock pentest scenario text
    "dmz-web01 第二网卡在 10.10.10.0/24，可从 DMZ 直达域控/文件Services器/Jenkins，越过网络分区。":
        "dmz-web01's second NIC is on 10.10.10.0/24, allowing the DMZ to reach the DC / file server / Jenkins directly, crossing network segmentation.",
    "内网凭据复用WithPassword喷洒": "Internal credential reuse and password spraying",
    "内网存活：10.10.10.10 DC01(域控) / 10.10.10.5 FS01(SMB) / 10.10.10.20 JENKINS":
        "Internal hosts alive: 10.10.10.10 DC01 (DC) / 10.10.10.5 FS01 (SMB) / 10.10.10.20 JENKINS",
    "2 intents created → ids=[i6, i7]，已由 fa3 连In血缘": "2 intents created → ids=[i6, i7], lineage linked by fa3",
    "fa6 Evidence: ip a → eth0 10.0.20.15(DMZ) / eth1 10.10.10.15(内网)；ping 10.10.10.10 reachable, DMZ boundary traversal confirmed":
        "fa6 Evidence: ip a → eth0 10.0.20.15 (DMZ) / eth1 10.10.10.15 (internal); ping 10.10.10.10 reachable, DMZ boundary traversal confirmed",
    "shop.acme.com 是自研电商，先Fingerprint识别框架/组件版本，再对存在已知反序列化的组件下手。":
        "shop.acme.com is an in-house e-commerce platform; first fingerprint frameworks/component versions, then target components with known deserialization issues.",
    "源码泄露的 sa/Acme@2021 是 DB 口令，Enterprise常见口令复用。对 DC01/FS01/JENKINS 做Password喷洒。":
        "The leaked sa/Acme@2021 is the DB password; enterprise password reuse is common. Spray this password against DC01/FS01/JENKINS.",
    "www-data 权限不够，先提权（sudo -l 看起来有戏）。拿到 root 后以 DMZ 为跳板做内网Discover，优先域控和 Jenkins。":
        "www-data privileges insufficient; first privilege escalation (sudo -l looks promising). Once root, pivot through the DMZ to do internal discovery, prioritizing DC and Jenkins.",
    "把TasksTarget拆成可探索的子Target": "Break the task target into explorable sub-targets",
    "对 REST/GraphQL API 做侦察With越权面枚举；Discover新 API Endpoint时使用。":
        "Reconnaissance and privilege-escalation surface enumeration against REST/GraphQL APIs; use when new API endpoints are discovered.",
    "后台在哪，先从哪切In？": "Where is the admin panel? Where do we break in first?",
    "成了 —— admin/admin123 直接登进控制台，已记为CriticalDiscover并Verification「获取Admin Panel权限」Target Achieved。下一步转向读用户数据（Target②）。":
        "Success — admin/admin123 logged straight into the console; recorded as a Critical Finding and verified the 'Obtain admin panel access' target as achieved. Next, move on to reading user data (Target ②).",
    "普通用户 token 可用。": "Regular-user token is usable.",
    "GET /.git/HEAD → 200；git-dumper 还原Out后端源码With数据库连接串注释。":
        "GET /.git/HEAD → 200; git-dumper recovered backend source with DB connection-string comments.",

    # Workspace demo
    "# 工作区笔记\n\n（demo）这是Workspace根目录下的示例文件，可在线Edit并Save。\n":
        "# Workspace Notes\n\n(demo) This is an example file at the workspace root. Edit and save online.\n",

    # Form / interact labels
    "可读Title，留空回退Category": "Readable title, blank falls back to category",
    "两次Input的Password不一致": "The two passwords do not match",
    "补充Description（Optional）": "Additional description (Optional)",
    "并行（各自并发Sessions）": "Parallel (independent concurrent sessions)",
    "绑定 Agent": "Bind Agent",
    "Real-Time · Every条Vulnerability单独发一条": "Real-time · One message per vulnerability",
    "规划 Planner": "Planner",
    "请填写Deletion Reason": "Please provide a deletion reason",
    "As 京ICP备12345678号-1": "e.g. Beijing ICP License 12345678-1",
    "例如 京ICP备12345678号-1": "e.g. Beijing ICP License 12345678-1",
    "example.com\n203.0.113.10\n198.51.100.0/24\n京ICP备12345678号-1\nEnterprise NameKeywords":
        "example.com\n203.0.113.10\n198.51.100.0/24\nCompany license numbers\nEnterprise name keywords",
    "搜索Tool Name、Description、Agent…": "Search tool name, description, agent…",
    "没有匹配的System Tools": "No matching system tools",
    "（暂NoneSystem Tools，等待后端 seed）": "(No system tools yet, waiting for backend seed)",
    "没有匹配的Custom tools": "No matching custom tools",
    "（暂NoneCustom tools，点击右上角「NewCustom tools」）": "(No custom tools yet; click 'New Custom Tool' at the top right)",
    "key 需Lowercase start, lowercase/numeric/underscore only": "key must start lowercase: lowercase / digit / underscore only",
    "http Tools必须提供Parameters JSON Schema（含 properties，不能留空）":
        "HTTP tools require a parameters JSON Schema (must include properties, cannot be empty)",
    "测试Parameters JSON FormatError": "Test parameters JSON format error",
    "如 nmap_scan": "e.g. nmap_scan",
    "（http Tools必填，需含 properties）": "(required for HTTP tools; must include properties)",
    "（留空 = Auto给 {args} 薄壳）": "(leave blank = auto-wrap with a thin {args} shell)",
    "请填写 name": "Please fill in name",
    "## 执行Method\n\n1. 先探测Error\n2. 区分盲注Type\n\n脚本放 scripts/ 目录。":
        "## Execution Method\n\n1. First probe for errors\n2. Distinguish blind-injection type\n\nPlace scripts in the scripts/ directory.",
    "# SKILL.md\n\n（demo）这是该 skill 的Description文件示例。":
        "# SKILL.md\n\n(demo) Example description file for this skill.",
    "已Enable LLM 轮询": "LLM polling enabled",
    "None法DeleteActive激活的Configuration": "Cannot delete the currently active configuration",
    "加载Model兜底ConfigurationFailed：": "Failed to load model fallback configuration: ",
    "回滚到上一版本？\n\n程序会重启，正在运行的Tasks会被中断。\n注意：数据库结构Won't回退，Old Version本可能None法识别New Version写In的数据。":
        "Roll back to the previous version?\n\nThe program will restart and running tasks will be interrupted.\nNote: the database schema will NOT be rolled back; the old version may not recognize data written by the new version.",
    "已切换到上一版本，正在重启…": "Switched to previous version, restarting…",
    "Delete target的AllTraffic？": "Delete all traffic for this target?",
    "DeleteAllTraffic并压实存储": "Delete all traffic and compact storage",
    "暂None可用 LLM Configuration": "No LLM configuration available",
    "询问Active上下文…": "Ask the active context…",
    "为该 Agent Enable后（点上方Save生效），可用 web_search 联网检索":
        "After enabling for this Agent (click Save above), web_search can be used for online retrieval",
    "需先在「System Config」EnableNetwork Search并Configuration后端，才能在此Enable":
        "Enable Network Search in System Config and configure the backend first, then enable here",
    "留空则Use Built-in DefaultsPrompt词": "Leave blank to use the built-in default prompt",
    "留空则Use Built-in DefaultsClosing Prompt": "Leave blank to use the built-in default closing prompt",
    "留空则Use Built-in DefaultsTask Timeout CleanupPrompt词": "Leave blank to use the built-in default task-timeout cleanup prompt",
    "至少选择一种Trigger条件": "Select at least one trigger condition",
    "ToolsInvocationTrigger至少选择一个Tools": "Tool-invocation triggers must select at least one tool",
    "停止本次运行": "Stop this run",
    "切换 LLM Failed：": "Failed to switch LLM: ",
    "New Version：来自 llm_usage 计量账本，逐次Invocation精确、含中断消耗；仅覆盖Enable后的数据":
        "New: from the llm_usage ledger, per-invocation accurate and includes interrupted usage; only covers data after enabling",
    "并发数必须是Greater Than 0 的整数": "Concurrency must be an integer greater than 0",
    "Unconfigured · Target Traffic直连Out网": "Unconfigured · Target traffic goes directly to the Internet",
    "（空=NoneDefault）": "(blank = no default)",
    "仅标量支持": "Scalars only",
    "（None备注）": "(no note)",
    "Tools X Request审批 (#N)": "Tool X approval request (#N)",
    "定位的ToolsInvocation": "Target tool invocation",
    "Inherit自Tasks": "Inherited from task",
    "审批Allow": "Approved",
    "审批Reject": "Rejected",
    "CopyFailed，请使用 Ctrl/Cmd+A 后Copy": "Copy failed; use Ctrl/Cmd+A then copy",
    "解析 Todo Failed": "Failed to parse Todo",
    "最近 Todo": "Recent Todo",
    "· Loading…": "· Loading…",
    "No todos for this session": "No todos for this session",
    "View recent Todo": "View recent Todo",
    "暂NoneTodo": "No Todos yet",
    "No Todos yet": "No Todos yet",
    "Tasks已": "Task done",
    "暂None匹配": "No match",
    "暂None记录": "No records",
    "暂None数据": "No data",
    "没有匹配记录，请更换": "No matching records; please change",
    "补充": "Supplementary",
    "补充Description": "Supplementary description",
    "请点击": "Please click",
    "Already Checked": "Already checked",
    "非安全上下文": "Non-secure context",
    "降级": "Downgrade",
    "跳过": "Skip",
    "跳转主界面": "Go to main interface",
    "跳转": "Go to",
    "路由": "Route",
    "请重新": "Please retry",
    "请使用": "Please use",
    "详情共用提交锁及": "Details share submit lock and",
    "访问时降级": "Downgrade on access",
    "记录片段": "Record fragment",
    "解析": "Parse",
    "见": "see",
    "要": "to",
    "统一的": "unified",
    "结果记录": "Result record",
    "经": "via",
    "真实": "real",
    "的证据": "evidence",
    "的文本": "text",
    "流式中": "streaming",
    "查看完整": "View full",
    "查看": "View",
    "未": "not",
    "最近": "Recent",
    "最终动作": "Final action",
    "时访问": "when accessed",
    "条": "",
    "换行": "line wrap",
    "页": "page",
    "报文": "message",
    "记录": "Record",
    "行": "line",
    "第": "#",
    "的": " ",
    "后": "after",
    "共": "Total",
    "条范围None效": "scope is invalid",
    "条范围None效：None法识别": "scope is invalid: unrecognized",
    "：": ": ",
    "，": ", ",
    "。": ".",
    "（": " (",
    "）": ")",
    "「": "'",
    "」": "'",
    "、": ", ",
    "“": '"',
    "”": '"',

    # Nav menu fix: "Discover" should be "Findings"
    'title: "Discover"': 'title: "Findings"',
}

# Longest first
items = sorted(PAIRS.items(), key=lambda kv: -len(kv[0]))

def main():
    changed = 0
    for p in list(ROOT.rglob("*.ts")) + list(ROOT.rglob("*.tsx")):
        try: txt = p.read_text()
        except: continue
        orig = txt
        for cn, en in items:
            if cn in txt:
                txt = txt.replace(cn, en)
        if txt != orig:
            p.write_text(txt)
            changed += 1
    print(f"Changed {changed} files")

if __name__ == "__main__":
    main()
