// Channelchar段表WithConfiguration值 ParseTools.
//
// Withpage面拆开是因as这一份是**data**而不是视图: 它DescriptionEvery种Channel有哪些char段, 
// 各自该用什么控件, with及表单文本到Configuration值 (JSON) 双向转换.
// 单独放aFileafter, new增Channel只需to动这里, page面本身不必改.
// Channel Type display名With简介.放atbefore端是因as它只Impact文案, after端不需to知道.
export const KIND_LABEL: Record<string, string> = {
  dingtalk: "DingTalk",
  feishu: "Feishu",
  wecom: "WeChat Work",
  webhook: "Generic Webhook",
  telegram: "Telegram",
  email: "Email",
};

// 各Channel Configurationchar段定义.
//
// 这里刻意保留一份before端char段表, 而不是让after端下send schema: after端只负责
// Validate (required/Format), UI 需to 是布局With控件Type, 两者About注 不是同一件事.
// 唯一 耦合点是 secret_keys —— 哪些char段该渲染成Password框由after端给Out, 
// 因asonlyChannel实现自己清楚哪些值算凭据 (WeChat Work 整 Webhook 就是凭据, 
// 而DingTalk 只是among whicha secret).new增Channel时这里少a目只会让表单变空白, 
// Won't静默Out错 (下面  hasFields 会Prompt).
export type FieldKind = "text" | "password" | "number" | "select" | "textarea" | "switch" | "kv" | "list";
export interface FieldDef {
  key: string;
  label: string;
  kind: FieldKind;
  placeholder?: string;
  help?: string;
  options?: { value: string; label: string }[];
}
export const CHANNEL_FIELDS: Record<string, FieldDef[]> = {
  dingtalk: [
    {
      key: "webhook",
      label: "Webhook URL",
      kind: "text",
      placeholder: "https://oapi.dingtalk.com/robot/send?access_token=...",
    },
    {
      key: "secret",
      label: "Signature Key",
      kind: "password",
      help: `Fill in when "Signature" is selected; leave blank for "Custom Keywords" or when security is off.`,
    },
  ],
  feishu: [
    {
      key: "webhook",
      label: "Webhook URL",
      kind: "text",
      placeholder: "https://open.feishu.cn/open-apis/bot/v2/hook/...",
    },
    { key: "secret", label: "Signature verification key", kind: "password", help: `Fill in when robots enable "signature verification", otherwise leave blank` },
  ],
  wecom: [
    {
      key: "webhook",
      label: "Webhook URL",
      kind: "text",
      placeholder: "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=...",
    },
  ],
  webhook: [
    { key: "url", label: "Target URL", kind: "text", placeholder: "https://your-endpoint.example.com/hook" },
    {
      key: "method",
      label: "Request Method",
      kind: "select",
      options: [
        { value: "POST", label: "POST (with request body)" },
        { value: "PUT", label: "PUT (with request body)" },
        { value: "PATCH", label: "PATCH (with body)" },
        { value: "GET", label: "GET (no request body)" },
      ],
    },
    { key: "headers", label: "Custom Request Headers", kind: "kv", help: "One KEY=VALUE per line, e.g. Authorization=Bearer xxx" },
    {
      key: "body_template",
      label: "Request body template",
      kind: "textarea",
      help:
        "leave blank to use the built-in default template. Variables: {{.Title}} {{.Batch}} {{.Count}} {{.HomeURL}} {{.SentAt}}, " +
        "Plus range .Items fields: .Name/.VulnClass/.Severity/.Summary/.Assets/.DetailURL/.StatusLabel." +
        "Use {{json .Xxx}} instead of {{.Xxx}} for payloads; unescaped quotes break JSON.",
    },
  ],
  telegram: [
    { key: "bot_token", label: "Bot Token", kind: "password", placeholder: "123456:ABC-DEF..." },
    { key: "chat_id", label: "Chat ID", kind: "text", placeholder: "-1001234567890" },
    {
      key: "base_url",
      label: "API URL",
      kind: "text",
      placeholder: "https://api.telegram.org",
      help: "Leave blank for official address; fill custom Bot API proxy URL when self-hosted.",
    },
  ],
  email: [
    { key: "host", label: "SMTP Server", kind: "text", placeholder: "smtp.example.com" },
    {
      key: "port",
      label: "Port",
      kind: "number",
      placeholder: "587",
      help: "587 uses STARTTLS; enable «Implicit TLS» on 465",
    },
    { key: "username", label: "Account", kind: "text" },
    { key: "password", label: "Password / Auth Code", kind: "password" },
    { key: "from", label: "Sender", kind: "text", placeholder: "artex@example.com" },
    { key: "to", label: "Recipient", kind: "list", help: "Multiple addresses separated by commas" },
    { key: "tls", label: "Implicit TLS", kind: "switch", help: "Port 465 open; 587 closed (auto STARTTLS)" },
  ],
};

export const SEVERITY_OPTIONS = [
  { value: "", label: "Unlimited" },
  { value: "low", label: "Low and above" },
  { value: "medium", label: "Medium and above" },
  { value: "high", label: "High & Above" },
  { value: "critical", label: "Critical only" },
];

export type ChannelForm = {
  name: string;
  kind: string;
  mode: "realtime" | "digest";
  enabled: boolean;
  ratePerMin: string;
  config: Record<string, unknown>;
  minSeverity: string;
  includeText: string;
  excludeText: string;
  taskIDsText: string;
  assetIDsText: string;
  onStatusChange: boolean;
};

export const emptyForm = (kind: string): ChannelForm => ({
  name: "",
  kind,
  mode: "realtime",
  enabled: true,
  ratePerMin: "",
  config: {},
  minSeverity: "",
  includeText: "",
  excludeText: "",
  taskIDsText: "",
  assetIDsText: "",
  onStatusChange: false,
});

// parseKV Parse'Everyline KEY=VALUE'text域.
export function parseKV(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of text.split("\n")) {
    const t = line.trim();
    if (!t) continue;
    const i = t.indexOf("=");
    if (i > 0) out[t.slice(0, i).trim()] = t.slice(i + 1).trim();
  }
  return out;
}
// parseIDs Parse逗号/空白分隔  id List.
export function parseIDs(text: string): number[] {
  return text
    .split(/[\s,, ]+/)
    .map((s) => s.trim())
    .filter(Boolean)
    .map((s) => Number(s))
    .filter((n) => Number.isFinite(n) && n > 0);
}
// parseKeywords Parseline/逗号分隔 KeywordsList (Vulnerability Type名可能includes空格, 所with按lineOr逗号切).
export function parseKeywords(text: string): string[] {
  return text
    .split(/[\n,, ]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}
