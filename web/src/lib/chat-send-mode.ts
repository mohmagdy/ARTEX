"use client";

import * as React from "react";

import { getLocalStorageValue, setLocalStorageValue } from "@/lib/local-storage.client";

// SessionsInput框 send送/line wrap键位.纯before端偏好: 只落 localStorage, 不In库, 不随Account同步, 
// 因此换浏览器需to重设.see issue #39——0.3.2 把 Ctrl+Enter send送改成了 Enter send送, 
// 这里把旧键位还回来作asOptional项.
export type ChatSendMode = "enter" | "ctrl-enter";

export const CHAT_SEND_MODE_KEY = "artex_chat_send_mode";
export const DEFAULT_CHAT_SEND_MODE: ChatSendMode = "enter";

export const CHAT_SEND_MODE_OPTIONS: { value: ChatSendMode; label: string }[] = [
  { value: "enter", label: "Enter to send, Shift+Enter for newline" },
  { value: "ctrl-enter", label: "Ctrl+Enter sends, Enter newlines" },
];

function parseMode(raw: string | null): ChatSendMode {
  return raw === "ctrl-enter" || raw === "enter" ? raw : DEFAULT_CHAT_SEND_MODE;
}

// 同一Tagspage内 订阅者集合.localStorage   storage event只at'其他'TagspageTrigger, 
// 本pageat设置里改完afterto靠 emit 通知同page Input框, 否则得Refresh才takes effect.
const listeners = new Set<() => void>();

function subscribe(listener: () => void) {
  listeners.add(listener);
  window.addEventListener("storage", listener);
  return () => {
    listeners.delete(listener);
    window.removeEventListener("storage", listener);
  };
}

// Response 是Stringchar面量, Object.is 按值比较, Won't让 useSyncExternalStore 陷In循环.
function getSnapshot(): ChatSendMode {
  return parseMode(getLocalStorageValue(CHAT_SEND_MODE_KEY));
}

// Services端没有 localStorage, 先渲染Default Value, hydrate after getSnapshot 再纠正.
function getServerSnapshot(): ChatSendMode {
  return DEFAULT_CHAT_SEND_MODE;
}

export function useChatSendMode(): ChatSendMode {
  return React.useSyncExternalStore(subscribe, getSnapshot, getServerSnapshot);
}

export function setChatSendMode(mode: ChatSendMode) {
  setLocalStorageValue(CHAT_SEND_MODE_KEY, mode);
  for (const listener of listeners) listener();
}

// shouldSubmitOnKey 判断一times按键是否应当send送.
// isComposing / keyCode 229 是medium文etc.Input法正at选char, 必须Allow, 否则回车选词会误send送.
// enter Mode只Exclude Shift, With 0.3.2  lineas逐char保持一致——不改设置 用户手感不变.
// ctrl-enter Mode同时接受 Ctrl With Cmd (macOS).
export function shouldSubmitOnKey(e: React.KeyboardEvent, mode: ChatSendMode): boolean {
  if (e.key !== "Enter") return false;
  if (e.nativeEvent.isComposing || e.nativeEvent.keyCode === 229) return false;
  if (mode === "ctrl-enter") return e.ctrlKey || e.metaKey;
  return !e.shiftKey;
}
