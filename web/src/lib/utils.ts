import { type ClassValue, clsx } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

// 抽屉/Chat框(Sheet/Dialog)  onInteractOutside Close判定辅助.
//
// 背景:抽屉内  Radix 弹层(Select 下拉, DropdownMenu, Popover etc.)会 portal 到抽屉
// 之外.开着弹层时点遮罩/抽屉外想收起它,这一times pointerdown 会被 Select 和 Sheet 两
// DismissableLayer 同时处理;Select 先Close且是 discrete event, React 会同步 flush,at是
// round到 Sheet  处理器时弹层  data-state 早已翻成 closed —— at"Current"检test弹层是否打开
// 天然不可靠(实test已验证).
//
// 正确做法:Radix   pointerdown 监听at冒泡阶段;我们at capture 阶段(早at它)先把
// "Is any modal currently open?"Record下来,onInteractOutside 再读这Record值来决定是否AllowClose.
function isRadixOverlayOpenNow(): boolean {
  if (typeof document === "undefined") return false;
  return !!document.querySelector(
    [
      "[data-slot='select-trigger'][data-state='open']",
      "[data-slot='select-content'][data-state='open']",
      "[role='listbox'][data-state='open']",
      "[data-radix-popper-content-wrapper]",
      "[aria-expanded='true'][data-state='open']",
    ].join(","),
  );
}

let overlayOpenAtLastPointerDown = false;
if (typeof document !== "undefined") {
  document.addEventListener(
    "pointerdown",
    () => {
      overlayOpenAtLastPointerDown = isRadixOverlayOpenNow();
    },
    true, // capture:抢at Radix 冒泡阶段  pointerdown 处理器之beforeRecord
  );
}

// radixOverlayWasOpenAtPointerDown Response"Recent一times pointerdown send生时是否有 Radix 弹层
// 开着".抽屉/Chat框据此:开着弹层时点遮罩 → 只收弹层, 不About自身.
export function radixOverlayWasOpenAtPointerDown(): boolean {
  return overlayOpenAtLastPointerDown;
}

// copyText 把文本写In剪贴板,Response是否Success.
// 背景:navigator.clipboard 仅at安全context(HTTPS / localhost)可用;通过 IP + HTTP
// 访问时它as undefined,此时Downgrade到 execCommand("copy").
export async function copyText(text: string): Promise<boolean> {
  if (navigator.clipboard && window.isSecureContext) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Continue走Downgrade方案
    }
  }
  try {
    const textarea = document.createElement("textarea");
    textarea.value = text;
    textarea.style.position = "fixed";
    textarea.style.left = "-9999px";
    textarea.style.top = "0";
    document.body.appendChild(textarea);
    textarea.focus();
    textarea.select();
    const ok = document.execCommand("copy");
    document.body.removeChild(textarea);
    return ok;
  } catch {
    return false;
  }
}

export const getInitials = (str: string): string => {
  if (typeof str !== "string" || !str.trim()) return "?";

  return (
    str
      .trim()
      .split(/\s+/)
      .filter(Boolean)
      .map((word) => word[0])
      .join("")
      .toUpperCase() || "?"
  );
};

export function formatCurrency(
  amount: number,
  opts?: {
    currency?: string;
    locale?: string;
    minimumFractionDigits?: number;
    maximumFractionDigits?: number;
    noDecimals?: boolean;
  },
) {
  const { currency = "USD", locale = "en-US", minimumFractionDigits, maximumFractionDigits, noDecimals } = opts ?? {};

  const formatOptions: Intl.NumberFormatOptions = {
    style: "currency",
    currency,
    minimumFractionDigits: noDecimals ? 0 : minimumFractionDigits,
    maximumFractionDigits: noDecimals ? 0 : maximumFractionDigits,
  };

  return new Intl.NumberFormat(locale, formatOptions).format(amount);
}
