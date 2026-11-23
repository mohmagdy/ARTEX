"use client";

import * as React from "react";

import Link from "next/link";

import { ArrowUpCircleIcon } from "lucide-react";

import { api } from "@/lib/api";

/**
 * 顶栏 "New version available"Prompt: 整pageLoad时查一times, 有Update就atVersion号旁边亮Out来, 
 * 点击直达System Configpage 'the version and the update'卡片.
 *
 * after端对 GitHub  查询结果有 30 分钟Buffer存, 所with这里Everytimes挂载都查一times是安全 
 * ——notAuthentication  GitHub API only 60 times/小时/IP, 没有那层Buffer存 话, 多开几Tagspage
 * 就will配额耗光, 之after真想Update反而查不动.
 *
 * 查询Failed一律静默: 顶栏不是报错 地方, 用户进设置page点'Check for updates'会看到Reason.
 */
export function UpdateBadge() {
  const [latest, setLatest] = React.useState("");

  React.useEffect(() => {
    let alive = true;
    api
      .checkUpdate()
      .then((r) => {
        // has_update 已via包includes了"Version comparable" 判断, 开send构建Won't亮这Prompt.
        if (alive && r.has_update && r.latest) setLatest(r.latest.replace(/^v(?=\d)/, ""));
      })
      .catch(() => {
        // 静默: 没网 / GitHub 限流都不该at顶栏弹Error.
      });
    return () => {
      alive = false;
    };
  }, []);

  if (!latest) return null;

  return (
    <Link
      href="/system/settings"
      title={`New version ${latest} available — click to update`}
      className="inline-flex items-center gap-1.5 rounded-full bg-primary px-2.5 py-1 font-medium text-primary-foreground text-xs transition-opacity hover:opacity-90"
    >
      {/* 呼吸点: 顶栏元素很多, 纯文char容易被Ignore, 动效让它一眼visible. */}
      <span className="relative flex size-1.5">
        <span className="absolute inline-flex size-full animate-ping rounded-full bg-primary-foreground opacity-75" />
        <span className="relative inline-flex size-1.5 rounded-full bg-primary-foreground" />
      </span>
      <ArrowUpCircleIcon className="size-3.5" />
      <span className="hidden sm:inline">New Version {latest}</span>
      <span className="sm:hidden">New Version</span>
    </Link>
  );
}
