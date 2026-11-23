import type { NewAssetType } from "@/lib/types";

const ASSET_TYPE_LABELS: Record<NewAssetType, string> = {
  app: "Application",
  endpoint: "API",
  ip: "IP",
  root_domain: "Root Domain",
  service: "Services",
  subdomain: "Subdomain",
};

const TASK_ASSET_SOURCE_LABELS: Record<string, string> = {
  agent: "Agent Discovery",
  anchor: "Blackboard Anchor",
  api: "Asset API",
  company: "Enterprise Link",
  legacy: "History Association",
  manual: "Manually Add",
  system: "System Association",
  task: "Task initializing",
};

export function taskAssetTypeLabel(type: NewAssetType): string {
  return ASSET_TYPE_LABELS[type];
}

export function taskAssetSourceLabel(source: string): string {
  return TASK_ASSET_SOURCE_LABELS[source] ?? source;
}
