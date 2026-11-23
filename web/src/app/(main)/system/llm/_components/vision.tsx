"use client";

import * as React from "react";
import { EyeIcon, Loader2Icon, RefreshCwIcon, SaveIcon } from "lucide-react";
import { toast } from "sonner";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { api } from "@/lib/api";
import type { LLMProfile } from "@/lib/types";

export function VisionPanel({
  profiles,
  profilesLoading,
  profilesError,
  onReloadProfiles,
  onCreate,
}: {
  profiles: LLMProfile[];
  profilesLoading: boolean;
  profilesError: string;
  onReloadProfiles: () => void;
  onCreate: () => void;
}) {
  const [id, setId] = React.useState("0");
  const [savedId, setSavedId] = React.useState<string | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [saving, setSaving] = React.useState(false);
  const [error, setError] = React.useState("");
  const [revision, setRevision] = React.useState(0);
  // biome-ignore lint/correctness/useExhaustiveDependencies: revision explicitly retries a failed configuration load.
  React.useEffect(() => {
    let active = true;
    setLoading(true);
    setError("");
    api
      .visionConfig()
      .then((value) => {
        if (!Number.isSafeInteger(value.profile_id) || value.profile_id < 0)
          throw new Error("Visual config returned invalid; retry");
        if (active) {
          setId(String(value.profile_id));
          setSavedId(String(value.profile_id));
        }
      })
      .catch((error: Error) => {
        if (active) setError(error.message);
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [revision]);

  const selected = profiles.find((profile) => String(profile.id) === id);
  const missing = id !== "0" && !selected;
  const dirty = savedId !== null && id !== savedId;
  const unavailable = loading || saving || savedId === null || !!error || profilesLoading || !!profilesError;
  async function save() {
    if (unavailable || !dirty || missing) return;
    setSaving(true);
    try {
      await api.saveVisionConfig(Number(id));
      setSavedId(id);
      toast.success("Visual config saved; applies to next image recognition");
    } catch (error) {
      toast.error(error instanceof Error ? error.message : "Save failed, please retry");
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="grid items-start gap-4 xl:grid-cols-3">
      <Card className="xl:col-span-2">
        <CardHeader>
          <CardTitle className="flex flex-wrap items-center gap-2 text-base">
            <EyeIcon className="size-4 text-muted-foreground" /> a separate vision model
            {savedId !== null && <Badge variant="secondary">{savedId === "0" ? "Disabled" : "Enabled"}</Badge>}
          </CardTitle>
          <CardDescription>Specify a model for image recognition; saved settings apply from the next scan.</CardDescription>
        </CardHeader>
        <CardContent className="space-y-5">
          {loading || profilesLoading ? (
            <p role="status" className="flex items-center gap-2 text-sm text-muted-foreground">
              <Loader2Icon className="size-4 animate-spin" /> Loading configuration……
            </p>
          ) : null}
          {error || profilesError ? (
            <div
              role="alert"
              className="space-y-3 rounded-lg border border-destructive/30 bg-destructive/5 p-3 text-sm"
            >
              <p>{error || profilesError}</p>
              <Button
                variant="outline"
                size="sm"
                onClick={() => {
                  setRevision((v) => v + 1);
                  onReloadProfiles();
                }}
                disabled={loading || profilesLoading}
              >
                <RefreshCwIcon /> Reload
              </Button>
            </div>
          ) : null}
          <div className="space-y-2">
            <Label htmlFor="vision-profile">Image recognition model</Label>
            <Select value={id} onValueChange={setId} disabled={unavailable}>
              <SelectTrigger id="vision-profile" className="w-full" aria-describedby="vision-profile-help">
                <SelectValue placeholder="Select Model Configuration" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="0">Close image recognition</SelectItem>
                {missing && (
                  <SelectItem value={id} disabled>
                    Configuration #{id} unavailable, please retry the selection
                  </SelectItem>
                )}
                {profiles.map((profile) => (
                  <SelectItem key={profile.id} value={String(profile.id)}>
                    {profile.name} · {profile.model}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <p id="vision-profile-help" className="text-xs leading-relaxed text-muted-foreground">
              Please choose a model that supports image input. The main chat model and the round-robin configuration are unaffected by this setting.
            </p>
          </div>
          {!profilesLoading && !profilesError && profiles.length === 0 && (
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-dashed p-3 text-sm">
              <span>No model configured yet; add one that supports image input first.</span>
              <Button variant="outline" size="sm" onClick={onCreate}>
                Create Model Config
              </Button>
            </div>
          )}
          <div className="flex flex-wrap items-center gap-3 border-t pt-4">
            <Button size="sm" onClick={save} disabled={unavailable || !dirty || missing}>
              {saving ? <Loader2Icon className="animate-spin" /> : <SaveIcon />} {saving ? "Saving…" : "Save visual config"}
            </Button>
            {dirty && (
              <Button variant="ghost" size="sm" disabled={saving} onClick={() => setId(savedId ?? "0")}>
                Revert Changes
              </Button>
            )}
            <span role="status" className="text-xs text-muted-foreground">
              {dirty ? "Unsaved changes" : savedId !== null && !error ? "Matches saved configuration" : ""}
            </span>
          </div>
        </CardContent>
      </Card>
      <Card className="gap-3">
        <CardHeader>
          <CardTitle className="text-sm">Usage Instructions</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3 text-sm leading-relaxed text-muted-foreground">
          <p>Images sent only to selected model; main Agent receives text summary.</p>
          <p>Supports PNG, JPEG images in task working directory, max 5 MiB per file.</p>
          <p>After selecting "Disable Image Recognition" and saving, the Agent will no longer be able to call image recognition tools.</p>
        </CardContent>
      </Card>
    </div>
  );
}
