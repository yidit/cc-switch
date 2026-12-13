import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { Download, Loader2, Play, Plus, Trash2 } from "lucide-react";
import { settingsApi } from "@/lib/api";
import type {
  RedactAction,
  RedactConfig,
  RedactKind,
  RedactModelStatus,
  RedactRule,
} from "@/types";
import type { SettingsFormState } from "@/hooks/useSettings";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  SettingsBlock,
  SettingsCard,
  SettingsSwitchRow,
} from "@/components/settings/SettingsLayout";
import {
  PERSONAL_KINDS,
  REDACT_ACTIONS,
  REDACT_KINDS,
  createRule,
  isKindEnabled,
  splitList,
  withKindEnabled,
} from "@/lib/redactConfig";

interface PrivacySectionProps {
  settings: SettingsFormState;
  onAutoSave: (updates: Partial<SettingsFormState>) => Promise<boolean>;
}

/** 与后端 `RedactConfig::default()` 保持一致。 */
const DEFAULT_REDACT: RedactConfig = {
  enabled: false,
  secrets: true,
  personal: true,
  kinds: [],
  words: [],
  wordsAnyCase: false,
  wordsWhole: true,
  rules: [],
  allow: [],
  failClosed: true,
  model: {
    enabled: false,
    threshold: 0.8,
    maxTokensPerRequest: 4096,
  },
};

/**
 * 设置 → 隐私：请求脱敏。
 *
 * 只能处理经过 CC Switch 本地代理的请求；直连 provider 的流量不受影响。
 */
export function PrivacySection({ settings, onAutoSave }: PrivacySectionProps) {
  const { t } = useTranslation();
  const redact = settings.redact ?? DEFAULT_REDACT;

  const [wordsDraft, setWordsDraft] = useState(redact.words.join("\n"));
  const [allowDraft, setAllowDraft] = useState(redact.allow.join("\n"));
  // 规则输入框保留本地草稿，失焦时才写回，避免每敲一个字符保存一次。
  const [ruleDrafts, setRuleDrafts] = useState<RedactRule[]>(redact.rules);
  const [previewInput, setPreviewInput] = useState("");
  const [preview, setPreview] = useState<{
    masked: string;
    hits: number;
    placeholders: number;
    errors: string[];
    usedModel: boolean;
  } | null>(null);
  const [previewing, setPreviewing] = useState(false);
  const [modelStatus, setModelStatus] = useState<RedactModelStatus | null>(
    null,
  );
  // 用户点了「启用本地模型」但文件还没就绪：等下载完成后再真正打开开关，
  // 避免 failClosed 下把请求全部拒绝。
  const [pendingModelEnable, setPendingModelEnable] = useState(false);
  const [thresholdDraft, setThresholdDraft] = useState(
    String(redact.model.threshold),
  );
  const [budgetDraft, setBudgetDraft] = useState(
    String(redact.model.maxTokensPerRequest),
  );

  const refreshModelStatus = async () => {
    try {
      setModelStatus(await settingsApi.getRedactModelStatus());
    } catch (error) {
      console.error("[PrivacySection] 读取模型状态失败", error);
    }
  };

  useEffect(() => {
    void refreshModelStatus();
  }, []);

  // 下载期间每秒刷新一次进度。
  useEffect(() => {
    if (modelStatus?.state !== "downloading") return;
    const timer = window.setInterval(() => void refreshModelStatus(), 1000);
    return () => window.clearInterval(timer);
  }, [modelStatus?.state]);

  // 等模型文件就绪后再打开开关。
  useEffect(() => {
    if (!pendingModelEnable || modelStatus?.state !== "ready") return;
    setPendingModelEnable(false);
    update({ model: { ...redact.model, enabled: true } });
  }, [pendingModelEnable, modelStatus?.state]);

  useEffect(() => {
    setThresholdDraft(String(redact.model.threshold));
  }, [redact.model.threshold]);

  useEffect(() => {
    setBudgetDraft(String(redact.model.maxTokensPerRequest));
  }, [redact.model.maxTokensPerRequest]);

  useEffect(() => {
    setWordsDraft(redact.words.join("\n"));
  }, [redact.words]);

  useEffect(() => {
    setAllowDraft(redact.allow.join("\n"));
  }, [redact.allow]);

  useEffect(() => {
    setRuleDrafts(redact.rules);
  }, [redact.rules]);

  // 同一帧里连续修改多个开关时，settings 还没刷新，直接用 render 里的
  // `redact` 做基底会互相覆盖；用 ref 串行化每次修改。
  const latestRedact = useRef<RedactConfig>(redact);
  useEffect(() => {
    latestRedact.current = redact;
  }, [redact]);

  const update = (patch: Partial<RedactConfig>) => {
    const next = { ...latestRedact.current, ...patch };
    latestRedact.current = next;
    void onAutoSave({ redact: next });
  };

  const commitRules = (rules: RedactRule[]) => {
    // 空正则只是「刚添加、还没填」，不落盘：默认 failClosed 下后端会拒绝所有请求。
    const filled = rules.filter((rule) => rule.pattern.trim() !== "");
    setRuleDrafts(filled);
    update({ rules: filled });
  };

  const patchRule = (index: number, patch: Partial<RedactRule>) => {
    setRuleDrafts((current) =>
      current.map((rule, itemIndex) =>
        itemIndex === index ? { ...rule, ...patch } : rule,
      ),
    );
  };

  // 下拉选项没有失焦事件，改动后立即保存。
  const commitRule = (index: number, patch: Partial<RedactRule>) => {
    commitRules(
      ruleDrafts.map((rule, itemIndex) =>
        itemIndex === index ? { ...rule, ...patch } : rule,
      ),
    );
  };

  const addRule = () => {
    // 先只放在本地草稿里，失焦且填了内容才保存。
    setRuleDrafts((current) => [
      ...current,
      createRule({ ...redact, rules: current }),
    ]);
  };

  const deleteRule = (index: number) => {
    commitRules(ruleDrafts.filter((_, itemIndex) => itemIndex !== index));
  };

  const startModelDownload = async () => {
    try {
      await settingsApi.downloadRedactModel();
      setModelStatus((current) =>
        current
          ? { ...current, state: "downloading", downloadedBytes: 0 }
          : current,
      );
      void refreshModelStatus();
    } catch (error) {
      console.error("[PrivacySection] 下载模型失败", error);
    }
  };

  const deleteModel = async () => {
    try {
      await settingsApi.deleteRedactModel();
      await refreshModelStatus();
    } catch (error) {
      console.error("[PrivacySection] 删除模型失败", error);
    }
  };

  const toggleModel = (value: boolean) => {
    if (!value) {
      setPendingModelEnable(false);
      update({ model: { ...redact.model, enabled: false } });
      return;
    }
    // 模型文件没就绪时先不打开开关：failClosed 下每个请求都会失败。
    // 记录用户的意图，下载完成后再自动打开。
    if (modelStatus?.state !== "ready") {
      setPendingModelEnable(true);
      if (modelStatus?.state !== "downloading") {
        void startModelDownload();
      }
      return;
    }
    update({ model: { ...redact.model, enabled: true } });
  };

  const commitThreshold = () => {
    const parsed = Number(thresholdDraft);
    if (!Number.isFinite(parsed)) {
      setThresholdDraft(String(redact.model.threshold));
      return;
    }
    const value = Math.min(0.99, Math.max(0.5, Number(parsed.toFixed(2))));
    setThresholdDraft(String(value));
    update({ model: { ...redact.model, threshold: value } });
  };

  const commitBudget = () => {
    const parsed = Number(budgetDraft);
    if (!Number.isFinite(parsed)) {
      setBudgetDraft(String(redact.model.maxTokensPerRequest));
      return;
    }
    const value = Math.min(
      32768,
      Math.max(512, Math.round(parsed / 512) * 512),
    );
    setBudgetDraft(String(value));
    update({ model: { ...redact.model, maxTokensPerRequest: value } });
  };

  const handlePreview = async () => {
    if (!previewInput.trim() || previewing) return;
    setPreviewing(true);
    try {
      setPreview(await settingsApi.previewRedaction(previewInput));
    } catch (error) {
      console.error("[PrivacySection] 预览脱敏失败", error);
    } finally {
      setPreviewing(false);
    }
  };

  const kindLabel = (kind: RedactKind) => t(`settings.privacy.kind${kind}`);
  const actionLabel = (action: RedactAction) =>
    t(`settings.privacy.action${action[0].toUpperCase()}${action.slice(1)}`);

  const personalDisabled = !redact.enabled || !redact.personal;

  const modelSizeMb = modelStatus
    ? Math.round(modelStatus.totalBytes / 1024 / 1024)
    : 0;
  const modelPercent =
    modelStatus && modelStatus.totalBytes > 0
      ? Math.min(
          100,
          Math.round(
            (modelStatus.downloadedBytes / modelStatus.totalBytes) * 100,
          ),
        )
      : 0;
  const modelStatusText = !modelStatus
    ? t("settings.privacy.modelStatusMissing", { size: modelSizeMb })
    : !modelStatus.supported
      ? t("settings.privacy.modelUnsupported")
      : modelStatus.state === "ready"
        ? t("settings.privacy.modelStatusReady", { size: modelSizeMb })
        : modelStatus.state === "downloading"
          ? t("settings.privacy.modelStatusDownloading", {
              percent: modelPercent,
            })
          : modelStatus.state === "error"
            ? t("settings.privacy.modelStatusError")
            : t("settings.privacy.modelStatusMissing", { size: modelSizeMb });

  return (
    <>
      <SettingsBlock
        title={t("settings.privacy.title")}
        help={{
          title: t("settings.privacy.title"),
          body: t("settings.privacy.description"),
        }}
      >
        <SettingsCard>
          <SettingsSwitchRow
            label={t("settings.privacy.enabled")}
            description={t("settings.privacy.enabledDescription")}
            checked={redact.enabled}
            onCheckedChange={(value) => update({ enabled: value })}
          />
          <SettingsSwitchRow
            label={t("settings.privacy.secrets")}
            description={t("settings.privacy.secretsDescription")}
            checked={redact.secrets}
            disabled={!redact.enabled}
            onCheckedChange={(value) => update({ secrets: value })}
          />
          <SettingsSwitchRow
            label={t("settings.privacy.personal")}
            description={t("settings.privacy.personalDescription")}
            checked={redact.personal}
            disabled={!redact.enabled}
            onCheckedChange={(value) => update({ personal: value })}
          />
          <SettingsSwitchRow
            label={t("settings.privacy.failClosed")}
            description={t("settings.privacy.failClosedDescription")}
            checked={redact.failClosed}
            disabled={!redact.enabled}
            onCheckedChange={(value) => update({ failClosed: value })}
          />
        </SettingsCard>
      </SettingsBlock>

      <SettingsBlock
        title={t("settings.privacy.modelTitle")}
        help={{
          title: t("settings.privacy.modelTitle"),
          body: t("settings.privacy.modelDescription"),
        }}
      >
        <SettingsCard>
          <SettingsSwitchRow
            label={t("settings.privacy.modelEnabled")}
            description={t("settings.privacy.modelEnabledDescription")}
            checked={redact.model.enabled}
            disabled={!redact.enabled || modelStatus?.supported === false}
            onCheckedChange={toggleModel}
          />
          <div className="space-y-3 border-t border-border p-5">
            <p className="text-caption text-fg-2">{modelStatusText}</p>
            {modelStatus?.error && (
              <p className="text-caption text-danger-text">
                {modelStatus.error}
              </p>
            )}
            <div className="flex flex-wrap items-center gap-2">
              <Button
                type="button"
                variant="neutral"
                size="compact"
                disabled={
                  !redact.enabled ||
                  modelStatus?.state === "downloading" ||
                  modelStatus?.state === "ready" ||
                  modelStatus?.supported === false
                }
                onClick={() => void startModelDownload()}
              >
                <Download className="h-3.5 w-3.5" />
                {t("settings.privacy.modelDownload")}
              </Button>
              <Button
                type="button"
                variant="ghost"
                size="compact"
                disabled={
                  modelStatus?.state !== "ready" || redact.model.enabled
                }
                onClick={() => void deleteModel()}
              >
                <Trash2 className="h-3.5 w-3.5" />
                {t("settings.privacy.modelDelete")}
              </Button>
            </div>
            <div className="grid gap-3 sm:grid-cols-2">
              <label className="space-y-1">
                <span className="text-caption text-fg-2">
                  {t("settings.privacy.modelThreshold")}
                </span>
                <Input
                  type="number"
                  min={0.5}
                  max={0.99}
                  step={0.05}
                  value={thresholdDraft}
                  disabled={!redact.enabled}
                  onChange={(event) => setThresholdDraft(event.target.value)}
                  onBlur={commitThreshold}
                />
                <span className="block text-caption text-fg-2">
                  {t("settings.privacy.modelThresholdHelp")}
                </span>
              </label>
              <label className="space-y-1">
                <span className="text-caption text-fg-2">
                  {t("settings.privacy.modelBudget")}
                </span>
                <Input
                  type="number"
                  min={512}
                  max={32768}
                  step={512}
                  value={budgetDraft}
                  disabled={!redact.enabled}
                  onChange={(event) => setBudgetDraft(event.target.value)}
                  onBlur={commitBudget}
                />
                <span className="block text-caption text-fg-2">
                  {t("settings.privacy.modelBudgetHelp")}
                </span>
              </label>
            </div>
            <p className="text-caption text-fg-2">
              {t("settings.privacy.modelPrivacyNote")}
            </p>
          </div>
        </SettingsCard>
      </SettingsBlock>

      <SettingsBlock
        title={t("settings.privacy.kindsTitle")}
        help={{
          title: t("settings.privacy.kindsTitle"),
          body: t("settings.privacy.kindsDescription"),
        }}
      >
        <SettingsCard>
          {PERSONAL_KINDS.map((kind) => (
            <SettingsSwitchRow
              key={kind}
              label={kindLabel(kind)}
              checked={isKindEnabled(redact, kind)}
              disabled={personalDisabled}
              onCheckedChange={(value) =>
                update(withKindEnabled(redact, kind, value))
              }
            />
          ))}
        </SettingsCard>
      </SettingsBlock>

      <SettingsBlock
        title={t("settings.privacy.wordsTitle")}
        help={{
          title: t("settings.privacy.wordsTitle"),
          body: t("settings.privacy.wordsDescription"),
        }}
      >
        <SettingsCard>
          <div className="space-y-2 p-5">
            <label
              className="text-body font-medium text-fg-1"
              htmlFor="redact-words"
            >
              {t("settings.privacy.wordsLabel")}
            </label>
            <Textarea
              id="redact-words"
              value={wordsDraft}
              onChange={(event) => setWordsDraft(event.target.value)}
              onBlur={() => update({ words: splitList(wordsDraft) })}
              placeholder={t("settings.privacy.wordsPlaceholder")}
              disabled={!redact.enabled}
              className="min-h-[100px] font-mono"
            />
          </div>
          <div className="space-y-2 border-t border-border p-5">
            <label
              className="text-body font-medium text-fg-1"
              htmlFor="redact-allow"
            >
              {t("settings.privacy.allowLabel")}
            </label>
            <Textarea
              id="redact-allow"
              value={allowDraft}
              onChange={(event) => setAllowDraft(event.target.value)}
              onBlur={() => update({ allow: splitList(allowDraft) })}
              placeholder={t("settings.privacy.allowPlaceholder")}
              disabled={!redact.enabled}
              className="min-h-[80px] font-mono"
            />
          </div>
        </SettingsCard>
      </SettingsBlock>

      <SettingsBlock
        title={t("settings.privacy.rulesTitle")}
        help={{
          title: t("settings.privacy.rulesTitle"),
          body: t("settings.privacy.rulesDescription"),
        }}
      >
        <SettingsCard>
          <div className="space-y-3 p-5">
            {ruleDrafts.length === 0 && (
              <p className="text-caption text-fg-2">
                {t("settings.privacy.rulesEmpty")}
              </p>
            )}
            {ruleDrafts.map((rule, index) => (
              <div
                key={rule.name}
                className="flex flex-wrap items-center gap-2"
              >
                <Input
                  value={rule.pattern}
                  onChange={(event) =>
                    patchRule(index, { pattern: event.target.value })
                  }
                  onBlur={() => commitRules(ruleDrafts)}
                  placeholder={t("settings.privacy.rulePatternPlaceholder")}
                  disabled={!redact.enabled}
                  aria-label={t("settings.privacy.rulePatternPlaceholder")}
                  className="min-w-[220px] flex-1 font-mono"
                />
                <Select
                  value={rule.kind}
                  disabled={!redact.enabled}
                  onValueChange={(value) =>
                    commitRule(index, { kind: value as RedactKind })
                  }
                >
                  <SelectTrigger
                    className="w-[130px]"
                    aria-label={t("settings.privacy.kindsTitle")}
                  >
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {REDACT_KINDS.map((kind) => (
                      <SelectItem key={kind} value={kind}>
                        {kindLabel(kind)}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                <Select
                  value={rule.action ?? "placeholder"}
                  disabled={!redact.enabled}
                  onValueChange={(value) =>
                    commitRule(index, { action: value as RedactAction })
                  }
                >
                  <SelectTrigger
                    className="w-[150px]"
                    aria-label={t("settings.privacy.actionPlaceholder")}
                  >
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {REDACT_ACTIONS.map((action) => (
                      <SelectItem key={action} value={action}>
                        {actionLabel(action)}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                <Button
                  type="button"
                  variant="ghost"
                  size="compact"
                  disabled={!redact.enabled}
                  aria-label={t("settings.privacy.ruleRemove")}
                  onClick={() => deleteRule(index)}
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </Button>
              </div>
            ))}
            <Button
              type="button"
              variant="neutral"
              size="compact"
              disabled={!redact.enabled}
              onClick={addRule}
            >
              <Plus className="h-3.5 w-3.5" />
              {t("settings.privacy.ruleAdd")}
            </Button>
          </div>
        </SettingsCard>
      </SettingsBlock>

      <SettingsBlock
        title={t("settings.privacy.previewTitle")}
        help={{
          title: t("settings.privacy.previewTitle"),
          body: t("settings.privacy.previewDescription"),
        }}
      >
        <SettingsCard>
          <div className="space-y-3 p-5">
            <Textarea
              value={previewInput}
              onChange={(event) => setPreviewInput(event.target.value)}
              placeholder={t("settings.privacy.previewPlaceholder")}
              className="min-h-[100px]"
            />
            <div className="flex items-center gap-2">
              <Button
                type="button"
                variant="neutral"
                size="compact"
                disabled={!previewInput.trim() || previewing}
                onClick={() => void handlePreview()}
              >
                {previewing ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <Play className="h-3.5 w-3.5" />
                )}
                {t("settings.privacy.previewButton")}
              </Button>
              {preview && (
                <span className="text-caption text-fg-2">
                  {t("settings.privacy.previewHits", {
                    hits: preview.hits,
                    placeholders: preview.placeholders,
                  })}
                  {preview.usedModel
                    ? ` · ${t("settings.privacy.previewUsedModel")}`
                    : ""}
                </span>
              )}
            </div>
            {preview && preview.errors.length > 0 && (
              <ul className="space-y-1 rounded-lg border border-danger/40 bg-danger-soft p-3 text-caption text-danger-text">
                {preview.errors.map((error) => (
                  <li key={error}>{error}</li>
                ))}
              </ul>
            )}
            {preview && (
              <pre className="max-h-60 overflow-auto whitespace-pre-wrap break-words rounded-lg border border-border/50 bg-subtle p-3 font-mono text-caption text-fg-1">
                {preview.masked}
              </pre>
            )}
          </div>
        </SettingsCard>
      </SettingsBlock>

      <p className="text-caption text-fg-2">
        {t("settings.privacy.proxyOnly")}
      </p>
    </>
  );
}
