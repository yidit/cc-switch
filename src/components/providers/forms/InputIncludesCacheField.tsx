import { useTranslation } from "react-i18next";
import { Checkbox } from "@/components/ui/checkbox";
import { HelpTip } from "@/components/ui/help-tip";

interface InputIncludesCacheFieldProps {
  /** 复选框的 id（用于 label htmlFor）。 */
  id: string;
  /** undefined 表示不勾选（按 app 默认口径）。 */
  value: boolean | undefined;
  onChange: (value: boolean) => void;
}

/**
 * 「输入 token 已包含缓存」开关（仅 Claude 系表单）。
 *
 * Anthropic 原生口径下 `input_tokens` 不含缓存，命中数另报 `cache_read_input_tokens`；
 * 但不少兼容中转按 OpenAI 的「总量」口径填 `input_tokens`，同时又照常报命中数，
 * 两份字段相加就把缓存段按全价重复计了一次。勾选后 cc-switch 按「含缓存」计价，
 * 并在落库前把输入换成 fresh 值——统计页、命中率、成本回填因此都不必改动。
 */
export function InputIncludesCacheField({
  id,
  value,
  onChange,
}: InputIncludesCacheFieldProps) {
  const { t } = useTranslation();
  const label = t("providerForm.inputTokensIncludeCache");

  return (
    <div className="space-y-2">
      <label className="flex items-center gap-2 text-sm text-fg-2">
        <Checkbox
          id={id}
          checked={value === true}
          onCheckedChange={(checked) => onChange(checked === true)}
        />
        <span className="flex items-center gap-0.5">
          {label}
          <HelpTip title={label}>
            {t("providerForm.inputTokensIncludeCacheHelp")}
          </HelpTip>
        </span>
      </label>
    </div>
  );
}
