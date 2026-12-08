import { QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import UsageFooter, { toQuotaTier } from "@/components/UsageFooter";
import { usageKeys } from "@/lib/query/usage";
import type { Provider, UsageResult } from "@/types";
import { createTestQueryClient } from "../utils/testQueryClient";

function renderFooter(result: UsageResult) {
  const provider: Provider = {
    id: "zhipu",
    name: "Zhipu GLM",
    settingsConfig: {
      env: { ANTHROPIC_BASE_URL: "https://open.bigmodel.cn/api/anthropic" },
    },
    meta: {
      usage_script: {
        enabled: true,
        language: "javascript",
        code: "",
        templateType: "token_plan",
      },
    },
  };
  const queryClient = createTestQueryClient();
  queryClient.setQueryData(usageKeys.script(provider.id, "claude"), result);
  return render(
    <QueryClientProvider client={queryClient}>
      <UsageFooter
        provider={provider}
        providerId={provider.id}
        appId="claude"
        usageEnabled={true}
      />
    </QueryClientProvider>,
  );
}

describe("UsageFooter token plan", () => {
  // 智谱按量账户没有 Coding Plan 时，后端回落成账户余额（#8465）
  it("shows a balance when the token plan query falls back to the account balance", () => {
    renderFooter({
      success: true,
      data: [{ planName: "Zhipu GLM", remaining: 14.68, unit: "CNY" }],
    });

    expect(screen.getByText("Zhipu GLM")).toBeInTheDocument();
    expect(screen.getByText("quota.balance")).toBeInTheDocument();
    expect(screen.queryByText("quota.failed")).not.toBeInTheDocument();
  });

  it("keeps rendering percentage tiers for plan accounts", () => {
    renderFooter({
      success: true,
      data: [
        {
          planName: "five_hour",
          total: 100,
          used: 20,
          remaining: 80,
          unit: "%",
        },
      ],
    });

    expect(screen.queryByText("quota.balance")).not.toBeInTheDocument();
    expect(screen.queryByText("Zhipu GLM")).not.toBeInTheDocument();
  });

  // 通用模板只给 remaining 时也要按 remaining 换算已用，不能当成 0 显示「剩余 100%」。
  it("derives the used share from remaining when a script omits used", () => {
    expect(
      toQuotaTier({
        planName: "five_hour",
        total: 100,
        remaining: 5,
        unit: "%",
      }).utilization,
    ).toBe(95);
    // 给了 used 就以 used 为准
    expect(
      toQuotaTier({
        planName: "five_hour",
        total: 100,
        used: 20,
        remaining: 80,
        unit: "%",
      }).utilization,
    ).toBe(20);
    // 两者都没有时按 0 处理，不出现 NaN
    expect(toQuotaTier({ planName: "five_hour", unit: "%" }).utilization).toBe(
      0,
    );
  });
});
