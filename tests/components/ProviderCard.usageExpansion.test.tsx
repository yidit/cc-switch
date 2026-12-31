import { QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { ProviderCard } from "@/components/providers/ProviderCard";
import type { TemplateType } from "@/config/constants";
import { providerUsageKeys } from "@/lib/query/usage";
import type { Provider } from "@/types";
import { createTestQueryClient } from "../utils/testQueryClient";

vi.mock("@/components/providers/ProviderActions", () => ({
  ProviderActions: () => null,
}));
vi.mock("@/components/ProviderIcon", () => ({ ProviderIcon: () => null }));
vi.mock("@/components/UsageFooter", () => ({
  default: ({ inline }: { inline: boolean }) =>
    inline ? null : <div>expanded-plan-details</div>,
}));
vi.mock("@/components/SubscriptionQuotaFooter", () => ({
  default: () => <div>official-subscription-quota</div>,
}));
vi.mock("@/components/CopilotQuotaFooter", () => ({
  default: () => <div>copilot-account-quota</div>,
}));
vi.mock("@/lib/query/failover", () => ({
  useProviderHealth: () => ({ data: undefined }),
}));

function renderCard({
  official = false,
  templateType = "custom",
  enabled = true,
  usageData,
}: {
  official?: boolean;
  templateType?: TemplateType;
  enabled?: boolean;
  usageData?: Record<string, unknown>[];
} = {}) {
  const provider: Provider = {
    id: "cached-usage-provider",
    name: "Usage provider",
    category: official ? "official" : "custom",
    settingsConfig: {
      env: { ANTHROPIC_BASE_URL: "https://example.com" },
    },
    meta: {
      usage_script: { enabled, language: "javascript", code: "", templateType },
    },
  };
  const queryClient = createTestQueryClient();
  // A disabled React Query observer still receives existing cache entries.
  queryClient.setQueryData(
    providerUsageKeys.script(provider.id, "claude"),
    usageData
      ? { success: true, data: usageData }
      : {
          success: true,
          data: [
            { planName: "余额", total: 10, used: 3, remaining: 7, unit: "USD" },
            { planName: "赠送", total: 5, used: 0, remaining: 5, unit: "USD" },
          ],
        },
  );

  render(
    <QueryClientProvider client={queryClient}>
      <ProviderCard
        provider={provider}
        appId="claude"
        isCurrent={true}
        presentation={{ chips: [], buttons: [] }}
        onEdit={vi.fn()}
        onDelete={vi.fn()}
        onConfigureUsage={vi.fn()}
        onOpenWebsite={vi.fn()}
        onDuplicate={vi.fn()}
      />
    </QueryClientProvider>,
  );
  return queryClient;
}

describe("ProviderCard cached usage expansion", () => {
  it("uses the Copilot quota footer without enabling the script query", () => {
    const queryClient = renderCard({ templateType: "github_copilot" });

    expect(screen.getByText("copilot-account-quota")).toBeInTheDocument();
    expect(screen.queryByText("expanded-plan-details")).not.toBeInTheDocument();
    const scriptQuery = queryClient.getQueryCache().find({
      queryKey: providerUsageKeys.script("cached-usage-provider", "claude"),
    });
    expect(scriptQuery?.isDisabled()).toBe(true);
  });

  it("keeps official subscription quota inline despite cached script tiers", () => {
    renderCard({ official: true, templateType: "official_subscription" });

    expect(screen.getByText("official-subscription-quota")).toBeInTheDocument();
    expect(screen.queryByText("expanded-plan-details")).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "收起" }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "展开" }),
    ).not.toBeInTheDocument();
  });

  it.each<Parameters<typeof renderCard>[0]>([
    { official: true },
    { templateType: "official_subscription" },
    { templateType: "token_plan" },
    { enabled: false },
  ])("does not expand ineligible cached usage: %j", (options) => {
    renderCard(options);

    expect(screen.queryByText("expanded-plan-details")).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "收起" }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "展开" }),
    ).not.toBeInTheDocument();
  });

  it("still expands ordinary multi-plan usage and allows collapsing it", async () => {
    const user = userEvent.setup();
    renderCard();

    expect(screen.getByText("expanded-plan-details")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "收起" }));
    expect(screen.queryByText("expanded-plan-details")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "展开" })).toBeInTheDocument();
  });

  it("shows percent tiers inline instead of collapsing them into a plan count", () => {
    // 通用模板按 token_plan 的写法返回多个百分比档时，卡片右侧直接列出各档，
    // 不再显示「3 个套餐」和展开箭头。
    renderCard({
      usageData: [
        {
          planName: "five_hour",
          total: 100,
          used: 20,
          remaining: 80,
          unit: "%",
        },
        {
          planName: "weekly_limit",
          total: 100,
          used: 30,
          remaining: 70,
          unit: "%",
        },
        { planName: "monthly", total: 100, used: 10, remaining: 90, unit: "%" },
      ],
    });

    expect(screen.queryByText("3 个套餐")).not.toBeInTheDocument();
    expect(screen.queryByText("expanded-plan-details")).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "展开" }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "收起" }),
    ).not.toBeInTheDocument();
  });
});
