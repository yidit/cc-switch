import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { QueryClientProvider } from "@tanstack/react-query";
import { describe, expect, it, vi } from "vitest";
import { ProviderForm } from "@/components/providers/forms/ProviderForm";
import { createTestQueryClient } from "../utils/testQueryClient";

vi.mock("@/components/JsonEditor", () => ({
  default: ({ value }: { value: string }) => (
    <textarea readOnly value={value} />
  ),
}));

/**
 * 输入口径开关（Claude 系表单）：勾选后写 meta，取消勾选要连同旧值一起删掉，
 * 否则用户取消勾选后保存，库里仍留着 true，计价会继续按「含缓存」走。
 */
describe("provider input token cache semantics", () => {
  const renderClaudeForm = (initialMeta: Record<string, unknown>) => {
    const submit = vi.fn();
    const utils = render(
      <QueryClientProvider client={createTestQueryClient()}>
        <ProviderForm
          appId="claude"
          providerId="relay"
          initialData={{
            name: "Relay",
            settingsConfig: {
              env: {
                ANTHROPIC_AUTH_TOKEN: "test",
                ANTHROPIC_BASE_URL: "https://example.com",
              },
            },
            meta: initialMeta,
          }}
          submitLabel="save-provider"
          onSubmit={submit}
          onCancel={vi.fn()}
        />
      </QueryClientProvider>,
    );
    return { submit, ...utils };
  };

  it("writes the flag when ticked", async () => {
    const { submit, container } = renderClaudeForm({ isPartner: true });
    // 高级区默认折叠，开关在其中；测试环境未加载语言包，按钮名是原始 i18n key
    fireEvent.click(
      screen.getByRole("button", {
        name: /providerForm\.advancedOptionsToggle/,
      }),
    );
    const checkbox = await waitFor(() => {
      const found = container.querySelector<HTMLInputElement>(
        "#claude-input-includes-cache",
      );
      if (!found) throw new Error("checkbox not rendered yet");
      return found;
    });

    fireEvent.click(checkbox);
    fireEvent.click(screen.getByRole("button", { name: "save-provider" }));
    await waitFor(() => expect(submit).toHaveBeenCalledOnce());
    expect(submit.mock.calls[0][0].meta.inputTokensIncludeCache).toBe(true);
    // 不相关的元数据必须原样保留
    expect(submit.mock.calls[0][0].meta.isPartner).toBe(true);
  });

  it("drops the flag when unticked", async () => {
    const { submit } = renderClaudeForm({ inputTokensIncludeCache: true });
    // 已有值时高级区自动展开，复选框应当直接可见
    const checkbox = await waitFor(() => {
      const found = document.querySelector<HTMLInputElement>(
        "#claude-input-includes-cache",
      );
      if (!found) throw new Error("checkbox not rendered yet");
      return found;
    });
    expect(checkbox.checked).toBe(true);

    fireEvent.click(checkbox);
    fireEvent.click(screen.getByRole("button", { name: "save-provider" }));
    await waitFor(() => expect(submit).toHaveBeenCalledOnce());
    expect(submit.mock.calls[0][0].meta).not.toHaveProperty(
      "inputTokensIncludeCache",
    );
  });

  it("is not shown on official cards", async () => {
    const { container } = render(
      <QueryClientProvider client={createTestQueryClient()}>
        <ProviderForm
          appId="claude"
          providerId="official"
          initialData={{
            name: "Claude Official",
            category: "official",
            settingsConfig: { env: {} },
          }}
          submitLabel="save-provider"
          onSubmit={vi.fn()}
          onCancel={vi.fn()}
        />
      </QueryClientProvider>,
    );
    await screen.findByRole("button", { name: "save-provider" });
    expect(container.querySelector("#claude-input-includes-cache")).toBeNull();
  });
});
