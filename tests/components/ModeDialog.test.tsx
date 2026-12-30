import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import type { ComponentProps } from "react";
import type { Provider } from "@/types";
import { ModeDialog } from "@/components/providers/mode/ModeDialog";

vi.mock("@/lib/frontendLogger", () => ({ logFrontendInfo: vi.fn() }));

const provider = (id: string, name: string) =>
  ({ id, name, settingsConfig: {} }) as Provider;

const renderExit = (
  overrides: Partial<ComponentProps<typeof ModeDialog>> = {},
) => {
  const props: ComponentProps<typeof ModeDialog> = {
    app: "claude",
    state: { kind: "exit" },
    active: "route",
    routingOn: true,
    providers: [provider("kimi", "Kimi"), provider("deepseek", "DeepSeek")],
    directId: "kimi",
    eligibleIds: ["kimi", "deepseek"],
    defaultPick: "deepseek",
    stackMembers: [],
    onClose: vi.fn(),
    onEnter: vi.fn(),
    onExit: vi.fn().mockResolvedValue(undefined),
    onSwitchDirect: vi.fn(),
    ...overrides,
  };
  render(<ModeDialog {...props} />);
  return props;
};

describe("ModeDialog exit", () => {
  it("asks before going back to direct and closes after confirming", async () => {
    const props = renderExit();

    expect(screen.getByText("mode.dialog.exitTitle")).toBeInTheDocument();
    expect(props.onExit).not.toHaveBeenCalled();

    fireEvent.click(
      screen.getByRole("button", { name: "mode.dialog.confirmDirect" }),
    );

    await waitFor(() => expect(props.onClose).toHaveBeenCalled());
    expect(props.onExit).toHaveBeenCalledWith(undefined);
  });

  it("passes the provider to use after going back to direct", async () => {
    const props = renderExit({
      state: { kind: "exit", useProviderId: "deepseek" },
    });

    fireEvent.click(
      screen.getByRole("button", { name: "mode.dialog.confirmDirect" }),
    );

    await waitFor(() => expect(props.onExit).toHaveBeenCalledWith("deepseek"));
  });

  it("keeps the dialog open and shows the error when leaving fails", async () => {
    const props = renderExit({
      onExit: vi.fn().mockRejectedValue(new Error("write failed")),
    });

    fireEvent.click(
      screen.getByRole("button", { name: "mode.dialog.confirmDirect" }),
    );

    expect(await screen.findByRole("alert")).toHaveTextContent("write failed");
    expect(props.onClose).not.toHaveBeenCalled();
  });

  it("gives Claude Desktop its own notes: restart, no file, no failover", () => {
    renderExit({ app: "claude-desktop" });

    expect(
      screen.getByText("mode.dialog.desktopRouteNoteRestart"),
    ).toBeInTheDocument();
    expect(
      screen.getByText("mode.dialog.desktopExitNoteRouteKept"),
    ).toBeInTheDocument();
    expect(
      screen.queryByText("mode.dialog.exitNoteFile"),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByText("mode.dialog.exitNoteRouteKept"),
    ).not.toBeInTheDocument();
  });

  it("tells Claude Desktop where the aggregated models go when leaving it", () => {
    renderExit({ app: "claude-desktop", active: "stack" });

    expect(
      screen.getByText("mode.dialog.desktopLeaveStackNote"),
    ).toBeInTheDocument();
    expect(
      screen.queryByText("mode.dialog.leaveStackNote"),
    ).not.toBeInTheDocument();
  });

  it("does nothing on cancel", () => {
    const props = renderExit();

    fireEvent.click(screen.getByRole("button", { name: "common.cancel" }));

    expect(props.onClose).toHaveBeenCalled();
    expect(props.onExit).not.toHaveBeenCalled();
  });
});

describe("ModeDialog — Pi", () => {
  const piProvider = (id: string, api: string) =>
    ({
      id,
      name: id,
      settingsConfig: { baseUrl: `https://${id}.test`, apiKey: "sk", api },
    }) as Provider;

  const renderEnter = (
    overrides: Partial<ComponentProps<typeof ModeDialog>> = {},
  ) => {
    const props: ComponentProps<typeof ModeDialog> = {
      app: "pi",
      state: { kind: "enter", target: "route" },
      active: "direct",
      routingOn: true,
      providers: [
        piProvider("relay", "openai-completions"),
        piProvider("messages", "anthropic-messages"),
      ],
      directId: null,
      eligibleIds: ["relay", "messages"],
      defaultPick: "relay",
      stackMembers: [],
      onClose: vi.fn(),
      onEnter: vi.fn().mockResolvedValue(undefined),
      onExit: vi.fn().mockResolvedValue(undefined),
      onSwitchDirect: vi.fn(),
      ...overrides,
    };
    render(<ModeDialog {...props} />);
    return props;
  };

  it("says only the routed entry is rewritten and Pi needs a restart", () => {
    renderEnter();

    expect(
      screen.getByText("mode.dialog.piRouteNoteWrite"),
    ).toBeInTheDocument();
    expect(
      screen.getByText("mode.dialog.piRouteNoteRestart"),
    ).toBeInTheDocument();
    // 不是切换式的「改写了整个文件」
    expect(
      screen.queryByText("mode.dialog.routeNoteFile"),
    ).not.toBeInTheDocument();
  });

  it("leaves providers of another protocol out of the aggregation", () => {
    renderEnter({
      state: { kind: "enter", target: "stack" },
      stackMembers: [
        { id: "relay", name: "relay", models: 1 },
        { id: "messages", name: "messages", models: 1 },
      ],
    });

    // messages 与默认那家（relay）协议不同：列出名字并说明暂不发布
    expect(
      screen.getByText("mode.dialog.piStackNoteOtherProtocol"),
    ).toBeInTheDocument();
    expect(screen.getByText("mode.dialog.stackNoteEmpty")).toBeInTheDocument();
  });

  it("counts same-protocol members in the aggregation", () => {
    renderEnter({
      state: { kind: "enter", target: "stack" },
      providers: [
        piProvider("relay", "openai-completions"),
        piProvider("backup", "openai-completions"),
      ],
      eligibleIds: ["relay", "backup"],
      stackMembers: [
        { id: "relay", name: "relay", models: 1 },
        { id: "backup", name: "backup", models: 2 },
      ],
    });

    expect(
      screen.getByText("mode.dialog.piStackNoteMembers"),
    ).toBeInTheDocument();
    expect(
      screen.queryByText("mode.dialog.piStackNoteOtherProtocol"),
    ).not.toBeInTheDocument();
  });

  it("warns that leaving Aggregation drops the ccs-pi- models", () => {
    renderEnter({
      active: "stack",
      state: { kind: "enter", target: "route" },
    });

    expect(
      screen.getByText("mode.dialog.piLeaveStackNote"),
    ).toBeInTheDocument();
  });

  it("restores only the routed entry when going back to direct", () => {
    renderExit({
      app: "pi",
      state: { kind: "exit" },
      active: "route",
    });

    expect(screen.getByText("mode.dialog.exitNoteFile")).toBeInTheDocument();
    expect(
      screen.getByText("mode.dialog.piRouteNoteRestart"),
    ).toBeInTheDocument();
  });
});
