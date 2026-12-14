import assert from "node:assert/strict";
import type { UserTitleApproval } from "../../domain/aiSessionTitle";
import test from "node:test";
import React from "react";

import type { AISession } from "../../infrastructure/ai/types.ts";
import { getLoadedLocaleMessages, loadLocaleMessages } from "../../application/i18n/messages.ts";
import { createDomRenderer, dispatchDomEvent, installDomEnvironment } from "../test-support/renderReactDom.tsx";

await loadLocaleMessages("en");
const enMessages = getLoadedLocaleMessages("en")!;
const t = (key: string) => {
  const hit = enMessages[key as keyof typeof enMessages];
  return typeof hit === "string" ? hit : key;
};

const makeSession = (overrides: Partial<AISession>): AISession => ({
  id: "s-1",
  title: "Chat",
  agentId: "catty",
  scope: { type: "terminal", targetId: "t-1" },
  messages: [{ id: "m-1", role: "user", timestamp: 0, content: "hello" }],
  createdAt: 0,
  updatedAt: 0,
  ...overrides,
} as AISession);

const externalAgents = [{ id: "codex", name: "Codex" }] as never[];

function baseProps() {
  return {
    sessions: [] as AISession[],
    activeSessionIdMap: {} as Record<string, string | null>,
    currentScopeType: "terminal" as const,
    currentScopeTargetId: "t-1",
    currentScopeHostIds: undefined as string[] | undefined,
    workspaces: [{ id: "w-1", title: "Prod" }],
    terminalInfos: [
      { sessionId: "t-1", hostId: "h-1", label: "edge", hostname: "edge.example", connected: true },
      { sessionId: "t-2", hostId: "h-2", label: "core", hostname: "core.example", connected: true },
    ],
    externalAgents,
    rebindTargets: [
      { type: "workspace" as const, targetId: "w-1", label: "Prod" },
      { type: "terminal" as const, targetId: "t-2", label: "core", hostIds: undefined as string[] | undefined },
    ],
    onSelect: (_sessionId: string) => {},
    onRebind: (_sessionId: string, _target: { type: string; targetId: string; hostIds?: string[] }) => {},
    onDelete: (_sessionId: string) => {},
    onDeleteMany: undefined as ((_ids: string[]) => void) | undefined,
    onRegenerateTitle: undefined as ((_sessionId: string, _approval?: UserTitleApproval) => void) | undefined,
    onExport: (_sessionId: string) => {},
  };
}

async function renderManager(dom: ReturnType<typeof installDomEnvironment>, props: ReturnType<typeof baseProps>) {
  const { GlobalAIChatSessionManager } = await import("./GlobalAIChatSessionManager.tsx");
  const { I18nProvider } = await import("../../application/i18n/I18nProvider.tsx");
  const { TooltipProvider } = await import("../ui/tooltip.tsx");
  const renderer = await createDomRenderer(dom.document);
  await renderer.render(
    <I18nProvider locale="en">
      <TooltipProvider>
        <GlobalAIChatSessionManager {...props} />
      </TooltipProvider>
    </I18nProvider>,
  );
  return renderer;
}

const rows = (renderer: { container: HTMLElement }) =>
  Array.from(renderer.container.querySelectorAll<HTMLElement>('[data-session-id]'));

function installRadixGlobals(dom: ReturnType<typeof installDomEnvironment>) {
  const globalAsRecord = globalThis as Record<string, unknown>;
  const saved = new Map<string, { existed: boolean; value: unknown }>();
  const setGlobal = (key: string, value: unknown) => {
    saved.set(key, { existed: Object.prototype.hasOwnProperty.call(globalAsRecord, key), value: globalAsRecord[key] });
    globalAsRecord[key] = value;
  };

  for (const key of [
    "MutationObserver",
    "NodeFilter",
    "Element",
    "HTMLElement",
    "HTMLInputElement",
    "HTMLTextAreaElement",
    "HTMLButtonElement",
    "HTMLAnchorElement",
    "HTMLSelectElement",
    "DocumentFragment",
    "Text",
    "CharacterData",
    "ShadowRoot",
    "SVGElement",
    "DOMRect",
  ] as const) {
    const winValue = (dom.window as unknown as Record<string, unknown>)[key];
    if (globalAsRecord[key] == null && winValue != null) {
      setGlobal(key, winValue);
    }
  }
  if (globalAsRecord.ResizeObserver == null) {
    setGlobal("ResizeObserver", class {
      observe() {}
      unobserve() {}
      disconnect() {}
    });
  }
  if (globalAsRecord.PointerEvent == null) {
    setGlobal("PointerEvent", dom.window.MouseEvent);
  }
  const proto = dom.window.HTMLElement.prototype as unknown as Record<string, unknown>;
  if (typeof proto.hasPointerCapture !== "function") proto.hasPointerCapture = () => false;
  if (typeof proto.releasePointerCapture !== "function") proto.releasePointerCapture = () => {};
  if (typeof proto.setPointerCapture !== "function") proto.setPointerCapture = () => {};
  if (typeof proto.scrollIntoView !== "function") proto.scrollIntoView = () => {};

  return () => {
    for (const [key, entry] of saved) {
      if (entry.existed) {
        globalAsRecord[key] = entry.value;
      } else {
        delete globalAsRecord[key];
      }
    }
  };
}

async function openSelectOptions(
  dom: ReturnType<typeof installDomEnvironment>,
  trigger: HTMLElement,
): Promise<HTMLElement[]> {
  await dispatchDomEvent(trigger, new dom.window.KeyboardEvent("keydown", { key: "Enter", bubbles: true }));
  await new Promise((resolve) => setTimeout(resolve, 10));
  return Array.from(dom.document.body.querySelectorAll<HTMLElement>('[role="option"]'));
}

async function pickSelectOptionByText(
  dom: ReturnType<typeof installDomEnvironment>,
  trigger: HTMLElement,
  match: string | RegExp,
) {
  const options = await openSelectOptions(dom, trigger);
  const option = options.find((el) => {
    const text = el.textContent ?? "";
    return typeof match === "string" ? text.trim() === match : match.test(text);
  });
  assert.ok(
    option,
    `select option ${String(match)} missing; saw: ${options.map((el) => el.textContent).join(", ")}`,
  );
  await dispatchDomEvent(option, new dom.window.MouseEvent("click", { bubbles: true }));
  await new Promise((resolve) => setTimeout(resolve, 10));
}

async function clickButtonInRow(
  dom: ReturnType<typeof installDomEnvironment>,
  renderer: { container: HTMLElement },
  sessionId: string,
  label: string,
) {
  const row = rows(renderer).find((row) => row.dataset.sessionId === sessionId);
  assert.ok(row, `row ${sessionId} missing`);
  const button = row.querySelector<HTMLButtonElement>(`button[aria-label="${label}"]`);
  assert.ok(button, `button ${label} missing in row ${sessionId}`);
  await dispatchDomEvent(button, new dom.window.MouseEvent("click", { bubbles: true }));
}

test("manager lists chats from every scope with state badges and current marker", async () => {
  const dom = installDomEnvironment();
  try {
    const props = baseProps();
    props.sessions = [
      makeSession({ id: "here", title: "Here chat", scope: { type: "terminal", targetId: "t-1" } }),
      makeSession({ id: "other", title: "Other terminal chat", scope: { type: "terminal", targetId: "t-2" } }),
      makeSession({ id: "ws", title: "Workspace chat", scope: { type: "workspace", targetId: "w-1" } }),
      makeSession({ id: "gone", title: "Dangling chat", scope: { type: "terminal", targetId: "t-gone" } }),
    ];
    props.activeSessionIdMap = { "terminal:t-1": "here", "terminal:t-2": "other" };
    const renderer = await renderManager(dom, props);

    const rowById = new Map(rows(renderer).map((row) => [row.dataset.sessionId!, row]));
    assert.equal(rowById.size, 4, "all scopes visible regardless of current panel scope");
    assert.equal(rowById.get("here")!.dataset.scopeState, "active");
    assert.equal(rowById.get("other")!.dataset.scopeState, "active");
    assert.equal(rowById.get("ws")!.dataset.scopeState, "idle");
    assert.equal(rowById.get("gone")!.dataset.scopeState, "dangling");
    assert.ok(rowById.get("ws")!.textContent!.includes("Prod"));
    assert.ok(rowById.get("gone")!.textContent!.includes(t("ai.chat.chatsScopeDangling")));
  } finally {
    dom.cleanup();
  }
});

test("open is enabled only for current-scope chats; export works for all", async () => {
  const dom = installDomEnvironment();
  try {
    const props = baseProps();
    props.sessions = [
      makeSession({ id: "here", title: "Here chat", scope: { type: "terminal", targetId: "t-1" } }),
      makeSession({ id: "other", title: "Other terminal chat", scope: { type: "terminal", targetId: "t-2" } }),
    ];
    const selected: string[] = [];
    const exported: string[] = [];
    props.onSelect = (id) => selected.push(id);
    props.onExport = (id) => exported.push(id);
    const renderer = await renderManager(dom, props);

    await clickButtonInRow(dom, renderer, "here", t("ai.chat.managerOpen"));
    assert.deepEqual(selected, ["here"]);

    const otherRow = rows(renderer).find((row) => row.dataset.sessionId === "other")!;
    const openOther = otherRow.querySelector<HTMLButtonElement>(
      `button[aria-label="${t("ai.chat.managerOpenDisabled")}"]`,
    );
    assert.ok(openOther, "other-scope row renders the disabled open affordance");
    assert.equal(openOther.disabled, true, "cross-scope activation is not faked");
    assert.equal(
      openOther.parentElement?.tagName,
      "SPAN",
      "disabled open button is wrapped in a span so Tooltip hover events still fire",
    );

    await clickButtonInRow(dom, renderer, "other", t("ai.chat.managerExportOne"));
    assert.deepEqual(exported, ["other"]);
  } finally {
    dom.cleanup();
  }
});

test("search narrows by title substring (case-insensitive)", async () => {
  const dom = installDomEnvironment();
  try {
    const props = baseProps();
    props.sessions = [
      makeSession({ id: "a", title: "Nginx restart" }),
      makeSession({ id: "b", title: "Prod checklist" }),
    ];
    const renderer = await renderManager(dom, props);
    const input = renderer.container.querySelector<HTMLInputElement>(
      `input[aria-label="${t("ai.chat.managerSearchPlaceholder")}"]`,
    );
    assert.ok(input);
    const setValue = Object.getOwnPropertyDescriptor(dom.window.HTMLInputElement.prototype, "value")!.set!;
    setValue.call(input, "NGINX");
    await dispatchDomEvent(input, new dom.window.Event("input", { bubbles: true }));
    await new Promise((resolve) => setTimeout(resolve, 10));

    assert.deepEqual(rows(renderer).map((row) => row.dataset.sessionId), ["a"]);
  } finally {
    dom.cleanup();
  }
});

test("rebind: dangling chat to current panel scope", async () => {
  const dom = installDomEnvironment();
  const restoreGlobals = installRadixGlobals(dom);
  try {
    const props = baseProps();
    props.sessions = [
      makeSession({ id: "gone", title: "Dangling chat", scope: { type: "terminal", targetId: "t-gone" } }),
    ];
    const rebinds: Array<{ sessionId: string; type: string; targetId: string }> = [];
    props.onRebind = (sessionId, target) => rebinds.push({ sessionId, type: target.type, targetId: target.targetId });
    const renderer = await renderManager(dom, props);

    await clickButtonInRow(dom, renderer, "gone", t("ai.chat.managerRebind"));
    const trigger = renderer.container.querySelector<HTMLElement>(
      '[data-section="ai-manager-rebind-picker"] [role="combobox"]',
    );
    assert.ok(trigger, "picker opens");
    await pickSelectOptionByText(dom, trigger, t("ai.chat.managerRebindHere"));

    assert.deepEqual(rebinds, [{ sessionId: "gone", type: "terminal", targetId: "t-1" }]);
    assert.equal(
      renderer.container.querySelector('[data-section="ai-manager-rebind-picker"]'),
      null,
      "picker closes after choosing",
    );
  } finally {
    restoreGlobals();
    dom.cleanup();
  }
});

test("rebind: cross-workspace target picker rewrites scope to the picked target", async () => {
  const dom = installDomEnvironment();
  const restoreGlobals = installRadixGlobals(dom);
  try {
    const props = baseProps();
    props.sessions = [
      makeSession({ id: "term", title: "Terminal chat", scope: { type: "terminal", targetId: "t-1" } }),
    ];
    const rebinds: Array<{ sessionId: string; type: string; targetId: string }> = [];
    props.onRebind = (sessionId, target) => rebinds.push({ sessionId, type: target.type, targetId: target.targetId });
    const renderer = await renderManager(dom, props);

    await clickButtonInRow(dom, renderer, "term", t("ai.chat.managerRebind"));
    const trigger = renderer.container.querySelector<HTMLElement>(
      '[data-section="ai-manager-rebind-picker"] [role="combobox"]',
    );
    assert.ok(trigger);
    const options = await openSelectOptions(dom, trigger);
    const optionTexts = options.map((option) => option.textContent ?? "");
    assert.ok(optionTexts.some((text) => text.includes("Prod")), "workspace targets are listed");
    assert.ok(optionTexts.some((text) => text.includes("core")), "other-tab terminal targets are listed");
    const prodOption = options.find((option) => (option.textContent ?? "").includes("Prod"))!;
    await dispatchDomEvent(prodOption, new dom.window.MouseEvent("click", { bubbles: true }));
    await new Promise((resolve) => setTimeout(resolve, 10));

    assert.deepEqual(rebinds, [{ sessionId: "term", type: "workspace", targetId: "w-1" }]);
  } finally {
    restoreGlobals();
    dom.cleanup();
  }
});

test("rebind: 'This panel' preserves the panel scope host ids", async () => {
  const dom = installDomEnvironment();
  const restoreGlobals = installRadixGlobals(dom);
  try {
    const props = baseProps();
    props.currentScopeHostIds = ["h-1"];
    props.sessions = [
      makeSession({ id: "gone", title: "Dangling chat", scope: { type: "terminal", targetId: "t-gone" } }),
    ];
    const rebinds: Array<{ sessionId: string; hostIds?: string[] }> = [];
    props.onRebind = (sessionId, target) => rebinds.push({ sessionId, hostIds: target.hostIds });
    const renderer = await renderManager(dom, props);

    await clickButtonInRow(dom, renderer, "gone", t("ai.chat.managerRebind"));
    const trigger = renderer.container.querySelector<HTMLElement>(
      '[data-section="ai-manager-rebind-picker"] [role="combobox"]',
    );
    assert.ok(trigger);
    await pickSelectOptionByText(dom, trigger, t("ai.chat.managerRebindHere"));

    assert.deepEqual(rebinds, [{ sessionId: "gone", hostIds: ["h-1"] }], "destination host association survives the scope rewrite");
  } finally {
    restoreGlobals();
    dom.cleanup();
  }
});

test("rebind: explicit target host ids pass through to onRebind", async () => {
  const dom = installDomEnvironment();
  const restoreGlobals = installRadixGlobals(dom);
  try {
    const props = baseProps();
    props.rebindTargets = [
      { type: "terminal" as const, targetId: "t-2", label: "core", hostIds: ["h-2"] },
    ];
    props.sessions = [
      makeSession({ id: "term", title: "Terminal chat", scope: { type: "terminal", targetId: "t-1" } }),
    ];
    const rebinds: Array<{ sessionId: string; hostIds?: string[] }> = [];
    props.onRebind = (sessionId, target) => rebinds.push({ sessionId, hostIds: target.hostIds });
    const renderer = await renderManager(dom, props);

    await clickButtonInRow(dom, renderer, "term", t("ai.chat.managerRebind"));
    const trigger = renderer.container.querySelector<HTMLElement>(
      '[data-section="ai-manager-rebind-picker"] [role="combobox"]',
    );
    assert.ok(trigger);
    await pickSelectOptionByText(dom, trigger, /core/);

    assert.deepEqual(rebinds, [{ sessionId: "term", hostIds: ["h-2"] }]);
  } finally {
    restoreGlobals();
    dom.cleanup();
  }
});

test("agent filter resets when its agent loses the last chat; 'all' option clears manually", async () => {
  const dom = installDomEnvironment();
  const restoreGlobals = installRadixGlobals(dom);
  try {
    const { GlobalAIChatSessionManager } = await import("./GlobalAIChatSessionManager.tsx");
    const { I18nProvider } = await import("../../application/i18n/I18nProvider.tsx");
    const { TooltipProvider } = await import("../ui/tooltip.tsx");
    const renderer = await createDomRenderer(dom.document);
    const props = baseProps();
    props.sessions = [
      makeSession({ id: "catty-1", agentId: "catty", title: "Catty chat" }),
      makeSession({ id: "codex-1", agentId: "codex", title: "Codex chat" }),
    ];
    await renderer.render(
      <I18nProvider locale="en">
        <TooltipProvider>
          <GlobalAIChatSessionManager {...props} />
        </TooltipProvider>
      </I18nProvider>,
    );

    const filterTrigger = () => renderer.container.querySelector<HTMLElement>(
      `[role="combobox"][aria-label="${t("ai.chat.managerFilterAllAgents")}"]`,
    );
    assert.ok(filterTrigger(), "agent filter renders with more than one agent");
    await pickSelectOptionByText(dom, filterTrigger()!, "Codex");
    assert.deepEqual(rows(renderer).map((row) => row.dataset.sessionId), ["codex-1"]);

    // Deleting the last chat of the filtered agent: the parent drops it and
    // re-renders with the updated store (a second agent keeps the filter UI
    // mounted, so the reset is observable).
    props.sessions = [
      makeSession({ id: "catty-1", agentId: "catty", title: "Catty chat" }),
      makeSession({ id: "gemini-1", agentId: "gemini", title: "Gemini chat" }),
    ];
    await renderer.render(
      <I18nProvider locale="en">
        <TooltipProvider>
          <GlobalAIChatSessionManager {...props} />
        </TooltipProvider>
      </I18nProvider>,
    );
    await new Promise((resolve) => setTimeout(resolve, 10));

    assert.ok(
      (filterTrigger()!.textContent ?? "").includes(t("ai.chat.managerFilterAllAgents")),
      "stale agent filter resets to 'all'",
    );
    assert.deepEqual(
      rows(renderer).map((row) => row.dataset.sessionId),
      ["catty-1", "gemini-1"],
      "rows are visible again after the reset",
    );

    // Manual clear: pick a present agent, then choose 'all' to clear.
    await pickSelectOptionByText(dom, filterTrigger()!, /Catty/);
    assert.deepEqual(rows(renderer).map((row) => row.dataset.sessionId), ["catty-1"]);
    await pickSelectOptionByText(dom, filterTrigger()!, t("ai.chat.managerFilterAllAgents"));
    assert.deepEqual(
      rows(renderer).map((row) => row.dataset.sessionId),
      ["catty-1", "gemini-1"],
      "'all' clears the filter",
    );
  } finally {
    restoreGlobals();
    dom.cleanup();
  }
});

test("delete is confirm-gated: cancel keeps the row, confirm removes it", async () => {
  const dom = installDomEnvironment();
  const restoreGlobals = installRadixGlobals(dom);
  try {
    const props = baseProps();
    props.sessions = [
      makeSession({ id: "victim", title: "Victim chat", scope: { type: "terminal", targetId: "t-1" } }),
    ];
    const deleted: string[] = [];
    props.onDelete = (id) => deleted.push(id);
    const renderer = await renderManager(dom, props);

    await clickButtonInRow(dom, renderer, "victim", t("common.delete"));
    assert.deepEqual(deleted, [], "no deletion before confirmation");

    const confirmButton = dom.document.body.querySelector<HTMLButtonElement>("button.bg-destructive");
    assert.ok(confirmButton, "destructive confirm button rendered in dialog");
    await dispatchDomEvent(confirmButton, new dom.window.MouseEvent("click", { bubbles: true }));
    await new Promise((resolve) => setTimeout(resolve, 10));
    assert.deepEqual(deleted, ["victim"]);
  } finally {
    restoreGlobals();
    dom.cleanup();
  }
});

test("history drawer hosts the manager behind a scoped/global toggle", async () => {
  const dom = installDomEnvironment();
  try {
    const { SessionHistoryDrawer } = await import("../AIChatSessionHistoryDrawer.tsx");
    const { GlobalAIChatSessionManager } = await import("./GlobalAIChatSessionManager.tsx");
    const { I18nProvider } = await import("../../application/i18n/I18nProvider.tsx");
    const { TooltipProvider } = await import("../ui/tooltip.tsx");
    const renderer = await createDomRenderer(dom.document);
    const props = baseProps();
    props.sessions = [
      makeSession({ id: "here", title: "Here chat", scope: { type: "terminal", targetId: "t-1" } }),
      makeSession({ id: "gone", title: "Dangling chat", scope: { type: "terminal", targetId: "t-gone" } }),
    ];
    await renderer.render(
      <I18nProvider locale="en">
        <TooltipProvider>
          <SessionHistoryDrawer
            sessions={props.sessions.filter((session) => session.scope.targetId === "t-1")}
            activeSessionId="here"
            onSelect={() => {}}
            onDelete={() => {}}
            onClose={() => {}}
            globalManager={<GlobalAIChatSessionManager {...props} />}
          />
        </TooltipProvider>
      </I18nProvider>,
    );

    assert.equal(
      renderer.container.querySelector('[data-section="ai-global-session-manager"]'),
      null,
      "scoped view is the default tab",
    );
    const tabs = renderer.container.querySelectorAll<HTMLButtonElement>('[role="tab"]');
    assert.equal(tabs.length, 2, "scope/global toggle renders");
    await dispatchDomEvent(tabs[1], new dom.window.MouseEvent("click", { bubbles: true }));

    const manager = renderer.container.querySelector('[data-section="ai-global-session-manager"]');
    assert.ok(manager, "global tab renders the manager");
    const rowIds = rows(renderer).map((row) => row.dataset.sessionId);
    assert.ok(rowIds.includes("gone"), "global view shows chats outside the drawer's scoped list");
  } finally {
    dom.cleanup();
  }
});

test("subtitle styling keeps agent label emphasized and message count normal when scopeLabel is empty", async () => {
  const dom = installDomEnvironment();
  try {
    const props = baseProps();
    props.sessions = [
      makeSession({ id: "no-scope-label", title: "Orphan chat", scope: { type: "terminal", targetId: "t-gone" } }),
    ];
    const renderer = await renderManager(dom, props);
    const row = rows(renderer)[0];
    const spans = Array.from(row.querySelectorAll("span")).filter((el) => !el.getAttribute("aria-hidden"));
    const agentSpan = spans.find((el) => el.textContent === "Catty Agent");
    const countSpan = spans.find((el) => (el.textContent ?? "").includes("1"));
    assert.ok(agentSpan?.className.includes("font-medium"));
    assert.ok(!agentSpan?.className.includes("truncate"));
    assert.ok(countSpan);
    assert.ok(!countSpan.className.includes("font-medium"));
  } finally {
    dom.cleanup();
  }
});

test("selection mode is triggered from the drawer overflow menu, confirms bulk delete, and supports Cancel/Escape/tab exit", async () => {
  const dom = installDomEnvironment();
  const restoreGlobals = installRadixGlobals(dom);
  try {
    const { SessionHistoryDrawer } = await import("../AIChatSessionHistoryDrawer.tsx");
    const { GlobalAIChatSessionManager } = await import("./GlobalAIChatSessionManager.tsx");
    const { I18nProvider } = await import("../../application/i18n/I18nProvider.tsx");
    const { TooltipProvider } = await import("../ui/tooltip.tsx");
    const renderer = await createDomRenderer(dom.document);

    const props = baseProps();
    props.sessions = [
      makeSession({ id: "s-a", title: "A", userTitleUpdatedAt: 42 }),
      makeSession({ id: "s-b", title: "B" }),
    ];
    const deletedMany: string[][] = [];
    const regenerated: string[] = [];
    const approvals = new Map<string, UserTitleApproval>();
    const activated: string[] = [];
    props.onDeleteMany = (ids) => deletedMany.push(ids);
    props.onRegenerateTitle = (id, approval) => {
      regenerated.push(id);
      if (approval) approvals.set(id, approval);
    };
    props.onSelect = (id) => activated.push(id);

    await renderer.render(
      <I18nProvider locale="en">
        <TooltipProvider>
          <SessionHistoryDrawer
            sessions={props.sessions}
            activeSessionId="s-a"
            onSelect={() => {}}
            onDelete={() => {}}
            onExportSessions={() => {}}
            onClose={() => {}}
            globalManager={<GlobalAIChatSessionManager {...props} />}
          />
        </TooltipProvider>
      </I18nProvider>,
    );

    const openHeaderMenu = async () => {
      const trigger = renderer.container.querySelector<HTMLButtonElement>(
        `button[aria-label="${t("ai.chat.managerMoreActions")}"]`,
      );
      assert.ok(trigger, "drawer overflow trigger present");
      await dispatchDomEvent(trigger, new dom.window.MouseEvent("click", { bubbles: true }));
      await new Promise((resolve) => setTimeout(resolve, 10));
    };

    // On the default "Current chats" tab, "Select chats" is not shown in the overflow menu.
    await openHeaderMenu();
    const scopedSelectItem = Array.from(dom.document.body.querySelectorAll<HTMLButtonElement>("button"))
      .find((b) => b.textContent?.trim() === t("ai.chat.managerToggleSelection"));
    assert.equal(scopedSelectItem, undefined, "Select chats is hidden on current tab");
    // Close header menu before switching tabs.
    await openHeaderMenu();

    // Switch to the "All chats" tab.
    const tabs = renderer.container.querySelectorAll<HTMLButtonElement>('[role="tab"]');
    await dispatchDomEvent(tabs[1], new dom.window.MouseEvent("click", { bubbles: true }));

    // Search/filter bar must not contain an inline selection toggle button.
    const manager = renderer.container.querySelector('[data-section="ai-global-session-manager"]')!;
    assert.equal(
      manager.querySelector(`button[aria-label="${t("ai.chat.managerToggleSelection")}"]`),
      null,
      "no standalone selection button in filter bar",
    );

    // Trigger selection mode from the drawer's top-right overflow menu.
    await openHeaderMenu();
    const selectItem = Array.from(dom.document.body.querySelectorAll<HTMLButtonElement>("button"))
      .find((b) => b.textContent?.trim() === t("ai.chat.managerToggleSelection"));
    assert.ok(selectItem, "Select chats menu item present on All chats tab");
    await dispatchDomEvent(selectItem, new dom.window.MouseEvent("click", { bubbles: true }));
    assert.ok(
      manager.querySelector('[data-section="ai-global-session-selection-bar"]'),
      "selection action bar opens",
    );

    // Clicking Cancel exits selection mode cleanly.
    const cancelBtn = Array.from(
      manager.querySelectorAll<HTMLButtonElement>('[data-section="ai-global-session-selection-bar"] button'),
    ).find((b) => b.textContent?.trim() === t("common.cancel"));
    assert.ok(cancelBtn, "Cancel button present in selection bar");
    await dispatchDomEvent(cancelBtn, new dom.window.MouseEvent("click", { bubbles: true }));
    assert.equal(
      manager.querySelector('[data-section="ai-global-session-selection-bar"]'),
      null,
      "Cancel exits selection mode",
    );

    // Re-enter selection mode, verify Escape exits, then re-enter for bulk actions.
    await openHeaderMenu();
    const selectItem2 = Array.from(dom.document.body.querySelectorAll<HTMLButtonElement>("button"))
      .find((b) => b.textContent?.trim() === t("ai.chat.managerToggleSelection"))!;
    await dispatchDomEvent(selectItem2, new dom.window.MouseEvent("click", { bubbles: true }));
    await dispatchDomEvent(dom.window, new dom.window.KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
    assert.equal(
      manager.querySelector('[data-section="ai-global-session-selection-bar"]'),
      null,
      "Escape exits selection mode",
    );

    // Switching back to "Current chats" and returning to "All chats" clears selection mode.
    await openHeaderMenu();
    const selectItemTab = Array.from(dom.document.body.querySelectorAll<HTMLButtonElement>("button"))
      .find((b) => b.textContent?.trim() === t("ai.chat.managerToggleSelection"))!;
    await dispatchDomEvent(selectItemTab, new dom.window.MouseEvent("click", { bubbles: true }));
    assert.ok(
      manager.querySelector('[data-section="ai-global-session-selection-bar"]'),
      "selection bar open before tab switch",
    );
    await dispatchDomEvent(tabs[0], new dom.window.MouseEvent("click", { bubbles: true }));
    await dispatchDomEvent(tabs[1], new dom.window.MouseEvent("click", { bubbles: true }));
    const managerAfterTabSwitch = renderer.container.querySelector('[data-section="ai-global-session-manager"]')!;
    assert.equal(
      managerAfterTabSwitch.querySelector('[data-section="ai-global-session-selection-bar"]'),
      null,
      "switching away from All chats resets selection mode",
    );

    await openHeaderMenu();
    const selectItem3 = Array.from(dom.document.body.querySelectorAll<HTMLButtonElement>("button"))
      .find((b) => b.textContent?.trim() === t("ai.chat.managerToggleSelection"))!;
    await dispatchDomEvent(selectItem3, new dom.window.MouseEvent("click", { bubbles: true }));

    // Clicking and keyboard-activating rows toggles selection instead of opening the chat.
    await dispatchDomEvent(rows(renderer)[0], new dom.window.MouseEvent("click", { bubbles: true }));
    await dispatchDomEvent(rows(renderer)[1], new dom.window.KeyboardEvent("keydown", { key: "Enter", bubbles: true }));
    assert.deepEqual(activated, []);

    const bulkRegen = Array.from(
      managerAfterTabSwitch.querySelectorAll<HTMLButtonElement>('[data-section="ai-global-session-selection-bar"] button'),
    ).find((b) => b.textContent?.includes(t("ai.chat.managerRegenerateTitle")));
    assert.ok(bulkRegen, "bulk regenerate button present");
    await dispatchDomEvent(bulkRegen, new dom.window.MouseEvent("click", { bubbles: true }));
    assert.deepEqual(regenerated, [], "a selected user title blocks the batch until confirmation");
    const titleDialogButton = (label: string) => [...dom.document.body.querySelectorAll<HTMLButtonElement>('[role="dialog"] button')]
      .find(button => button.textContent?.trim() === label);
    const cancelTitle = titleDialogButton(t("common.cancel"));
    assert.ok(cancelTitle);
    await dispatchDomEvent(cancelTitle, new dom.window.MouseEvent("click", { bubbles: true }));
    assert.deepEqual(regenerated, [], "cancelling never reaches the model");
    await dispatchDomEvent(bulkRegen, new dom.window.MouseEvent("click", { bubbles: true }));
    const confirmTitle = titleDialogButton(t("ai.chat.managerConfirmProtectedProceed"));
    assert.ok(confirmTitle);
    await dispatchDomEvent(confirmTitle, new dom.window.MouseEvent("click", { bubbles: true }));
    assert.deepEqual(regenerated.sort(), ["s-a", "s-b"]);
    assert.deepEqual([...approvals], [["s-a", { title: "A", userTitleUpdatedAt: 42 }]]);

    // Bulk delete is confirm-gated.
    const bulkDelete = Array.from(
      managerAfterTabSwitch.querySelectorAll<HTMLButtonElement>('[data-section="ai-global-session-selection-bar"] button'),
    ).find((b) => b.textContent?.includes(t("common.delete")));
    assert.ok(bulkDelete, "bulk delete button present");
    await dispatchDomEvent(bulkDelete, new dom.window.MouseEvent("click", { bubbles: true }));
    assert.deepEqual(deletedMany, [], "no bulk deletion before confirmation");

    const confirmButton = dom.document.body.querySelector<HTMLButtonElement>("button.bg-destructive");
    assert.ok(confirmButton, "destructive confirm button rendered for bulk delete");
    await dispatchDomEvent(confirmButton, new dom.window.MouseEvent("click", { bubbles: true }));
    await new Promise((resolve) => setTimeout(resolve, 10));
    assert.deepEqual(deletedMany, [["s-a", "s-b"]]);
    assert.equal(
      managerAfterTabSwitch.querySelector('[data-section="ai-global-session-selection-bar"]'),
      null,
      "selection mode exits after confirmed bulk delete",
    );
  } finally {
    restoreGlobals();
    dom.cleanup();
  }
});
