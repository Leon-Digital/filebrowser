import { describe, expect, it, vi } from "vitest";

const { mutations, state, usersApi } = vi.hoisted(() => ({
  mutations: { showPrompt: vi.fn(), closeTopPrompt: vi.fn() },
  state: { user: {}, enforcedUserDefaults: {} },
  usersApi: { create: vi.fn().mockResolvedValue(undefined) },
}));
vi.mock("@/store", () => ({ state, mutations }));
vi.mock("@/store/state.ts", () => ({ state }));
vi.mock("@/store/mutations.ts", () => ({ mutations }));
vi.mock("@/api", () => ({ usersApi, settingsApi: {}, authApi: {}, accessApi: {} }));
vi.mock("@/router/index.ts", () => ({ router: {} }));
vi.mock("@/store/eventBus", () => ({ eventBus: { emit: vi.fn() } }));
vi.mock("@/notify", () => ({ notify: { showError: vi.fn(), showSuccessToast: vi.fn() } }));
vi.mock("@/i18n/index.ts", () => ({ default: { global: { t: (key) => key } } }));
vi.mock("@/utils/auth", () => ({ validateLogin: vi.fn() }));

import UserEdit from "./UserEdit.vue";

function editor(admin = false, base = "/band") {
  const instance = {
    ...UserEdit.data(),
    stateUser: { username: "tom", permissions: { admin }, userManager: true,
      scopes: [{ name: "Shared", scope: base }] },
    isUserManager: !admin,
    selectedSources: [{ name: "Shared", scope: `${base}/chor` }],
    pendingScopeSelectionContextId: "selection",
    pendingScopeSourceName: "Shared",
    emitUserUpdate: vi.fn(),
    syncSessionState: vi.fn(),
  };
  for (const [name, method] of Object.entries(UserEdit.methods)) {
    if (!(name in instance)) instance[name] = method.bind(instance);
  }
  return instance;
}

describe("scoped manager directory selection", () => {
  it("starts new scopes within the manager's own directory", () => {
    const instance = editor();
    instance.selectedSources = [];
    Object.defineProperty(instance, "selectedSourceNames", { get: () => [] });
    UserEdit.computed.selectedSourceNames.set.call(instance, ["Shared"]);
    expect(instance.selectedSources[0].scope).toBe("/band");
  });

  it("opens the picker relative to the manager's scope", () => {
    const instance = editor();
    instance.openScopePicker(instance.selectedSources[0]);
    expect(mutations.showPrompt).toHaveBeenLastCalledWith(expect.objectContaining({
      props: expect.objectContaining({ currentPath: "/chor", currentSource: "Shared" }),
    }));
  });

  it.each([["/", "/band"], ["/chor", "/band/chor"]])(
    "translates picker path %s to delegated path %s", (path, expected) => {
      const instance = editor();
      instance.onPathSelectedFromPicker({ selectionContextId: "selection", path });
      expect(instance.selectedSources[0].scope).toBe(expected);
    },
  );

  it("preserves source-root behavior for an unrestricted manager", () => {
    const instance = editor(false, "/");
    instance.onPathSelectedFromPicker({ selectionContextId: "selection", path: "/chor" });
    expect(instance.selectedSources[0].scope).toBe("/chor");
  });

  it("keeps full administrator behavior when the role flag is also set", () => {
    const instance = editor(true);
    expect(UserEdit.computed.isUserManager.call(instance)).toBe(false);
    expect(instance.sourceScopeBase("Shared")).toBe("/");
    expect(UserEdit.computed.canEditScopes.call(instance)).toBe(true);
  });

  it("keeps the exception's scopes and delete action locked", () => {
    const instance = editor();
    instance.user = { username: "dirk.mueller", managedBy: "tom", permissions: {} };
    instance.isNew = false;
    instance.isManagedTarget = true;
    expect(UserEdit.computed.canEditScopes.call(instance)).toBe(false);
    expect(UserEdit.computed.canDeleteTarget.call(instance)).toBe(false);
  });

  it("does not submit read-only session metadata when creating a user", async () => {
    const instance = editor();
    state.user = instance.stateUser;
    instance.user = { username: "new-member", loginMethod: "password",
      effectiveToolAccess: { activityViewer: true }, declinedDefaultSources: ["Private"] };
    instance.isNew = true;
    instance.canManageUsers = true;
    instance.globalVars = { passwordAvailable: false };
    instance.groupsReady = true;
    instance.applyEditAccountToUser = vi.fn();
    instance.applyProfileUserToFormUser = vi.fn();
    await instance.save({ preventDefault: vi.fn() });
    expect(usersApi.create).toHaveBeenCalled();
    const payload = usersApi.create.mock.calls.at(-1)[0];
    expect(payload).not.toHaveProperty("effectiveToolAccess");
    expect(payload).not.toHaveProperty("declinedDefaultSources");
  });
});
