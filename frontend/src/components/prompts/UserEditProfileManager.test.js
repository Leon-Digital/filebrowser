import { beforeEach, describe, expect, it, vi } from "vitest";
import { createApp, h, nextTick } from "vue";

const { mutations, state, usersApi, notify } = vi.hoisted(() => ({
  mutations: { showPrompt: vi.fn(), closeTopPrompt: vi.fn(), setLoading: vi.fn(), updatePromptTitle: vi.fn() },
  state: { user: {}, sources: { info: {} }, enforcedUserDefaults: {} },
  usersApi: { get: vi.fn(), update: vi.fn() },
  notify: { showError: vi.fn(), showSuccessToast: vi.fn() },
}));
vi.mock("@/store", () => ({ state, mutations }));
vi.mock("@/store/state.ts", () => ({ state }));
vi.mock("@/store/mutations.ts", () => ({ mutations }));
vi.mock("@/api", () => ({ usersApi, settingsApi: {}, authApi: {}, accessApi: {} }));
vi.mock("@/router/index.ts", () => ({ router: {} }));
vi.mock("@/store/eventBus", () => ({ eventBus: { emit: vi.fn() } }));
vi.mock("@/notify", () => ({ notify }));
vi.mock("@/i18n/index.ts", () => ({ default: { global: { t: (key) => key } } }));
vi.mock("@/utils/auth", () => ({ validateLogin: vi.fn() }));

import UserEdit from "./UserEdit.vue";
import Preferences from "./UserEditPreferences.vue";
import { createUserEditSession, getUserEditSession, destroyUserEditSession } from "@/utils/userEditSession.js";

function instance(component, overrides = {}) {
  const vm = { ...component.data(), $t: (key) => key, ...overrides };
  for (const [name, method] of Object.entries(component.methods || {})) vm[name] = method.bind(vm);
  for (const [name, computed] of Object.entries(component.computed || {})) {
    if (name in overrides) continue;
    Object.defineProperty(vm, name, typeof computed === "function"
      ? { get: computed.bind(vm) }
      : { get: computed.get.bind(vm), set: computed.set?.bind(vm) });
  }
  return vm;
}

beforeEach(() => {
  vi.clearAllMocks();
  destroyUserEditSession();
  state.user = { username: "tom", permissions: { admin: false }, userManager: true,
    managedSources: ["Shared"], scopes: [{ name: "Shared", scope: "/band", permissions: { view: true, download: true } }] };
  state.enforcedUserDefaults = { ui: { themeColor: true } };
});

describe("delegated profile editing", () => {
  it("retains consecutive edits across Vue render ticks in the mounted preferences dialog", async () => {
    createUserEditSession({ user: { username: "member", permissions: {} },
      profileUser: { locale: "de", darkMode: true, promptRightCloseButton: false } });
    const host = document.createElement("div");
    document.body.appendChild(host);
    // Exercise the real parent's computed v-model and mounted session listener.
    // A standard child emits successive snapshots, just like UserProfilePreferences.
    const ProfileForm = {
      props: ["modelValue"], emits: ["update:modelValue", "change"],
      render() {
        const change = (section, field, value) => {
          this.$emit("update:modelValue", { ...this.modelValue,
            [section]: { ...this.modelValue[section], [field]: value } });
          this.$emit("change", { section, field });
        };
        return h("div", [
          h("button", { "data-profile": "dark", onClick: () => change("ui", "darkMode", false) }, "light"),
          h("button", { "data-profile": "locale", onClick: () => change("ui", "locale", "en") }, "English"),
          h("button", { "data-profile": "close", onClick: () => change("listing", "promptRightCloseButton", true) }, "right"),
        ]);
      },
    };
    const app = createApp({ ...Preferences, components: { ...Preferences.components, UserProfilePreferences: ProfileForm } });
    app.config.globalProperties.$t = (key) => key;
    try {
      app.mount(host);
      await nextTick();
      for (const field of ["dark", "locale", "close"]) {
        host.querySelector(`[data-profile="${field}"]`).click();
        await nextTick();
      }
      expect(getUserEditSession().profileUser).toEqual(expect.objectContaining({
        darkMode: false, locale: "en", promptRightCloseButton: true,
      }));
    } finally {
      app.unmount();
      host.remove();
    }
  });

  it.each(["member", "dirk.mueller"])("saves and reloads %s through the existing preferences session", async (username) => {
    let stored = { username, managedBy: username === "member" ? "tom" : "", loginMethod: "password",
      locale: "en", darkMode: false, permissions: { admin: false, api: false, realtime: false },
      scopes: [{ name: "Shared", scope: "/band/chor", permissions: { view: true, download: true, modify: false, create: false, delete: false },
        quota: { id: "fixed", limitBytes: 12345, meter: "index_scope" } }] };
    const original = JSON.parse(JSON.stringify(stored));
    usersApi.get.mockImplementation(async () => JSON.parse(JSON.stringify(stored)));
    usersApi.update.mockImplementation(async (payload, fields) => {
      for (const field of fields) stored[field] = JSON.parse(JSON.stringify(payload[field]));
    });
    const vm = instance(UserEdit, { targetUsername: username, globalVars: { passwordAvailable: true } });
    await vm.fetchData();
    await vm.initializeForm();
    await vm.loadGroups();
    vm.openPreferencesPrompt();
    expect(getUserEditSession().targetUsername).toBe(username);
    const prefs = instance(Preferences, { session: getUserEditSession() });
    const sections = prefs.profileSections;
    prefs.profileSections = { ...sections, ui: { ...sections.ui, locale: "de", darkMode: true },
      sidebar: { ...sections.sidebar, showTools: false } };
    vm.applySessionState(getUserEditSession());
    await vm.save({ preventDefault: vi.fn() });
    expect(notify.showError).not.toHaveBeenCalled();
    expect(usersApi.update).toHaveBeenLastCalledWith(expect.objectContaining({ username, locale: "de" }),
      expect.arrayContaining(["locale", "darkMode", "showToolsInSidebar"]));
    expect(usersApi.update.mock.calls.at(-1)[1]).not.toEqual(expect.arrayContaining(["newFileTemplate"]));
    for (const field of ["deleteWithoutConfirming", "debugOffice", "newFileTemplate", "permissions", "managedBy", "userManager", "scopes"]) {
      expect(usersApi.update.mock.calls.at(-1)[1]).not.toContain(field);
    }
    expect(stored.scopes).toEqual(original.scopes);
    expect(stored.managedBy).toBe(original.managedBy);
    expect(stored.permissions).toEqual(original.permissions);
    vm.sessionUnsubscribe?.();
    destroyUserEditSession();
    const loaded = instance(UserEdit, { targetUsername: username, globalVars: { passwordAvailable: true } });
    await loaded.fetchData();
    expect(loaded.profileUser.locale).toBe("de");
    expect(loaded.profileUser.darkMode).toBe(true);
    expect(loaded.profileUser.showToolsInSidebar).toBe(false);
  });

  it("keeps security/debug/template controls locked and prevents account edits", () => {
    const prefs = instance(Preferences, { session: { user: { permissions: { admin: false } } } });
    expect(prefs.enforcedPreferences.ui.themeColor).toBe(true);
    expect(prefs.enforcedPreferences.listing.deleteWithoutConfirming).toBe(true);
    expect(prefs.enforcedPreferences.listing.newFileTemplate).toBe(true);
    expect(prefs.enforcedPreferences.fileViewer.debugOffice).toBe(true);
    prefs.editAccount.permissions.admin = true;
    prefs.persistAccountEdits();
    expect(prefs.session.user.permissions.admin).toBe(false);
    state.user.permissions.admin = true;
    expect(prefs.isUserManager).toBe(false);
    expect(prefs.enforcedPreferences).toBe(state.enforcedUserDefaults);
  });
});
