<template>
  <div class="card-content user-edit-preferences-prompt">
    <UserDefaultsAccountSection
      v-if="session && !isUserManager"
      :enforceable="false"
      :start-collapsed="false"
      :account="editAccount"
      :enforced="enforcedAccount"
      :enforced-permissions="enforcedAccountPermissions"
      :show-require-password-change="session.user?.loginMethod === 'password'"
      respect-enforced-policy
      @account-change="onEditAccountChange"
    />
    <UserProfilePreferences
      v-if="session"
      v-model="profileSections"
      hide-account-options
      :enforced="enforcedPreferences"
      :default-expanded-section="null"
      respect-enforced-policy
      show-extension-inputs
      :show-thumbnail-master="false"
      @change="onPreferenceChange"
    />
  </div>
  <div class="card-actions">
    <button
      type="button"
      class="button button--flat"
      :aria-label="$t('general.close')"
      :title="$t('general.close')"
      @click="closeTopPrompt"
    >
      {{ $t("general.close") }}
    </button>
  </div>
</template>

<script>
import { mutations, state } from "@/store";
import UserDefaultsAccountSection from "@/components/settings/UserDefaultsAccountSection.vue";
import UserProfilePreferences from "@/components/settings/UserProfilePreferences.vue";
import {
  getUserEditSession,
  subscribeUserEditSession,
  updateUserEditSession,
  cloneUserEditSessionValue,
} from "@/utils/userEditSession";
import {
  sectionsFromFlatUser,
  applySectionsToFlatUser,
} from "@/utils/userProfileSections.js";

export default {
  name: "user-edit-preferences",
  components: {
    UserDefaultsAccountSection,
    UserProfilePreferences,
  },
  data() {
    return {
      session: null,
      sessionUnsubscribe: null,
      editAccount: {
        lockPassword: false,
        requirePasswordChange: false,
        disableSettings: false,
        disableUpdateNotifications: false,
        showAdvancedProfile: false,
        permissions: {
          admin: false,
          share: false,
          api: false,
          realtime: false,
        },
      },
    };
  },
  mounted() {
    const session = getUserEditSession();
    this.session = session ? { ...session } : null;
    this.syncEditAccountForm();
    this.sessionUnsubscribe = subscribeUserEditSession((session) => {
      // The session hub mutates its plain object in place. Give Vue a new
      // identity so computed profile sections refresh between successive edits.
      this.session = session ? { ...session } : null;
      this.syncEditAccountForm();
    });
  },
  beforeUnmount() {
    if (this.sessionUnsubscribe) {
      this.sessionUnsubscribe();
      this.sessionUnsubscribe = null;
    }
  },
  computed: {
    isUserManager() {
      return !state.user?.permissions?.admin && !!state.user?.userManager;
    },
    profileSections: {
      get() {
        return sectionsFromFlatUser(this.session?.profileUser || {});
      },
      set(sections) {
        const profileUser = cloneUserEditSessionValue(this.session?.profileUser || {});
        applySectionsToFlatUser(profileUser, sections);
        updateUserEditSession({ profileUser });
      },
    },
    enforcedPreferences() {
      const enforced = state.enforcedUserDefaults || {};
      if (!this.isUserManager) return enforced;
      // These existing options affect confirmation/scripting/debug behavior and
      // are deliberately outside the delegated profile PATCH allowlist.
      return {
        ...enforced,
        listing: { ...enforced.listing, deleteWithoutConfirming: true, newFileTemplate: true },
        fileViewer: { ...enforced.fileViewer, debugOffice: true },
      };
    },
    enforcedAccount() {
      return this.enforcedPreferences.account || {};
    },
    enforcedAccountPermissions() {
      return this.enforcedAccount.permissions || {};
    },
  },
  methods: {
    syncEditAccountForm() {
      const user = this.session?.user || {};
      const permissions = user.permissions || {};
      this.editAccount.lockPassword = !!user.lockPassword;
      this.editAccount.requirePasswordChange = !!user.requirePasswordChange;
      this.editAccount.disableSettings = !!user.disableSettings;
      this.editAccount.disableUpdateNotifications = !!user.disableUpdateNotifications;
      this.editAccount.showAdvancedProfile = !!user.showAdvancedProfile;
      this.editAccount.permissions = {
        admin: !!permissions.admin,
        share: !!permissions.share,
        api: !!permissions.api,
        realtime: !!permissions.realtime,
      };
    },
    persistAccountEdits() {
      if (this.isUserManager || !this.session?.user) {
        return;
      }
      const user = {
        ...this.session.user,
        lockPassword: this.editAccount.lockPassword,
        requirePasswordChange: this.editAccount.requirePasswordChange,
        disableSettings: this.editAccount.disableSettings,
        disableUpdateNotifications: this.editAccount.disableUpdateNotifications,
        showAdvancedProfile: this.editAccount.showAdvancedProfile,
        permissions: {
          ...(this.session.user.permissions || {}),
          ...this.editAccount.permissions,
        },
      };
      const profileUser = cloneUserEditSessionValue(this.session.profileUser || {});
      const sections = sectionsFromFlatUser(profileUser);
      sections.account = {
        ...(sections.account || {}),
        lockPassword: this.editAccount.lockPassword,
        requirePasswordChange: this.editAccount.requirePasswordChange,
        disableSettings: this.editAccount.disableSettings,
        disableUpdateNotifications: this.editAccount.disableUpdateNotifications,
        showAdvancedProfile: this.editAccount.showAdvancedProfile,
        permissions: { ...this.editAccount.permissions },
      };
      applySectionsToFlatUser(profileUser, sections);
      updateUserEditSession({ user, profileUser });
    },
    applyEditAccountField(field, value) {
      const fieldStr = String(field ?? "");
      if (!fieldStr) {
        return;
      }
      if (fieldStr.startsWith("permissions.")) {
        this.editAccount.permissions = {
          ...this.editAccount.permissions,
          [fieldStr.slice("permissions.".length)]: value,
        };
        return;
      }
      this.editAccount[fieldStr] = value;
    },
    onEditAccountChange(field, value) {
      this.applyEditAccountField(field, value);
      this.persistAccountEdits();
    },
    onPreferenceChange() {
      // profileSections setter persists changes
    },
    closeTopPrompt() {
      mutations.closeTopPrompt();
    },
  },
};
</script>
