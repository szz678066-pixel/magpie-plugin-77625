import { V1_URL } from "./lib/api.mjs";
import { ICON } from "./lib/icon.mjs";
import {
  DEFAULT_LIMITS,
  MODEL_LIMITS,
  normalizeModel,
  staticModels,
} from "./lib/models.mjs";
import {
  PROVIDER_ID,
  beijingDate,
  formatCredits,
  hasSession,
  limitsFor,
  listModels,
  loginWithCookieFlow,
  loginWithPasswordFlow,
  refreshAuth,
  resolveApiKey,
  runCheckin,
  runUsage,
  safeError,
  usageFrom,
  ensureSession,
  nextBeijingMidnightMs,
} from "./lib/session.mjs";
import { fetchMe } from "./lib/api.mjs";
import { openLoginWindowViaChrome, collectSessionCookieViaCdp } from "./lib/browser-login.mjs";

// Injectable for sandbox tests (never starts a real browser when mocked).
let browserLoginOps = {
  openWindow: openLoginWindowViaChrome,
  collect: collectSessionCookieViaCdp,
};

const FALLBACK_MODELS = staticModels();

function success(fields) {
  const { type: _savedType, ...rest } = fields ?? {};
  return { type: "success", ...rest };
}

function failed(error) {
  return { type: "failed", error: safeError(error) };
}

export const SevenSevenAuthPlugin = async (input = {}) => {
  const { client, magpie } = input;
  return {
  config: async (cfg) => {
    cfg.provider ??= {};
    cfg.provider[PROVIDER_ID] ??= {
      name: "77625路由站",
      icon: ICON,
      npm: "@ai-sdk/openai-compatible",
      api: V1_URL,
      models: staticModels(),
    };
  },

  auth: {
    provider: PROVIDER_ID,
    icon: ICON,
    maxConcurrency: 2,

    methods: [
      {
        type: "oauth",
        label: "浏览器登录（独立 Chrome 自动获取会话）",
        async authorize(_inputs, ctx = {}) {
          const signal = ctx?.signal;
          let handle;
          try {
            handle = await browserLoginOps.openWindow(signal);
          } catch (error) {
            return { type: "failed", error: `无法启动独立 Chrome：${safeError(error)}` };
          }
          return {
            method: "auto",
            url: "",
            opened: true,
            instructions: "已在独立 Chrome 窗口打开 77625 登录页。请在该窗口完成登录（含 Cloudflare 验证），成功后插件会自动接手。",
            async callback() {
              try {
                const found = await browserLoginOps.collect({
                  port: handle.port,
                  isClosed: () => handle.win?.child?.exitCode !== null && handle.win?.child?.exitCode !== undefined,
                  signal,
                  verifyMe: (cookie) => fetchMe({ cookie }),
                });
                const cookie = found?.cookieHeader || found?.cookie;
                const { auth } = await loginWithCookieFlow({
                  cookie,
                  apiKey: "",
                });
                return success(auth);
              } catch (error) {
                return failed(error);
              } finally {
                try { await handle.close(); } catch {}
              }
            },
          };
        },
      },
      {
        type: "oauth",
        label: "账号登录（自动续期）",
        prompts: [
          {
            type: "text",
            key: "username",
            message: "77625 用户名",
            placeholder: "站点登录用户名",
          },
          {
            type: "password",
            key: "password",
            message: "77625 密码",
          },
          {
            type: "password",
            key: "apiKey",
            message: "聊天 API Key（可留空，留空自动创建）",
            placeholder: "sk-…",
          },
          {
            type: "text",
            key: "keyGroup",
            message: "密钥分组（可留空，默认第一个可用分组）",
            placeholder: "分组名称",
          },
        ],
        async authorize(inputs = {}) {
          const params = {
            username: inputs.username,
            password: inputs.password,
            apiKey: inputs.apiKey,
            keyGroup: inputs.keyGroup,
          };
          // Magpie's OAuth flow always calls callback() after authorize(); do
          // the network work there so a slow site does not look like a hang
          // in the sign-in dialog.
          return {
            method: "auto",
            url: "",
            opened: true,
            instructions: "正在完成 77625 登录…",
            async callback() {
              try {
                const { auth } = await loginWithPasswordFlow(params);
                return success(auth);
              } catch (error) {
                return failed(error);
              }
            },
          };
        },
      },
      {
        type: "oauth",
        label: "浏览器会话 Cookie（不保存密码）",
        prompts: [
          {
            type: "password",
            key: "cookie",
            message: "浏览器 Cookie 头",
            placeholder: "name=value; name2=value2",
          },
          {
            type: "password",
            key: "apiKey",
            message: "聊天 API Key（可留空，留空自动创建）",
            placeholder: "sk-…",
          },
          {
            type: "text",
            key: "keyGroup",
            message: "密钥分组（可留空，默认第一个可用分组）",
            placeholder: "分组名称",
          },
        ],
        async authorize(inputs = {}) {
          const params = {
            cookie: inputs.cookie,
            apiKey: inputs.apiKey,
            keyGroup: inputs.keyGroup,
          };
          return {
            method: "auto",
            url: "",
            opened: true,
            instructions: "正在完成 77625 登录…",
            async callback() {
              try {
                const { auth } = await loginWithCookieFlow(params);
                return success(auth);
              } catch (error) {
                return failed(error);
              }
            },
          };
        },
      },
      {
        type: "api",
        label: "仅 API Key（不签到、不查积分）",
        placeholder: "sk-…",
      },
    ],

    async loader(getAuth) {
      const auth = await getAuth();
      const apiKey = auth?.type === "api" ? auth.key : auth?.apiKey;
      return {
        baseURL: V1_URL,
        apiKey: typeof apiKey === "string" && apiKey ? apiKey : undefined,
      };
    },

    async refresh(auth) {
      return refreshAuth(auth);
    },

    async usage(getAuth) {
      let auth;
      try {
        auth = await getAuth();
      } catch (error) {
        return { error: safeError(error) };
      }
      try {
        return await runUsage(auth, { client, hostScoped: true, magpie });
      } catch (error) {
        if (error?.signIn) throw error;
        return { error: safeError(error) };
      }
    },

    async checkin(getAuth) {
      let auth;
      try {
        auth = await getAuth();
      } catch {
        return { outcome: "failed", signIn: "kept", until: Date.now() + 30 * 60_000, message: "无法读取账号登录信息" };
      }
      try {
        const r = await runCheckin(auth, { client, hostScoped: true, magpie });
        return { ...r, until: r?.until || nextBeijingMidnightMs() };
      } catch (error) {
        // Never throw bare signIn:"expired" from checkin: Go checkinBudgetFailed turns a
        // thrown error into outcome:"failed" with NO until (retried every 30 min even
        // after signing out). Return a settled outcome carrying signIn + until instead.
        if (error?.signIn === "expired") {
          return {
            outcome: "inactive",
            signIn: "expired",
            until: nextBeijingMidnightMs(),
            message: `77625 登录已失效，请重新登录：${safeError(error)}`,
          };
        }
        const status = Number(error?.status ?? 0);
        if (error?.cfChallenge || status === 403) {
          return {
            outcome: "captcha",
            signIn: "kept",
            until: Date.now() + 6 * 3600_000,
            message: `签到触发安全验证或拦截：${safeError(error)}`.slice(0, 240),
          };
        }
        if (status === 429 || error?.code === "rate_limited") {
          const secs = Math.max(1800, Number(error?.retryAfter) || 1800);
          return { outcome: "failed", signIn: "kept", until: Date.now() + secs * 1000, message: safeError(error) };
        }
        return { outcome: "failed", signIn: "kept", until: Date.now() + 3600_000, message: safeError(error) };
      }
    },
  },

  provider: {
    id: PROVIDER_ID,
    async models(provider, { auth } = {}) {
      try {
        const dynamic = await listModels(auth, { client, magpie });
        return dynamic ?? provider?.models ?? FALLBACK_MODELS;
      } catch (error) {
        if (error?.signIn) throw error;
        return provider?.models ?? FALLBACK_MODELS;
      }
    },
  },
  };
};

// Test hook: never export helper functions besides the plugin itself, or the
// Magpie loader will treat each one as a plugin.
export const _internal = {
  PROVIDER_ID,
  V1_URL,
  MODEL_LIMITS,
  DEFAULT_LIMITS,
  FALLBACK_MODELS,
  staticModels,
  normalizeModel,
  beijingDate,
  formatCredits,
  hasSession,
  limitsFor,
  listModels,
  loginWithCookieFlow,
  loginWithPasswordFlow,
  refreshAuth,
  resolveApiKey,
  runCheckin,
  runUsage,
  safeError,
  usageFrom,
  ensureSession,
  nextBeijingMidnightMs,
  setBrowserLoginOps(overrides = {}) {
    if (overrides) Object.assign(browserLoginOps, overrides);
  },
  resetBrowserLoginOps() {
    browserLoginOps = {
      openWindow: openLoginWindowViaChrome,
      collect: collectSessionCookieViaCdp,
    };
  },
};

export default SevenSevenAuthPlugin;