import {
  ApiError,
  createKey,
  fetchAccountModels,
  fetchKeyGroups,
  fetchMe,
  fetchStats,
  fetchV1Models,
  loginWithPassword,
  normalizeCookieInput,
  postCheckin,
  validateApiKey,
  mergeSetCookies,
  FALLBACK_SESSION_TTL_MS,
} from "./api.mjs";
import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import {
  isFree,
  limitsFor,
  modelsFromAccount,
  modelsFromOpenAI,
  normalizeModel,
  staticModels,
} from "./models.mjs";

export const PROVIDER_ID = "77625";
export const BEIJING_UTC_OFFSET_MS = 8 * 60 * 60 * 1000;

export function hasSession(auth) {
  return auth?.type === "oauth" && typeof auth.access === "string" && auth.access.length > 0;
}

export function formatCredits(value) {
  const number = Number(value);
  if (!Number.isFinite(number)) return String(value ?? "0");
  return number.toLocaleString("zh-CN", { maximumFractionDigits: 2 });
}

export function beijingDate(now = Date.now()) {
  return new Date(now + BEIJING_UTC_OFFSET_MS).toISOString().slice(0, 10);
}

export function safeError(error) {
  if (error?.cfChallenge) {
    return "站点触发了 Cloudflare 人机验证。请在浏览器完成验证后，改用「浏览器会话 Cookie」登录。";
  }
  const message =
    (typeof error?.detail === "string" && error.detail) ||
    (typeof error?.message === "string" && error.message) ||
    "请求失败";
  return message.slice(0, 300);
}

function withSignInExpired(error) {
  const wrapped = error instanceof Error ? error : new ApiError(String(error));
  wrapped.signIn = "expired";
  return wrapped;
}

function resolveExactSlotPath(auth, env = process.env, preferredKey = "") {
  if (!auth || typeof auth !== "object") return null;
  const cfgDir = env.MAGPIE_CONFIG_DIR || join(homedir(), ".config", "magpie");
  try {
    const raw = JSON.parse(readFileSync(join(cfgDir, "plugin-auth.json"), "utf8")) || {};
    const keys = Object.keys(raw)
      .filter((k) => k === PROVIDER_ID || k.startsWith(PROVIDER_ID + "#"))
      .sort((a, b) => (a === PROVIDER_ID ? -1 : b === PROVIDER_ID ? 1 : a < b ? -1 : 1));
    // NOTE: host client.auth.set ignores path.account and writes keyFor(path.id).
    // `key` is still used for exact identity verification against the intended slot.
    const toPath = (k) => (k === PROVIDER_ID ? { id: PROVIDER_ID } : { id: PROVIDER_ID, account: k.slice(PROVIDER_ID.length + 1) });
    const matchesWho = (rec) => {
      if (!rec || typeof rec !== "object") return false;
      const whoA = String(auth.username || auth.accountId || "");
      const whoB = String(rec.username || rec.accountId || "");
      if (whoA && whoB && whoA !== whoB) return false;
      if (auth.username && rec.username && auth.username !== rec.username) return false;
      return true;
    };
    // 0) exact current sub-slot key resolved by magpie.account(keyFor) when identity matches
    if (preferredKey && (preferredKey === PROVIDER_ID || preferredKey.startsWith(PROVIDER_ID + "#")) && raw[preferredKey]) {
      if (matchesWho(raw[preferredKey])) return toPath(preferredKey);
    }
    // 1) exact cookie / access match
    for (const k of keys) {
      const rec = raw[k];
      if (rec && typeof rec === "object" && auth.access && rec.access === auth.access && matchesWho(rec)) return toPath(k);
    }
    // 2) same username/accountId AND same password refresh (unique per account)
    const accId = String(auth.accountId || "");
    for (const k of keys) {
      const rec = raw[k];
      if (!rec || typeof rec !== "object") continue;
      const sameUser = auth.username && rec.username === auth.username;
      const sameAcc = accId && String(rec.accountId || "") === accId;
      if ((sameUser || sameAcc) && auth.refresh && rec.refresh === auth.refresh) return toPath(k);
    }
    // 3) only ONE slot for this provider at all and identity matches -> safe to write
    if (keys.length === 1 && matchesWho(raw[keys[0]])) return toPath(keys[0]);
  } catch {}
  return null;
}

async function saveAuth(client, auth, oldAuth, hostScoped = false, magpie = undefined) {
  if (!client?.auth?.set || !auth) return false;
  let preferredKey = "";
  try {
    if (typeof magpie?.account === "function") preferredKey = String(magpie.account(PROVIDER_ID) || "");
  } catch {}
  const probe = auth || oldAuth;
  const slotPath = resolveExactSlotPath(probe, process.env, preferredKey)
    || (oldAuth ? resolveExactSlotPath(oldAuth, process.env, preferredKey) : null);
  if (!slotPath) {
    // Without an identifiable sub-slot, only write when we are on the main slot (or
    // preferredKey is unknown and hostScoped confirms ALS binding). Never overwrite
    // main slot on behalf of an unidentified sub-account.
    if (hostScoped && (!preferredKey || preferredKey === PROVIDER_ID)) {
      try {
        await client.auth.set({ path: { id: PROVIDER_ID }, body: { ...auth, type: "oauth" } });
        return true;
      } catch { return false; }
    }
    return false;
  }
  const targetKey = slotPath.account ? `${slotPath.id}#${slotPath.account}` : slotPath.id;
  // host client.auth.set ignores path.account and uses keyFor(id). Only issue that call
  // when the slot it will actually write (keyFor(id) inside ALS scope) equals targetKey,
  // or when running outside any ALS sub-scope on a uniquely matched slot.
  if (preferredKey && preferredKey !== targetKey) return false;
  try {
    await client.auth.set({ path: slotPath, body: { ...auth, type: "oauth" } });
    return true;
  } catch {
    return false;
  }
}

export async function resolveApiKey({ cookie, providedKey, keyGroup, fetchImpl, signal }) {
  const key = String(providedKey ?? "").trim();
  if (key) {
    try {
      await validateApiKey({ key, fetchImpl, signal });
    } catch (error) {
      if (error?.status === 401) {
        throw new ApiError("API Key 无效（站点返回 401）", { status: 401, code: "bad_key" });
      }
      throw error;
    }
    return { apiKey: key, keyName: "pasted", keyGroup: String(keyGroup ?? "").trim() };
  }

  const groups = await fetchKeyGroups({ cookie, fetchImpl, signal });
  const wanted = String(keyGroup ?? "").trim();
  let group;
  if (wanted) {
    group = groups.find((item) => item?.name === wanted);
    if (!group) {
      throw new ApiError(`找不到分组「${wanted}」；可用分组：${groups.map((item) => item?.name).filter(Boolean).join("、") || "无"}`, {
        code: "bad_group",
      });
    }
    if (group.allowed === false) {
      throw new ApiError(`分组「${wanted}」不允许创建密钥`, { code: "bad_group" });
    }
  } else {
    group = groups.find((item) => item?.allowed !== false);
  }
  if (!group?.name) {
    throw new ApiError("账号没有可创建密钥的分组；请先在站点创建密钥，再粘贴到登录框", {
      code: "no_group",
    });
  }

  const created = await createKey({
    cookie,
    name: "magpie",
    group: group.name,
    fetchImpl,
    signal,
  });
  return {
    apiKey: created.key,
    keyName: "magpie",
    keyId: created.id,
    keyGroup: group.name,
    warning: created.warning,
  };
}

export async function loginWithPasswordFlow({
  username,
  password,
  apiKey,
  keyGroup,
  fetchImpl,
  signal,
}) {
  const { cookieHeader, expiresAt } = await loginWithPassword({
    username,
    password,
    fetchImpl,
    signal,
  });
  const me = await fetchMe({ cookie: cookieHeader, fetchImpl, signal });
  const key = await resolveApiKey({
    cookie: cookieHeader,
    providedKey: apiKey,
    keyGroup,
    fetchImpl,
    signal,
  });
  return {
    auth: {
      type: "oauth",
      access: cookieHeader,
      refresh: password,
      expires: expiresAt > Date.now() + 60000 ? expiresAt : Date.now() + FALLBACK_SESSION_TTL_MS,
      sessionExpires: expiresAt > Date.now() + 60000 ? expiresAt : Date.now() + FALLBACK_SESSION_TTL_MS,
      username: me?.username || username,
      accountId: me?.username || username,
      ...key,
    },
    me,
  };
}

export async function loginWithCookieFlow({
  cookie,
  apiKey,
  keyGroup,
  fetchImpl,
  signal,
}) {
  const normalized = normalizeCookieInput(cookie);
  const me = await fetchMe({ cookie: normalized, fetchImpl, signal });
  const key = await resolveApiKey({
    cookie: normalized,
    providedKey: apiKey,
    keyGroup,
    fetchImpl,
    signal,
  });
  return {
    auth: {
      type: "oauth",
      access: normalized,
      // Magpie's OAuth save path keys off the presence of `refresh`; an empty
      // string keeps this as an OAuth account without enabling auto-renewal.
      refresh: "",
      expires: 0,
      sessionExpires: 0,
      username: me?.username || "77625",
      accountId: me?.username || "77625",
      ...key,
    },
    me,
  };
}

function defaultSessionTtl() {
  return Date.now() + FALLBACK_SESSION_TTL_MS;
}

async function refreshSession(auth, { fetchImpl, signal } = {}) {
  if (!auth?.refresh || !auth?.username) return undefined;
  try {
    const { cookieHeader, expiresAt } = await loginWithPassword({
      username: auth.username,
      password: auth.refresh,
      fetchImpl,
      signal,
    });
    const me = await fetchMe({ cookie: cookieHeader, fetchImpl, signal });
    const exp = Number(expiresAt) > Date.now() + 60000 ? expiresAt : defaultSessionTtl();
    return {
      me,
      fields: {
        access: cookieHeader,
        refresh: auth.refresh,
        expires: exp,
        sessionExpires: exp,
        username: me?.username || auth.username,
        accountId: auth.accountId || me?.username || auth.username,
        // preserve chat API key and group fields
        ...(auth.apiKey ? { apiKey: auth.apiKey } : {}),
        ...(auth.keyName ? { keyName: auth.keyName } : {}),
        ...(auth.keyId !== undefined ? { keyId: auth.keyId } : {}),
        ...(auth.keyGroup ? { keyGroup: auth.keyGroup } : {}),
      },
    };
  } catch (error) {
    // 401 from the login endpoint itself means the saved password/credential was
    // rejected by the site (not a transient 5xx/429). Gate on !cfChallenge.
    if (error?.status === 401 && !error?.cfChallenge && error?.code !== "rate_limited") {
      throw withSignInExpired(error);
    }
    throw error;
  }
}

const refreshInFlight = new Map();

function refreshKey(auth) {
  return `${auth?.username || auth?.accountId || ""}|${auth?.refresh ? String(auth.refresh).slice(0, 12) : ""}`;
}

// Use the exact current account scope key (host keyFor) so client.auth.lock and
// underRenewLock share the SAME lock key as the outer auth.refresh, avoiding lock
// key mismatches on sub-slots (77625#xxxx) where hardcoded {id:'77625'} could lock
// the main slot while the outer refresh holds 77625#xxxx. underRenewLock is
// re-entrant when key is already in renewHeld (host.js:4114).
async function underClientLock(client, fn, magpie) {
  if (typeof client?.auth?.lock === "function") {
    let lockId = PROVIDER_ID;
    try {
      const k = typeof magpie?.account === "function" ? String(magpie.account(PROVIDER_ID) || "") : "";
      if (k === PROVIDER_ID || k.startsWith(PROVIDER_ID + "#")) {
        // keyFor(id) on a sub-slot key: keyFor("77625") already resolves to "77625#sub" in ALS scope.
        lockId = PROVIDER_ID;
      }
    } catch {}
    let ran = false;
    const res = await client.auth.lock({ path: { id: lockId } }, async (stored) => {
      ran = true;
      return fn(stored);
    });
    if (ran) return res;
  }
  return fn(undefined);
}

async function coordinatedRefresh(auth, options = {}) {
  const key = refreshKey(auth);
  const running = refreshInFlight.get(key);
  if (running) return running;
  const promise = refreshSession(auth, options).finally(() => {
    refreshInFlight.delete(key);
  });
  refreshInFlight.set(key, promise);
  return promise;
}

export async function refreshAuth(auth, options = {}) {
  if (!auth?.refresh || !auth?.username) {
    // Pure cookie / API-key slots (refresh === "") have no password renewal:
    // throw a NON-expired error when the session cookie itself is dead? No: outer
    // refresh is only called when expires is due. Return undefined if session still
    // works so magpie leaves it alone, else throw kept (never expire a cookie-only slot on 429).
    throw Object.assign(new Error("77625：纯 Cookie 登录无密码凭据，无法自动续期"), { signIn: "kept" });
  }
  const refreshed = await coordinatedRefresh(auth, options);
  return refreshed ? { ...refreshed.fields, ...identityKeep(auth, refreshed.fields) } : undefined;
}

function identityKeep(auth, fields) {
  return {
    ...(auth.uid ? { uid: auth.uid } : {}),
    ...(auth.metadata ? { metadata: auth.metadata } : {}),
    ...(auth.accountId || fields.accountId ? { accountId: auth.accountId || fields.accountId } : {}),
  };
}

/**
 * Return { auth, me } with a session that /api/auth/me accepts, refreshing once
 * when the stored cookie is dead and a password was saved.
 */
export async function ensureSession(auth, { client, fetchImpl, signal, hostScoped = false, magpie } = {}) {
  if (!hasSession(auth)) return { auth, me: null };
  try {
    const me = await fetchMe({ cookie: auth.access, fetchImpl, signal });
    return { auth, me };
  } catch (error) {
    if (error?.status !== 401) throw error;
    if (!auth.refresh || !auth.username) throw withSignInExpired(error);
    return underClientLock(client, async (stored) => {
      // Another host may have renewed this very account while we waited on the lock.
      if (stored && stored.username === auth.username && stored.access && stored.access !== auth.access) {
        try {
          const meNow = await fetchMe({ cookie: stored.access, fetchImpl, signal });
          return { auth: stored, me: meNow };
        } catch {}
      }
      const refreshed = await coordinatedRefresh(stored && stored.username === auth.username ? stored : auth, { fetchImpl, signal });
      if (!refreshed) throw withSignInExpired(new ApiError("会话续期失败", { status: 401 }));
      const next = { ...(stored && stored.username === auth.username ? stored : auth), ...refreshed.fields, type: "oauth" };
      await saveAuth(client, next, auth, hostScoped, magpie);
      return { auth: next, me: refreshed.me };
    }, magpie);
  }
}

export function usageFrom(me, stats) {
  const credits = Number(me?.credits);
  const formatted = formatCredits(Number.isFinite(credits) ? credits : me?.credits);
  const windows = [];

  // The site has no "total granted" endpoint, but /api/account/stats reports
  // lifetime consumption. Estimate the lifetime credit pool as
  // current balance + consumed; then Magpie can show a real used percentage
  // instead of its default 0% / 100% for a balance-only wallet.
  const totalCost = Number(stats?.total_cost);
  const hasCost = Number.isFinite(totalCost) && totalCost > 0;
  if (Number.isFinite(credits) && hasCost) {
    const limit = credits + totalCost;
    if (limit > 0) {
      const currentTotal = Math.round(limit * 100) / 100;
      windows.push({
        name: "积分用量",
        used: Math.min(100, Math.max(0, (totalCost / currentTotal) * 100)),
        amount: totalCost,
        limit: currentTotal,
        unit: "积分",
        display: `${formatCredits(totalCost)} / ${formatCredits(currentTotal)} 积分`,
      });
    }
  }
  if (windows.length === 0) {
    windows.push({
      name: "积分余额",
      balance: Number.isFinite(credits) ? credits : 0,
      unit: "积分",
      display: `${formatted} 积分`,
    });
  }

  const today = Array.isArray(stats?.daily)
    ? stats.daily.find((entry) => entry?.date === beijingDate())
    : undefined;
  if (today) {
    windows.push({
      name: "今日",
      display: `${Number(today.calls) || 0} 次 · ${formatCredits(today.cost)} 积分`,
      aside: true,
    });
  }

  return {
    plan: "公益免费",
    user: me?.username || "77625",
    balance: `${formatted} 积分`,
    windows,
  };
}

export async function runUsage(auth, options = {}) {
  if (!hasSession(auth)) {
    return {
      error: "此账号只保存了 API Key，无法读取积分",
      signIn: "kept",
    };
  }
  const { auth: session, me } = await ensureSession(auth, options);
  let stats = null;
  try {
    stats = await fetchStats({ cookie: session.access, fetchImpl: options.fetchImpl, signal: options.signal });
  } catch {
    // Today's numbers are a bonus; the balance is still shown.
  }
  return usageFrom(me, stats);
}

const ALREADY = /已签到|签到过|已经签到|already|今天.*签/i;
const CAPTCHA = /验证码|captcha|人机|challenge/i;
const INACTIVE = /未开放|没有.*活动|暂无.*活动|disabled|inactive|not\s+active/i;
const INELIGIBLE = /没有权限|无权|not\s+eligible|forbidden|不满足|不符合/i;

export function nextBeijingMidnightMs(now = Date.now()) {
  const bj = new Date(now + BEIJING_UTC_OFFSET_MS);
  return Date.UTC(bj.getUTCFullYear(), bj.getUTCMonth(), bj.getUTCDate(), 16, 0, 0, 0);
}

function checkinFailure(error) {
  if (error?.status === 401 && !error?.cfChallenge) throw withSignInExpired(error);
  const detail = String(error?.detail || error?.message || "签到失败");
  const nextMidnight = nextBeijingMidnightMs();
  if (error?.status === 429 || error?.code === "rate_limited" || /频繁|限流|too many|rate limit/i.test(detail)) {
    const secs = Math.max(600, Number(error?.retryAfter) || 1800);
    return { outcome: "failed", message: `${detail}（稍后自动重试）`, until: Date.now() + secs * 1000 };
  }
  if (CAPTCHA.test(detail) || error?.cfChallenge) {
    return { outcome: "captcha", message: detail || "需要验证码或人机验证", until: Math.min(nextMidnight, Date.now() + 6 * 3600_000) };
  }
  if (ALREADY.test(detail)) return { outcome: "done", message: detail, until: nextMidnight };
  if (INACTIVE.test(detail)) return { outcome: "inactive", message: detail, until: nextMidnight };
  if (INELIGIBLE.test(detail)) return { outcome: "ineligible", message: detail, until: nextMidnight };
  if (/没有权限|无权访问/.test(detail) && error?.status === 403 && !error?.cfChallenge) {
    return { outcome: "ineligible", message: detail, until: nextMidnight };
  }
  const secs = Math.max(1800, Number(error?.retryAfter) || 0);
  return { outcome: "failed", message: detail, until: Date.now() + secs * 1000 };
}

export async function runCheckin(auth, options = {}) {
  if (!hasSession(auth)) return { outcome: "ineligible", message: "仅 API Key 登录不支持签到", until: nextBeijingMidnightMs() };
  const { auth: session, me } = await ensureSession(auth, options);
  const nextMidnight = nextBeijingMidnightMs();

  if (me?.checkin_enabled === false) return { outcome: "inactive", message: "站点当前未开放签到活动", until: nextMidnight };
  // Only treat permissions as restrictive when the server explicitly returns an array.
  // Accounts whose /api/auth/me omits `permissions` (normal users on some builds) are allowed.
  if (Array.isArray(me?.permissions)) {
    const permissions = me.permissions;
    const allowed =
      me?.is_admin === true ||
      permissions.includes("*") ||
      permissions.includes("checkin");
    if (!allowed) return { outcome: "ineligible", message: "当前账号没有签到权限", until: nextMidnight };
  }
  if (me?.checked_in_today === true) return { outcome: "done", message: "今天已签到", until: nextMidnight };

  let data;
  try {
    data = await postCheckin({
      cookie: session.access,
      fetchImpl: options.fetchImpl,
      signal: options.signal,
    });
  } catch (error) {
    return checkinFailure(error);
  }

  const points = Number(data?.points);
  const credits = Number(data?.credits);
  if (Number.isFinite(points) && points > 0) {
    return {
      outcome: "claimed",
      credit: points,
      until: nextMidnight,
      message:
        Number.isFinite(credits) && data?.credits !== undefined
          ? `+${formatCredits(points)} 积分，当前 ${formatCredits(credits)}`
          : `+${formatCredits(points)} 积分`,
    };
  }
  if (data?.already === true) return { outcome: "done", message: "今天已签到", until: nextMidnight };
  return { outcome: "done", message: typeof data?.message === "string" ? data.message : "今天已签到", until: nextMidnight };
}

export async function listModels(auth, options = {}) {
  if (!auth) return null;
  if (hasSession(auth)) {
    try {
      const entries = await fetchAccountModels({
        cookie: auth.access,
        fetchImpl: options.fetchImpl,
        signal: options.signal,
      });
      const models = modelsFromAccount(entries);
      return Object.keys(models).length ? models : null;
    } catch (error) {
      if (error?.status === 401) {
        if (!auth.refresh) throw withSignInExpired(error);
        const { auth: session, me } = await ensureSession(auth, options);
        if (!session || !me) return null;
        try {
          const entries = await fetchAccountModels({
            cookie: session.access,
            fetchImpl: options.fetchImpl,
            signal: options.signal,
          });
          const models = modelsFromAccount(entries);
          return Object.keys(models).length ? models : null;
        } catch (second) {
          if (second?.status === 401) throw withSignInExpired(second);
          return null;
        }
      }
      return null;
    }
  }
  if (typeof auth.key === "string" && auth.key) {
    try {
      const entries = await fetchV1Models({
        key: auth.key,
        fetchImpl: options.fetchImpl,
        signal: options.signal,
      });
      const models = modelsFromOpenAI(entries);
      return Object.keys(models).length ? models : null;
    } catch {
      return null;
    }
  }
  return null;
}

export { staticModels, normalizeModel, limitsFor, isFree };