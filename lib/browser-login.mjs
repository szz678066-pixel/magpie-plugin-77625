import { BASE_URL } from "./api.mjs";
import { launchChromeWindow } from "./chrome-login.mjs";

function cdpCookies(wsUrl, timeoutMs = 4000) {
  return new Promise((resolve, reject) => {
    let ws;
    try {
      ws = new WebSocket(wsUrl);
    } catch (e) {
      reject(e);
      return;
    }
    const timer = setTimeout(() => {
      try { ws.close(); } catch {}
      reject(new Error("CDP 超时"));
    }, timeoutMs);
    ws.onopen = () => {
      try { ws.send(JSON.stringify({ id: 1, method: "Storage.getCookies", params: {} })); } catch (e) {
        clearTimeout(timer);
        reject(e);
      }
    };
    ws.onmessage = (ev) => {
      try {
        const msg = JSON.parse(String(ev.data));
        if (msg.id !== 1) return;
        clearTimeout(timer);
        try { ws.close(); } catch {}
        resolve(msg.result?.cookies || []);
      } catch {}
    };
    ws.onerror = () => {
      clearTimeout(timer);
      try { ws.close(); } catch {}
      reject(new Error("CDP WebSocket 连接失败"));
    };
  });
}

function toCookieHeader(cookies) {
  const pairs = [];
  for (const c of cookies || []) {
    const dom = String(c.domain || "");
    if (!c?.name || !c?.value) continue;
    if (!dom.includes("77625.xyz") && dom !== "ly.77625.xyz") continue;
    pairs.push(`${c.name}=${c.value}`);
  }
  return pairs.join("; ");
}

async function fetchCdpVersion(port, timeoutMs = 1500) {
  const r = await fetch(`http://127.0.0.1:${port}/json/version`, {
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!r.ok) throw new Error("HTTP " + r.status);
  return r.json();
}

export async function openLoginWindowViaChrome(signal) {
  const rootDir = process.env.MAGPIE_77625_DATA_DIR || "D:/MagpieData/77625";
  const win = await launchChromeWindow({
    startUrl: `${BASE_URL}/login`,
    namespace: "77625-login",
    rootDir,
  });
  let closed = false;
  const close = async () => {
    if (closed) return;
    closed = true;
    await win.close();
  };
  signal?.addEventListener?.("abort", () => { close().catch(() => {}); }, { once: true });
  return { win, close, port: win.port };
}

export async function collectSessionCookieViaCdp({ port, isClosed, signal, timeoutMs = 5 * 60 * 1000, verifyMe }) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (signal?.aborted) throw new Error("登录已取消");
    if (isClosed?.()) throw new Error("登录窗口已关闭，未完成登录");
    try {
      const ver = await fetchCdpVersion(port, 1500);
      if (ver?.webSocketDebuggerUrl) {
        const cookies = await cdpCookies(ver.webSocketDebuggerUrl, 4000).catch(() => []);
        const header = toCookieHeader(cookies);
        if (header.includes("=")) {
          try {
            const me = await verifyMe(header);
            if (me && (me.username || me.id || me.user_id)) {
              return { cookieHeader: header, me };
            }
          } catch {}
        }
      }
    } catch {}
    await new Promise((r) => setTimeout(r, 1500));
  }
  throw new Error("浏览器登录超时（5 分钟内未完成站点登录）");
}
