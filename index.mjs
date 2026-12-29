/**
 * 范式 PhanthyWork（Phanthy）的 magpie 供应商插件。
 *
 * 把 PhanthyWork 账号（订阅 + 积分钱包）变成 magpie 网关上的一组正常模型：
 * 登录一次后，Claude Code / Codex / OpenCode / 任何走 OpenAI 兼容接口的
 * Agent 都能用，消耗的是这个账号自己的积分。
 *
 * 实现依据（公开来源）：
 *  - pcl（phanthy-code-launcher，MIT）的 OAuth/PKCE 登录、refresh、
 *    /api/oauth/profile、/api/oauth/usage、/api/work/rewards、
 *    /api/phanthy_code/models，以及 OpenAI 兼容网关 <BASE>/v1/chat/completions。
 *  - PhanthyWork 桌面端：每天登录奖励由桌面端打开时自动领取（需要桌面安装
 *    身份的签名），所以插件的「签到」只读状态、绝不代签。
 *
 * 九项钩子全部按 magpie 供应商插件契约实现：
 *   config / auth.methods[].authorize / auth.refresh / auth.loader /
 *   auth.usage / auth.checkin / provider.models / chat.headers
 */

import { createHash, randomBytes } from "node:crypto"
import { createServer } from "node:http"
import { readFile } from "node:fs/promises"
import { arch, homedir, hostname, platform, release, userInfo } from "node:os"
import { join } from "node:path"

// ── 配置 ──────────────────────────────────────────────────────────────

const PROVIDER = "phanthy"
const PROVIDER_NAME = "范式 PhanthyWork（高风险，不建议使用）"
const BASE = "https://code.phanthy.com"
const GATEWAY = `${BASE}/v1`
const SDK = "@ai-sdk/openai-compatible"
const REFRESH_LEAD_MS = 5 * 60_000
const TIMEOUT_MS = 20_000
const BAN_COOLDOWN_MS = 30 * 60_000

// 命中 disabled_account 后记住一段时间，避免继续向上游重试（也避免 Magpie 重试放大风控）
let banNotice = null

function errorTextOf(body, raw = "") {
  const parts = [
    body?.error?.code,
    body?.error?.message,
    typeof body?.error === "string" ? body.error : "",
    body?.message,
    body?.error_description,
    raw,
  ].filter((v) => typeof v === "string" && v.trim())
  return parts.join(" ").slice(0, 500)
}

function isDisabledAccount(status, text) {
  return Number(status) === 403 && /disabled_account|account\s+(is\s+)?(disabled|banned)|已被封禁|账号.*封禁|账户.*封禁/i.test(String(text || ""))
}

function banMessageOf(text) {
  const m = String(text || "").match(/"message"\s*:\s*"([^"]+)"/)
  const detail = (m?.[1] || String(text || "").match(/当前(?:账户|账号)?已被封禁[^"\\]*/)?.[0] || "").trim()
  return `Phanthy 账号已被封禁${detail ? `：${detail}` : ""}。本插件属非官方高风险方案，作者账号已全部被封、伪装效果未经测试，不建议继续使用。`
}

function rememberBan(text) {
  banNotice = { until: Date.now() + BAN_COOLDOWN_MS, message: banMessageOf(text) }
}

// 与官方 pcl / 桌面端内核同一套公开客户端标识（Phanthy 的 OAuth 公共客户端）
const CLIENT_ID = "phanthy-code-cli"
const CLIENT_VERSION = "0.4.4"
const SCOPES =
  "org:create_api_key user:profile user:inference user:sessions:claude_code user:mcp_servers user:file_upload"

const ICON =
  "data:image/png;base64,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"

// ── 静态模型表（未登录 / 目录拉取失败时兜底，登录后由实时目录覆盖）─────

/**
 * [id, 上下文窗口, 最大输出]
 * 2026-12-29 实测自 /api/phanthy_code/models 的完整目录（22 个模型），作为
 * 未登录 / 拉取失败时的兜底；登录后仍以实时目录为准（上下文、名称、模态都会更新）。
 */
const STATIC_MODEL_ROWS = [
  ["deepseek-v4.1-flash-1017", 1_048_576, 128_000],
  ["deepseek-v4.1-flash-1214", 1_048_576, 128_000],
  ["glm-5.3", 1_000_000, 128_000],
  ["glm-5.3-flash", 1_000_000, 128_000],
  ["glm-5.4", 1_000_000, 128_000],
  ["kimi-k2.7-code", 262_144, 128_000],
  ["kimi-k3", 1_048_576, 128_000],
  ["kimi-k3.1-pro", 1_000_000, 128_000],
  ["Phai-A1", 1_048_576, 128_000],
  ["Phana-5.2f", 1_000_000, 128_000],
  ["Phana-5.5o", 1_000_000, 128_000],
  ["Phana-5.5s", 1_000_000, 128_000],
  ["Phana-5.6o", 1_000_000, 128_000],
  ["Phana-5.6s", 1_000_000, 128_000],
  ["Phano-6.1s", 1_050_000, 128_000],
  ["Phano-6.2a", 1_050_000, 128_000],
  ["Phano-6.2s", 1_050_000, 128_000],
  ["Phano-6.3a", 1_000_000, 128_000],
  ["Phano-6a", 1_050_000, 128_000],
  ["Phanthy-fast", 1_048_576, 128_000],
  ["Phanthy-pro", 1_000_000, 128_000],
  ["Phanthy-ultra", 1_000_000, 128_000],
]

const REASONING_VARIANTS = {
  low: { reasoningEffort: "low" },
  medium: { reasoningEffort: "medium" },
  high: { reasoningEffort: "high" },
}

function staticModels() {
  const out = {}
  for (const [id, context, output] of STATIC_MODEL_ROWS) {
    const image = false
    out[id] = modelEntry({ id, name: id, context, output, image })
  }
  return out
}

function modelEntry({ id, name, context, output, image }) {
  return {
    id,
    providerID: PROVIDER,
    name,
    api: { id, url: GATEWAY, npm: SDK },
    status: "active",
    headers: {},
    options: {},
    // 积分计费，没有公开的每百万 token 单价 —— cost 一律 0，不编造价格。
    cost: { input: 0, output: 0, cache: { read: 0, write: 0 } },
    limit: { context, output },
    capabilities: {
      temperature: true,
      reasoning: true,
      attachment: image,
      toolcall: true,
      input: { text: true, image, audio: false, video: false, pdf: false },
      output: { text: true },
    },
    variants: REASONING_VARIANTS,
  }
}

// ── 小工具 ────────────────────────────────────────────────────────────

function num(value) {
  if (value === undefined || value === null || value === "") return undefined
  const n = Number(value)
  return Number.isFinite(n) && n >= 0 ? n : undefined
}

function positive(value) {
  const n = num(value)
  return n !== undefined && n > 0 ? n : undefined
}

function first(...values) {
  for (const v of values) if (v !== undefined && v !== null && v !== "") return v
  return undefined
}

function fmt(n) {
  try {
    return Number(n).toLocaleString("en-US")
  } catch {
    return String(n)
  }
}

function isoTime(value) {
  if (value === undefined || value === null || value === "") return undefined
  if (typeof value === "number") {
    const ms = value < 1e12 ? value * 1000 : value
    const d = new Date(ms)
    return Number.isNaN(d.getTime()) ? undefined : d.toISOString()
  }
  const s = String(value).trim()
  const parsed = Date.parse(s)
  return Number.isNaN(parsed) ? undefined : new Date(parsed).toISOString()
}

function decodeJwt(token) {
  try {
    const part = String(token || "").split(".")[1]
    if (!part) return {}
    const json = Buffer.from(part.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8")
    return JSON.parse(json)
  } catch {
    return {}
  }
}

/** 与官方 pcl 相同的公开客户端请求头（含设备信息） */
let deviceCache
function launcherHeaders(extra = {}) {
  const h = {
    "user-agent": `phanthy-code-launcher/${CLIENT_VERSION}`,
    "x-phanthy-client-source": "phanthy-code-launcher",
    "x-phanthy-product": "phanthy_code",
    ...extra,
  }
  try {
    if (deviceCache === undefined) {
      let username = null
      try {
        username = userInfo().username
      } catch {}
      const payload = {
        version: 1,
        collectedAt: new Date().toISOString(),
        cliVersion: CLIENT_VERSION,
        hostname: hostname(),
        username,
        platform: platform(),
        arch: arch(),
        osRelease: release(),
      }
      deviceCache = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url")
    }
    if (deviceCache) h["x-phanthy-cli-device"] = deviceCache
  } catch {
    /* 设备头只是可选的防滥用信息，拿不到就不带 */
  }
  return h
}

async function readJson(res) {
  const text = await res.text()
  if (!text) return null
  try {
    return JSON.parse(text)
  } catch {
    return null
  }
}

// ── 凭证读取 ──────────────────────────────────────────────────────────

/** 本机 PhanthyWork 桌面端内核的登录态（只读，不写入、不花它的 refresh token） */
function desktopCredentialsPath() {
  return join(homedir(), ".phanthy-code", ".credentials.json")
}

async function readDesktopCredentials() {
  try {
    const raw = JSON.parse(await readFile(desktopCredentialsPath(), "utf8"))
    const c = raw?.claudeAiOauth || raw?.claude_ai_oauth || raw
    const accessToken = c?.accessToken || c?.access_token
    if (!accessToken) return null
    const claims = decodeJwt(accessToken)
    const expiresAt =
      Number(c.expiresAt ?? c.expires_at ?? 0) || (Number.isFinite(claims.exp) ? claims.exp * 1000 : 0)
    return {
      accessToken,
      refreshToken: c.refreshToken || c.refresh_token || "",
      expiresAt,
      source: raw?.claudeAiOauth ? "desktop-kernel" : "desktop",
    }
  } catch {
    return null
  }
}

/** 这个账号当前该用的 access token（桌面端账号每次重读文件拿最新） */
async function tokenOf(auth) {
  if (auth?.source === "desktop") {
    const d = await readDesktopCredentials()
    if (d?.accessToken) return d.accessToken
  }
  return String(auth?.access || "")
}

// ── OAuth：PKCE + 本地回环回调（与 pcl login 同一套流程）─────────────

async function exchangeToken(body, form = false) {
  const res = await fetch(`${BASE}/oauth/token`, {
    method: "POST",
    headers: launcherHeaders({
      "content-type": form ? "application/x-www-form-urlencoded" : "application/json",
      accept: "application/json",
    }),
    body: form ? new URLSearchParams(body).toString() : JSON.stringify(body),
    signal: AbortSignal.timeout(TIMEOUT_MS),
  })
  const data = await readJson(res)
  if (!res.ok) {
    const code = typeof data?.error === "string" ? data.error : data?.error?.code
    const message =
      data?.error_description ||
      data?.error?.message ||
      (typeof data?.error === "string" ? data.error : "") ||
      data?.message ||
      `HTTP ${res.status}`
    throw Object.assign(new Error(`Phanthy 鉴权失败：${message}`), { status: res.status, code })
  }
  if (!data?.access_token || !Number.isFinite(Number(data?.expires_in))) {
    throw new Error("Phanthy 返回了无效的登录凭证")
  }
  return data
}

async function fetchProfile(access) {
  const res = await fetch(`${BASE}/api/oauth/profile`, {
    headers: launcherHeaders({ authorization: `Bearer ${access}`, accept: "application/json" }),
    signal: AbortSignal.timeout(10_000),
  })
  const data = await readJson(res)
  if (!res.ok) {
    throw Object.assign(new Error(`读取 Phanthy 账号资料失败（HTTP ${res.status}）`), { status: res.status })
  }
  return data
}

function accountFromTokens(tokens, profile, extra = {}) {
  const account = profile?.account || {}
  const claims = decodeJwt(tokens.access_token)
  const uid = String(
    first(account.uuid, claims.sub, claims.user_id, claims.account_uuid, claims.account_id, ""),
  )
  const email = String(first(account.email, claims.email, ""))
  const display = String(first(account.display_name, claims.name, claims.display_name, ""))
  const expires = Date.now() + Number(tokens.expires_in) * 1000
  return {
    type: "success",
    access: tokens.access_token,
    refresh: tokens.refresh_token || "",
    expires,
    accountId: email || display || uid || PROVIDER_NAME,
    uid,
    ...(email ? { email } : {}),
    ...(display ? { name: display } : {}),
    ...extra,
  }
}

/** 浏览器登录：本地监听 127.0.0.1 的回环回调，授权页直接把 code 送回来 */
async function browserSignIn(timeoutMs = 10 * 60_000) {
  const verifier = randomBytes(32).toString("base64url")
  const challenge = createHash("sha256").update(verifier).digest("base64url")
  const state = randomBytes(16).toString("hex")

  let complete
  let timer
  let origin = ""
  let settled = false
  let received = false
  const done = new Promise((resolve) => {
    complete = resolve
  })

  const finish = (result) => {
    if (settled) return
    settled = true
    clearTimeout(timer)
    complete(result)
    try {
      server.close()
      server.closeIdleConnections?.()
    } catch {}
  }

  const server = createServer(async (req, res) => {
    const reply = (status, text) => {
      res.writeHead(status, {
        "Content-Type": "text/plain; charset=utf-8",
        "Cache-Control": "no-store",
        "Referrer-Policy": "no-referrer",
        "Content-Security-Policy": "default-src 'none'",
      })
      res.end(text)
    }
    const url = new URL(req.url || "/", "http://127.0.0.1")
    if (req.headers.host !== origin || url.pathname !== "/oauth/callback") return reply(404, "Not found")
    if (req.method !== "GET") return reply(405, "Method not allowed")
    const q = url.searchParams
    if (q.getAll("state").length !== 1 || q.get("state") !== state) {
      return reply(400, "回调不属于本次登录，请回到原授权页重试。")
    }
    if (settled || received) return reply(409, "本次回调已经处理，请回 Magpie 查看结果。")
    if (q.get("error")) {
      reply(400, "登录未获授权，请回到 Magpie 重新登录。")
      finish({ type: "failed", error: "Phanthy 授权被拒绝，请重新登录" })
      return
    }
    const code = q.get("code") || ""
    if (q.getAll("code").length !== 1 || !code || code.length > 4096) {
      return reply(400, "回调缺少有效授权码，请回到原授权页重试。")
    }
    received = true
    try {
      const tokens = await exchangeToken(
        {
          grant_type: "authorization_code",
          code,
          redirect_uri: redirectUri,
          client_id: CLIENT_ID,
          code_verifier: verifier,
          state,
        },
        true,
      )
      let profile = null
      try {
        profile = await fetchProfile(tokens.access_token)
      } catch {
        /* 资料接口失败不挡登录，账号名退到 JWT 里的信息 */
      }
      if (settled) return reply(408, "登录已超时，请回到 Magpie 重新登录。")
      reply(200, "范式 PhanthyWork 登录成功，可以关闭此页面并回到 Magpie。")
      finish(accountFromTokens(tokens, profile, { source: "browser" }))
    } catch (e) {
      reply(502, "登录未完成，请回到 Magpie 查看错误并重新登录。")
      finish({ type: "failed", error: String(e?.message || e) })
    }
  })

  await new Promise((resolve, reject) => {
    server.once("error", reject)
    server.listen(0, "127.0.0.1", resolve)
  })
  origin = `127.0.0.1:${server.address().port}`
  const redirectUri = `http://${origin}/oauth/callback`

  const url = new URL(`${BASE}/oauth/authorize`)
  for (const [k, v] of Object.entries({
    code: "true",
    client_id: CLIENT_ID,
    response_type: "code",
    redirect_uri: redirectUri,
    scope: SCOPES,
    code_challenge: challenge,
    code_challenge_method: "S256",
    state,
  })) {
    url.searchParams.set(k, v)
  }

  timer = setTimeout(() => finish({ type: "failed", error: "Phanthy 登录超时，请重新登录" }), timeoutMs)
  timer.unref?.()

  return {
    url: url.toString(),
    instructions:
      "⚠️ 高风险：Phanthy 对非官方客户端有风控，作者账号已被全部封禁，伪装效果未经测试，不建议使用。已在浏览器打开范式 PhanthyWork 授权页；如仍要继续，完成登录并确认授权后会自动回到 Magpie。",
    method: "auto",
    opened: false,
    async callback() {
      return await done
    },
  }
}

/** 桌面端登录态：直接只读复用本机 PhanthyWork 客户端已登录的账号 */
function desktopSignIn() {
  return {
    url: "",
    instructions:
      "⚠️ 高风险：作者账号已被全部封禁，伪装效果未经测试，不建议使用。将直接读取本机 PhanthyWork 客户端的登录态（只读，不修改客户端文件）。",
    method: "auto",
    async callback() {
      const d = await readDesktopCredentials()
      if (!d) {
        return {
          type: "failed",
          error: `未检测到本机 PhanthyWork 登录态（${desktopCredentialsPath()}）。请先打开 PhanthyWork 客户端登录，或改用浏览器登录。`,
        }
      }
      if (d.expiresAt && d.expiresAt < Date.now() + 60_000) {
        return {
          type: "failed",
          error: "本机 PhanthyWork 登录态已过期。请先打开一次 PhanthyWork 客户端让它自动续期后再试，或改用浏览器登录。",
        }
      }
      let profile = null
      try {
        profile = await fetchProfile(d.accessToken)
      } catch {
        /* 只读模式拿不到资料也能用，名字从 JWT 里取 */
      }
      const claims = decodeJwt(d.accessToken)
      const account = profile?.account || {}
      const uid = String(first(account.uuid, claims.sub, claims.user_id, claims.account_uuid, ""))
      const email = String(first(account.email, claims.email, ""))
      const display = String(first(account.display_name, claims.name, claims.display_name, ""))
      return {
        type: "success",
        access: d.accessToken,
        refresh: "",
        expires: d.expiresAt || Date.now() + 30 * 60_000,
        source: "desktop",
        accountId: email || display || uid || PROVIDER_NAME,
        uid,
        ...(email ? { email } : {}),
        ...(display ? { name: display } : {}),
      }
    },
  }
}

/** 手动粘贴：pcl 的 credentials.json 或 {"accessToken","refreshToken"} */
function pasteSignIn() {
  return {
    type: "oauth",
    label: "粘贴 Phanthy 凭证 JSON（pcl 的 credentials.json）",
    prompts: [
      {
        type: "password",
        key: "creds",
        message:
          '粘贴 JSON：{"accessToken":"…","refreshToken":"…"}（pcl 登录后的 ~/.phanthy-code-launcher/credentials.json 内容）',
        placeholder: '{"accessToken":"…","refreshToken":"…"}',
      },
    ],
    async authorize(inputs) {
      const raw = String(inputs?.creds || "").trim()
      if (!raw) return { type: "failed", error: "没有输入任何内容" }
      let parsed
      try {
        parsed = JSON.parse(raw)
      } catch {
        return { type: "failed", error: "不是合法的 JSON" }
      }
      const accessToken = parsed.accessToken || parsed.access_token || ""
      const refreshToken = parsed.refreshToken || parsed.refresh_token || ""
      const expiresIn = num(parsed.expires_in) ?? num(parsed.expiresIn)
      if (!accessToken) return { type: "failed", error: "JSON 里缺少 accessToken" }
      let profile = null
      try {
        profile = await fetchProfile(accessToken)
      } catch (e) {
        return { type: "failed", error: `accessToken 校验失败：${String(e?.message || e)}` }
      }
      const claims = decodeJwt(accessToken)
      let expires = Number(parsed.expiresAt || parsed.expires_at || 0)
      if (!expires && Number.isFinite(Number(claims.exp))) expires = Number(claims.exp) * 1000
      if (!expires && expiresIn) expires = Date.now() + expiresIn * 1000
      if (!expires) expires = Date.now() + 3600_000
      const tokens = { access_token: accessToken, refresh_token: refreshToken, expires_in: Math.max(1, Math.round((expires - Date.now()) / 1000)) }
      return accountFromTokens(tokens, profile, { source: refreshToken ? "paste" : "paste-access-only" })
    },
  }
}

// ── 续期（同 refresh_token 并发合并成一次）─────────────────────────────

const refreshCache = new Map() // refreshToken -> { promise, at, pending }

function refreshTokens(refreshToken) {
  const key = String(refreshToken)
  const entry = refreshCache.get(key)
  if (entry && (entry.pending || Date.now() - entry.at < 30_000)) return entry.promise
  const promise = exchangeToken(
    { grant_type: "refresh_token", refresh_token: key, client_id: CLIENT_ID, scope: SCOPES },
    false,
  ).then(
    (t) => {
      refreshCache.set(key, { promise: Promise.resolve(t), at: Date.now(), pending: false })
      return t
    },
    (e) => {
      refreshCache.delete(key)
      throw e
    },
  )
  refreshCache.set(key, { promise, at: Date.now(), pending: true })
  return promise
}

// ── API 调用 ──────────────────────────────────────────────────────────

async function apiGet(auth, path, { signal } = {}) {
  const token = await tokenOf(auth)
  if (!token) throw Object.assign(new Error("Phanthy 未登录"), { status: 401 })
  const res = await fetch(`${BASE}${path}`, {
    headers: launcherHeaders({ authorization: `Bearer ${token}`, accept: "application/json" }),
    signal: signal ?? AbortSignal.timeout(TIMEOUT_MS),
  })
  const raw = await res.text()
  let body = null
  try {
    body = raw ? JSON.parse(raw) : null
  } catch {}
  if (!res.ok) {
    const text = errorTextOf(body, raw)
    const message =
      body?.error?.message ||
      (typeof body?.error === "string" ? body.error : "") ||
      body?.message ||
      body?.error_description ||
      `HTTP ${res.status}`
    if (isDisabledAccount(res.status, text)) {
      rememberBan(text)
      throw Object.assign(new Error(banMessageOf(text)), { status: 403, code: "disabled_account" })
    }
    throw Object.assign(new Error(message), { status: res.status })
  }
  return body
}

// ── 额度解析 ──────────────────────────────────────────────────────────

const SOURCE_LABEL = {
  subscription: "套餐",
  plan: "套餐",
  login: "登录奖励",
  signin: "登录奖励",
  check_in: "签到奖励",
  daily_login: "登录奖励",
  campaign: "活动奖励",
  referral: "邀请奖励",
  migration: "迁移积分",
  purchase: "充值积分",
  signup: "注册奖励",
  gift: "赠送积分",
  compensation: "补偿积分",
  refund: "退款积分",
  adjustment: "调整积分",
  carryover: "结转积分",
}

function pickQuota(o) {
  if (!o || typeof o !== "object") return null
  const total = num(first(o.total_credits, o.limit_credits, o.total, o.limit))
  const used = num(first(o.used_credits, o.used))
  let remaining = num(first(o.remaining_credits, o.remaining))
  const utilization = num(first(o.utilization, o.used_percent, o.used_percentage))
  if (remaining === undefined && total !== undefined && used !== undefined) remaining = Math.max(0, total - used)
  if (used === undefined && total !== undefined && remaining !== undefined) used = Math.max(0, total - remaining)
  if (total === undefined && remaining === undefined && used === undefined && utilization === undefined) return null
  return {
    total,
    used,
    remaining,
    utilization,
    resetsAt: isoTime(first(o.resets_at, o.resetsAt, o.reset_at, o.resetAt)),
    windowKind: first(o.window_kind, o.windowKind),
  }
}

function windowKindLabel(kind) {
  if (kind === "daily") return "当日"
  if (kind === "monthly") return "当月"
  return ""
}

function quotaWindow(name, q) {
  if (!q) return null
  if (q.total !== undefined && q.total > 0 && q.used !== undefined) {
    const used = q.used
    const limit = q.total
    return {
      name,
      amount: used,
      limit,
      used: Math.round((used / limit) * 10000) / 100,
      unit: "积分",
      display: `${fmt(used)} / ${fmt(limit)} 积分`,
      ...(q.resetsAt ? { resetsAt: q.resetsAt } : {}),
    }
  }
  if (q.remaining !== undefined) {
    return { name, balance: q.remaining, unit: "积分", ...(q.resetsAt ? { resetsAt: q.resetsAt } : {}) }
  }
  if (q.utilization !== undefined) {
    return { name, used: q.utilization, unit: "积分", ...(q.resetsAt ? { resetsAt: q.resetsAt } : {}) }
  }
  return null
}

function planNameOf(d) {
  const p = d?.current_plan
  if (typeof p === "string" && p.trim()) return p.trim()
  for (const k of ["name", "title", "display_name", "plan_name", "label"]) {
    if (typeof p?.[k] === "string" && p[k].trim()) return p[k].trim()
  }
  if (typeof d?.plan_name === "string" && d.plan_name.trim()) return d.plan_name.trim()
  if (typeof d?.plan?.name === "string" && d.plan.name.trim()) return d.plan.name.trim()
  return ""
}

function parseWallet(res) {
  const w = res?.wallet || res?.data?.wallet
  if (!w || typeof w !== "object") return null
  const available = num(first(w.availablePoints, w.available_points))
  const rawSources = first(w.availableBySource, w.available_by_source)
  let sources
  let complete = true
  if (rawSources && typeof rawSources === "object" && !Array.isArray(rawSources)) {
    sources = {}
    for (const [k, v] of Object.entries(rawSources)) {
      const n = num(v)
      if (n !== undefined) sources[k] = n
      else complete = false
    }
  }
  const srcTotal =
    sources && Object.keys(sources).length ? Object.values(sources).reduce((a, b) => a + b, 0) : undefined
  const total = complete && srcTotal !== undefined ? srcTotal : available
  if (total === undefined && available === undefined) return null
  return { available: total ?? available, sources: complete ? sources : undefined }
}

function normalizeCatalog(data) {
  const raw = Array.isArray(data)
    ? data
    : Array.isArray(data?.models)
      ? data.models
      : Array.isArray(data?.data)
        ? data.data
        : []
  const out = []
  const seen = new Set()
  for (const item of raw) {
    if (!item || typeof item.id !== "string") continue
    const id = item.id.trim()
    if (!id || seen.has(id)) continue
    seen.add(id)
    const name = String(first(item.name, item.label, id))
    const context = positive(first(item.limits?.context_window, item.context_window, item.context_length)) || 200_000
    const output = positive(first(item.limits?.max_output_tokens, item.max_output_tokens)) || 0
    const inputMods = Array.isArray(item.modalities?.input) ? item.modalities.input : ["text"]
    const image = inputMods.includes("image")
    out.push(modelEntry({ id, name, context, output, image }))
  }
  return out
}

function buildUsage(auth, usageRes, rewardsRes) {
  const windows = []
  let plan = "PhanthyWork"
  let balance

  if (usageRes && typeof usageRes === "object") {
    plan = planNameOf(usageRes) || plan
    const env = usageRes.environment_quotas || {}
    let envAdded = false
    for (const [key, label] of [
      ["cloud_desktop", "云桌面"],
      ["non_cloud", "非云桌面"],
    ]) {
      const q = pickQuota(env[key])
      if (!q) continue
      const w = quotaWindow(`${label}${windowKindLabel(q.windowKind)}额度`, q)
      if (w) {
        windows.push(w)
        envAdded = true
      }
    }
    if (!envAdded) {
      let q = null
      for (const k of ["current_plan", "token_plan", "plan_credits", "credits"]) {
        q = pickQuota(usageRes[k])
        if (q) break
      }
      if (!q) q = pickQuota(usageRes)
      if (q) {
        const w = quotaWindow(`${windowKindLabel(q.windowKind)}套餐额度`, q)
        if (w) windows.push(w)
      }
    }
  }

  if (rewardsRes) {
    const wallet = parseWallet(rewardsRes)
    if (wallet && wallet.available !== undefined) {
      balance = `${fmt(wallet.available)} 积分`
      windows.push({ name: "积分", balance: wallet.available, unit: "积分" })
      if (wallet.sources && Object.keys(wallet.sources).length) {
        const parts = Object.entries(wallet.sources)
          .filter(([, v]) => v > 0)
          .map(([k, v]) => `${SOURCE_LABEL[k] || k} ${fmt(v)}`)
        if (parts.length) {
          windows.push({
            name: "积分来源",
            textOnly: true,
            display: parts.join(" · "),
          })
        }
      }
    }
  }

  const user = first(auth?.email, auth?.name, auth?.accountId, "")
  return {
    plan,
    ...(user ? { user: String(user) } : {}),
    ...(balance ? { balance } : {}),
    windows,
  }
}

function collectRewardItems(res) {
  const cands = [res?.rewards, res?.items, res?.list, res?.data, res?.data?.items, res?.data?.rewards, res?.data?.list]
  for (const c of cands) if (Array.isArray(c)) return c
  return []
}

function beijingDateOf(value) {
  let ms
  if (typeof value === "number") ms = value < 1e12 ? value * 1000 : value
  else if (typeof value === "string" && value.trim()) ms = Date.parse(value)
  if (!Number.isFinite(ms)) return ""
  return new Date(ms + 8 * 3600_000).toISOString().slice(0, 10)
}

function rewardAmountOf(item) {
  for (const k of ["amount", "points", "credit", "reward_amount", "amount_points", "value"]) {
    const n = num(item?.[k])
    if (n !== undefined) return n
  }
  const n = num(item?.reward?.amount ?? item?.reward?.points)
  return n
}

function isSigninReward(item) {
  const text = [item?.source, item?.type, item?.reward_type, item?.kind, item?.category, item?.code, item?.reasonCode, item?.reason, item?.activityKey, item?.scene, item?.title]
    .filter((v) => typeof v === "string")
    .join(" ")
  return /(sign|login|check[_-]?in|daily)/i.test(text)
}

function rewardTimeOf(item) {
  for (const k of ["created_at", "createdAt", "claimed_at", "claimedAt", "granted_at", "grantedAt", "awarded_at", "time", "date", "timestamp"]) {
    if (item?.[k] !== undefined && item?.[k] !== null && item?.[k] !== "") return item[k]
  }
  return undefined
}

// ── 插件入口 ──────────────────────────────────────────────────────────

export default async function PhanthyAuthPlugin(_ctx = {}, _options = {}) {
  return {
    // ═══ ① 声明 provider ═════════════════════════════════════════════
    config: async (cfg) => {
      cfg.provider ??= {}
      cfg.provider[PROVIDER] ??= {
        name: PROVIDER_NAME,
        npm: SDK,
        api: BASE,
        models: staticModels(),
      }
    },

    auth: {
      provider: PROVIDER,
      icon: ICON,
      maxConcurrency: 1,
      refreshLead: REFRESH_LEAD_MS,

      // ═══ ② 登录 ═══════════════════════════════════════════════════
      methods: [
        {
          type: "oauth",
          label: `${PROVIDER_NAME} 浏览器登录（⚠️ 高封号风险，作者账号已被封，不建议使用）`,
          authorize: async () => browserSignIn(),
        },
        {
          type: "oauth",
          label: `${PROVIDER_NAME} 桌面端登录态（只读；⚠️ 高封号风险，不建议使用）`,
          authorize: async () => desktopSignIn(),
        },
        pasteSignIn(),
      ],

      // ═══ ③ 续期（返回合并到旧账号上）═════════════════════════════
      async refresh(auth) {
        if (auth?.type !== "oauth" || auth.source === "desktop") return undefined
        if (!auth?.refresh) return undefined
        try {
          const t = await refreshTokens(auth.refresh)
          return {
            access: t.access_token,
            refresh: t.refresh_token ?? auth.refresh,
            expires: Date.now() + Number(t.expires_in) * 1000,
          }
        } catch (e) {
          if (e?.status === 401 || /invalid_grant|invalid_token|expired/i.test(String(e?.message || ""))) {
            throw Object.assign(new Error("Phanthy 登录已失效，请重新登录"), { signIn: "expired" })
          }
          throw e
        }
      },

      // ═══ ④ 请求接管（OpenAI 兼容网关）════════════════════════════
      async loader(getAuth) {
        return {
          baseURL: GATEWAY,
          apiKey: "phanthy-oauth",
          headers: {
            "user-agent": `phanthy-code-launcher/${CLIENT_VERSION}`,
            "x-phanthy-client-source": "phanthy-code-launcher",
            "x-phanthy-product": "phanthy_code",
          },
          async fetch(input, init = {}) {
            if (banNotice && Date.now() < banNotice.until) {
              throw Object.assign(new Error(banNotice.message), { status: 403, code: "disabled_account" })
            }
            const auth = await getAuth()
            if (!auth || auth.type !== "oauth") {
              throw Object.assign(new Error("请先登录范式 PhanthyWork"), { signIn: "expired" })
            }
            if (auth.source === "desktop") {
              const d = await readDesktopCredentials()
              if (!d?.accessToken || (d.expiresAt && d.expiresAt < Date.now())) {
                throw Object.assign(
                  new Error("本机 PhanthyWork 桌面端登录态已过期，请先打开一次 PhanthyWork 客户端续期后再试"),
                  { signIn: "expired" },
                )
              }
            }
            const token = await tokenOf(auth)
            if (!token) throw Object.assign(new Error("Phanthy 登录凭证缺失，请重新登录"), { signIn: "expired" })

            const req = input instanceof Request ? input : null
            const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : req?.url ?? ""
            const headers = new Headers(init?.headers ?? req?.headers ?? {})
            for (const k of ["authorization", "x-api-key", "host", "content-length", "user-agent"]) headers.delete(k)
            for (const [k, v] of Object.entries(
              launcherHeaders({ "x-phanthy-client": "openai-compatible", "content-type": "application/json" }),
            )) {
              headers.set(k, v)
            }
            if (!headers.has("content-type")) headers.set("content-type", "application/json")

            let body = init?.body
            if (body === undefined && req && req.method !== "GET" && req.method !== "HEAD") {
              body = await req.clone().text()
            }

            const res = await fetch(url, {
              method: init?.method ?? req?.method ?? "POST",
              headers,
              body,
              signal: init?.signal ?? req?.signal ?? AbortSignal.timeout(300_000),
              redirect: "manual",
            })

            // 识别封禁并给出明确说明，避免继续重试上游
            if (res.status === 403) {
              try {
                const text = await res.clone().text()
                if (isDisabledAccount(res.status, text)) {
                  rememberBan(text)
                  const message = banMessageOf(text)
                  return new Response(
                    JSON.stringify({
                      error: { message, type: "disabled_account", code: "disabled_account" },
                    }),
                    { status: 403, headers: { "content-type": "application/json; charset=utf-8" } },
                  )
                }
              } catch {}
            }
            return res
          },
        }
      },

      // ═══ ⑤ 额度 ═══════════════════════════════════════════════════
      async usage(getAuth) {
        const auth = await getAuth()
        if (!auth) return { error: "未登录", windows: [] }
        try {
          const [usageR, rewardsR] = await Promise.allSettled([
            apiGet(auth, "/api/oauth/usage"),
            apiGet(auth, "/api/work/rewards?limit=5"),
          ])
          if (usageR.status === "rejected" && rewardsR.status === "rejected") {
            const err = usageR.reason
            if (err?.status === 401) return { error: "登录已失效，请重新登录", windows: [] }
            return { error: `读取额度失败：${String(err?.message || err)}`, windows: [] }
          }
          return buildUsage(auth, usageR.status === "fulfilled" ? usageR.value : null, rewardsR.status === "fulfilled" ? rewardsR.value : null)
        } catch (e) {
          return { error: String(e?.message || e), windows: [] }
        }
      },

      // ═══ ⑥ 签到（只读状态，绝不代签）══════════════════════════════
      async checkin(getAuth) {
        const auth = await getAuth()
        if (!auth) return { outcome: "failed", message: "未登录" }
        try {
          const res = await apiGet(auth, "/api/work/rewards?limit=20")
          const items = collectRewardItems(res)
          const today = beijingDateOf(Date.now())
          const hit = items.find((it) => isSigninReward(it) && beijingDateOf(rewardTimeOf(it)) === today)
          if (hit) {
            const credit = rewardAmountOf(hit)
            return {
              outcome: "done",
              ...(credit !== undefined ? { credit } : {}),
              message: `今天已领取 Phanthy 登录奖励${credit !== undefined ? `（+${fmt(credit)} 积分）` : ""}`,
            }
          }
          return {
            outcome: "ineligible",
            message:
              "Phanthy 的每日 300 积分由 PhanthyWork 桌面端打开时自动发放（需要桌面端签名），Magpie 插件无法代签。每天打开一次 PhanthyWork 桌面端即可。",
          }
        } catch (e) {
          if (e?.status === 401) return { outcome: "failed", message: "登录已失效，请重新登录" }
          return { outcome: "failed", message: `查询签到状态失败：${String(e?.message || e).slice(0, 240)}` }
        }
      },
    },

    // ═══ ⑦ 每账号的模型目录 ═══════════════════════════════════════
    provider: {
      id: PROVIDER,
      async models(provider, { auth } = {}) {
        const fallback = staticModels()
        if (!auth || auth.type !== "oauth") return fallback
        try {
          const data = await apiGet(auth, "/api/phanthy_code/models")
          const live = normalizeCatalog(data)
          if (!live.length) return fallback
          return Object.fromEntries(live.map((m) => [m.id, m]))
        } catch (e) {
          if (e?.status === 401) {
            throw Object.assign(new Error("Phanthy 登录已失效，请重新登录"), { signIn: "expired" })
          }
          return fallback
        }
      },
    },

    // ═══ ⑧ 每请求加头 ═════════════════════════════════════════════
    "chat.headers": async (input, output) => {
      const id = input?.model?.providerID ?? input?.provider?.info?.id
      if (id !== PROVIDER || !input?.sessionID) return
      output.headers["x-phanthy-client"] = "openai-compatible"
    },
  }
}

export const _internal = {
  PROVIDER,
  PROVIDER_NAME,
  BASE,
  GATEWAY,
  staticModels,
  normalizeCatalog,
  buildUsage,
  parseWallet,
  pickQuota,
  collectRewardItems,
  isSigninReward,
}