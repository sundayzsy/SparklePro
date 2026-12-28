import crypto from 'crypto'
import { ChildProcess, execFile, spawn } from 'child_process'
import { dialog, ipcMain } from 'electron'
import { existsSync } from 'fs'
import { readFile, rm, writeFile } from 'fs/promises'
import net from 'net'
import path from 'path'
import { promisify } from 'util'
import { isRunningAsAdmin as nativeIsRunningAsAdmin } from '@uruhalushia/sparkle-native'
import {
  getAppConfig,
  getControledMihomoConfig,
  getProfileConfig,
  getProfileStr,
  patchAppConfig
} from '../config'
import {
  getLastAppProxySynthesis,
  getRuntimeConfig,
  loadAppProxyExtraProfiles
} from '../core/factory'
import { parseYaml } from '../utils/yaml'
import { getDirectCorePid, restartCore } from '../core/manager'
import { mihomoChangeProxy } from '../core/mihomoApi'
import { mainWindow } from '..'
import { getCoreStatus } from '../service/api'
import {
  appProxyBinPath,
  appProxyDllPath,
  appProxyLogPath,
  appProxyRuntimeConfigPath,
  appProxyStatePath,
  appProxySysPath
} from '../utils/dirs'
import { appendAppLog } from '../utils/log'
import {
  normalizeAppProxyConfig,
  synthesizeAppProxyWorkProfile,
  type SynthesizedRuleBinding
} from './appProxyConfig'
import { parseProxifierPpx } from './appProxyPpx'

const execFileAsync = promisify(execFile)

interface SavedAppProxyState {
  pipeName: string
  token: string
  pid: number
}

interface GoEngineStatus {
  running: boolean
  enabled: boolean
  pid: number
  dnscachePid: number
  uptimeSeconds: number
  ruleCount: number
  dnsMode: AppProxyDNSMode
  activeTcp: number
  totalTcp: number
  failedTcp: number
  activeUdp: number
  totalUdpPackets: number
  replyUdpPackets: number
  dnsProxied: number
  dnsLocalBypass: number
  holdQueueHits: number
  holdTimeouts: number
  passThruPackets: number
}

interface GoEngineConfigPayload {
  enabled: boolean
  defaultProxy: {
    address: string
    username?: string
    password?: string
    splitUdpByDestination?: boolean
  }
  bypassPrivateNetwork: boolean
  excludedPids: number[]
  dns: {
    mode: AppProxyDNSMode
    interceptDnscache: boolean
    upstreams: string[]
    exclusions: string[]
    domesticSuffixes: string[]
  }
  rules: Array<{
    id: string
    name: string
    enabled: boolean
    action: AppProxyRuleAction
    protocol: AppProxyRuleProtocol
    targets: AppProxyTarget[]
    ports: string
    includeChildren: boolean
    childExclusions: string[]
    proxy?: {
      address: string
      username?: string
      password?: string
      splitUdpByDestination?: boolean
    }
  }>
}

interface ActiveConnection {
  pipeName: string
  token: string
  pid: number
  child?: ChildProcess
  lastPayloadJson?: string
  lastWatchedMihomoPid?: number
}

interface GoFlowOwner {
  process?: string
  processPath?: string
  ruleName?: string
}

let activeConn: ActiveConnection | null = null
let cachedIsAdmin: boolean | null = null
let lastError: string | undefined
let opQueue: Promise<unknown> = Promise.resolve()
let cachedFlowOwners: Record<string, GoFlowOwner> = {}
let lastFlowOwnersAt = 0
let inflightFlowOwners: Promise<Record<string, GoFlowOwner>> | null = null

function enqueue<T>(fn: () => Promise<T>): Promise<T> {
  const next = opQueue.then(fn, fn)
  opQueue = next.catch(() => {})
  return next
}

export function isAppProxySupported(): boolean {
  return process.platform === 'win32' && process.arch === 'x64'
}

export function isAppProxyAvailable(): boolean {
  if (!isAppProxySupported()) return false
  return (
    existsSync(appProxyBinPath()) && existsSync(appProxyDllPath()) && existsSync(appProxySysPath())
  )
}

function checkIsAdmin(): boolean {
  if (process.platform !== 'win32') return false
  if (cachedIsAdmin !== null) return cachedIsAdmin
  try {
    cachedIsAdmin = nativeIsRunningAsAdmin()
  } catch {
    cachedIsAdmin = false
  }
  return cachedIsAdmin
}

function sendPipeRPC<T = unknown>(
  pipeName: string,
  token: string,
  method: string,
  params?: unknown,
  timeoutMs = 5000
): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const socket = net.createConnection(pipeName)
    let settled = false
    let buffer = ''

    const finish = (err?: unknown, data?: T): void => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      socket.destroy()
      if (err) reject(err)
      else resolve(data as T)
    }

    const timer = setTimeout(() => {
      finish(new Error(`应用代理引擎通信超时 (${method})`))
    }, timeoutMs)

    socket.once('error', (err) => finish(err))
    socket.once('connect', () => {
      const payload = JSON.stringify({
        id: crypto.randomBytes(4).toString('hex'),
        token,
        method,
        params
      })
      socket.write(`${payload}\n`)
    })
    socket.on('data', (chunk) => {
      buffer += chunk.toString('utf8')
      const idx = buffer.indexOf('\n')
      if (idx === -1) return
      const line = buffer.slice(0, idx).trim()
      try {
        const parsed = JSON.parse(line) as { ok: boolean; data?: T; error?: string }
        if (!parsed.ok) {
          finish(new Error(parsed.error || `引擎返回错误 (${method})`))
        } else {
          finish(undefined, parsed.data)
        }
      } catch (e) {
        finish(e)
      }
    })
  })
}

async function saveState(state: SavedAppProxyState): Promise<void> {
  await writeFile(appProxyStatePath(), JSON.stringify(state), { encoding: 'utf8', mode: 0o600 })
}

async function clearState(): Promise<void> {
  try {
    if (existsSync(appProxyStatePath())) {
      await rm(appProxyStatePath(), { force: true })
    }
  } catch {
    // ignore
  }
}

async function loadSavedState(): Promise<SavedAppProxyState | null> {
  try {
    if (!existsSync(appProxyStatePath())) return null
    const raw = await readFile(appProxyStatePath(), 'utf8')
    const parsed = JSON.parse(raw) as Partial<SavedAppProxyState>
    if (typeof parsed.pipeName === 'string' && typeof parsed.token === 'string') {
      return {
        pipeName: parsed.pipeName,
        token: parsed.token,
        pid: typeof parsed.pid === 'number' ? parsed.pid : 0
      }
    }
  } catch {
    // ignore
  }
  return null
}

async function resolveMihomoPid(): Promise<number> {
  const directPid = getDirectCorePid()
  if (directPid && directPid > 0) return directPid
  try {
    const st = await getCoreStatus()
    if (st.running && typeof st.pid === 'number' && st.pid > 0) {
      return st.pid
    }
  } catch {
    // ignore
  }
  return 0
}

function shouldSkipLoopbackAuth(skipPrefixes?: string[]): boolean {
  if (!Array.isArray(skipPrefixes)) return false
  return skipPrefixes.some((p) => {
    const v = String(p).trim()
    return v === '127.0.0.1/32' || v === '127.0.0.1/8' || v === '127.0.0.0/8' || v === '127.0.0.1'
  })
}

function parseFirstAuth(authList?: string[]): { username?: string; password?: string } {
  if (!Array.isArray(authList) || authList.length === 0) return {}
  const first = String(authList[0] ?? '').trim()
  const idx = first.indexOf(':')
  if (idx <= 0) return {}
  return {
    username: first.slice(0, idx),
    password: first.slice(idx + 1)
  }
}

async function buildEnginePayload(
  cfg: AppProxyConfig,
  bindings: Record<string, SynthesizedRuleBinding>,
  pausedByTun: boolean
): Promise<{ payload: GoEngineConfigPayload; defaultPort: number }> {
  const [controled, runtime] = await Promise.all([
    getControledMihomoConfig(),
    getRuntimeConfig().catch(() => undefined)
  ])
  const effectiveMihomo = runtime || controled
  const mixedPort =
    typeof effectiveMihomo?.['mixed-port'] === 'number' && effectiveMihomo['mixed-port'] > 0
      ? effectiveMihomo['mixed-port']
      : 7890

  const authRequired =
    Array.isArray(effectiveMihomo?.authentication) &&
    effectiveMihomo.authentication.length > 0 &&
    !shouldSkipLoopbackAuth(effectiveMihomo?.['skip-auth-prefixes'])
  const auth = authRequired ? parseFirstAuth(effectiveMihomo?.authentication) : {}

  const excludedPids = new Set<number>([process.pid])
  const mihomoPid = await resolveMihomoPid()
  if (mihomoPid > 0) excludedPids.add(mihomoPid)

  const defaultProxy = {
    address: `127.0.0.1:${mixedPort}`,
    ...(auth.username ? { username: auth.username, password: auth.password } : {}),
    splitUdpByDestination: true
  }

  const rules = cfg.rules
    .filter((r) => r.enabled && r.targets.length > 0)
    .map((r) => {
      const binding = bindings[r.id]
      if (r.action === 'proxy' && !binding && r.outboundMode !== 'rule') {
        // Target group/node missing in current profile: disable rule rather than routing to wrong outbound.
        return null
      }
      const proxy =
        r.action === 'proxy'
          ? {
              address: binding ? binding.address : defaultProxy.address,
              ...(auth.username ? { username: auth.username, password: auth.password } : {}),
              splitUdpByDestination: binding ? binding.splitUdpByDestination : true
            }
          : undefined
      return {
        id: r.id,
        name: r.name,
        enabled: true,
        action: r.action,
        protocol: r.protocol,
        targets: r.targets,
        ports: r.ports,
        includeChildren: r.includeChildren,
        childExclusions: r.childExclusions,
        ...(proxy ? { proxy } : {})
      }
    })
    .filter((item): item is NonNullable<typeof item> => item !== null)

  return {
    defaultPort: mixedPort,
    payload: {
      enabled: cfg.enable && !pausedByTun,
      defaultProxy,
      bypassPrivateNetwork: cfg.bypassPrivateNetwork,
      excludedPids: Array.from(excludedPids),
      dns: {
        mode: cfg.dns.mode,
        interceptDnscache: cfg.dns.interceptDnscache,
        upstreams: cfg.dns.upstreams,
        exclusions: cfg.dns.exclusions,
        domesticSuffixes: cfg.dns.domesticSuffixes
      },
      rules
    }
  }
}

async function tryReconnectExisting(): Promise<ActiveConnection | null> {
  if (activeConn) {
    try {
      await sendPipeRPC(activeConn.pipeName, activeConn.token, 'ping', undefined, 1500)
      return activeConn
    } catch {
      activeConn = null
    }
  }
  const saved = await loadSavedState()
  if (!saved) return null
  try {
    const status = await sendPipeRPC<GoEngineStatus>(
      saved.pipeName,
      saved.token,
      'status',
      undefined,
      1500
    )
    activeConn = {
      pipeName: saved.pipeName,
      token: saved.token,
      pid: status?.pid || saved.pid
    }
    const mihomoPid = await resolveMihomoPid()
    await sendPipeRPC(activeConn.pipeName, activeConn.token, 'update_watch_pids', {
      parentPid: process.pid,
      mihomoPid
    }).catch(() => {})
    return activeConn
  } catch {
    await clearState()
    return null
  }
}

function escapePsSingleQuoted(value: string): string {
  return value.replace(/'/g, "''")
}

async function waitForPipeReady(
  pipeName: string,
  token: string,
  timeoutMs: number
): Promise<GoEngineStatus> {
  const deadline = Date.now() + timeoutMs
  let lastErr: unknown
  while (Date.now() < deadline) {
    try {
      return await sendPipeRPC<GoEngineStatus>(pipeName, token, 'status', undefined, 1000)
    } catch (e) {
      lastErr = e
      await new Promise<void>((r) => {
        setTimeout(r, 250)
      })
    }
  }
  throw new Error(
    `等待应用代理引擎启动超时：${lastErr instanceof Error ? lastErr.message : String(lastErr)}`
  )
}

async function ensureHelperRunning(initialPayload: GoEngineConfigPayload): Promise<ActiveConnection> {
  const existing = await tryReconnectExisting()
  if (existing) {
    return existing
  }
  if (!isAppProxyAvailable()) {
    throw new Error('缺少应用代理组件（sparkle-app-proxy.exe 或 WinDivert 驱动文件）')
  }

  const binPath = appProxyBinPath()
  const dllPath = appProxyDllPath()
  const cfgPath = appProxyRuntimeConfigPath()
  const logPath = appProxyLogPath()
  await writeFile(cfgPath, JSON.stringify(initialPayload, null, 2), {
    encoding: 'utf8',
    mode: 0o600
  })

  const pipeName = `\\\\.\\pipe\\sparklepro-app-proxy-${crypto.randomBytes(6).toString('hex')}`
  const token = crypto.randomBytes(24).toString('hex')
  const mihomoPid = await resolveMihomoPid()

  const args = [
    '--config',
    cfgPath,
    '--dll',
    dllPath,
    '--pipe',
    pipeName,
    '--token',
    token,
    '--parent-pid',
    String(process.pid),
    '--mihomo-pid',
    String(mihomoPid),
    '--log-file',
    logPath,
    '--stats-interval',
    '30'
  ]

  let child: ChildProcess | undefined
  if (checkIsAdmin()) {
    child = spawn(binPath, args, {
      cwd: path.dirname(binPath),
      windowsHide: true,
      detached: true,
      stdio: 'ignore'
    })
    child.unref()
  } else {
    // Non-blocking UAC elevation via PowerShell Start-Process -Verb RunAs (does not block on long-running daemon).
    const psArgs = args.map((a) => `'${escapePsSingleQuoted(a)}'`).join(', ')
    const cmd = `Start-Process -FilePath '${escapePsSingleQuoted(binPath)}' -ArgumentList @(${psArgs}) -WorkingDirectory '${escapePsSingleQuoted(path.dirname(binPath))}' -Verb RunAs -WindowStyle Hidden`
    try {
      await execFileAsync(
        'powershell.exe',
        ['-NoProfile', '-NonInteractive', '-WindowStyle', 'Hidden', '-Command', cmd],
        { windowsHide: true, timeout: 60000 }
      )
    } catch (e) {
      throw new Error(
        `管理员提权被取消或失败：${e instanceof Error ? e.message : String(e)}`
      )
    }
  }

  const st = await waitForPipeReady(pipeName, token, 15000)
  const conn: ActiveConnection = {
    pipeName,
    token,
    pid: st.pid || child?.pid || 0,
    child,
    lastPayloadJson: JSON.stringify(initialPayload),
    lastWatchedMihomoPid: mihomoPid
  }
  activeConn = conn
  await saveState({ pipeName, token, pid: conn.pid })
  await appendAppLog(`[AppProxy]: helper started (pid=${conn.pid}, pipe=${pipeName})\n`).catch(
    () => {}
  )
  return conn
}

async function stopHelperInternal(): Promise<void> {
  const conn = activeConn || (await tryReconnectExisting())
  activeConn = null
  cachedFlowOwners = {}
  lastFlowOwnersAt = 0
  if (conn) {
    try {
      await sendPipeRPC(conn.pipeName, conn.token, 'shutdown', undefined, 2500)
    } catch {
      // ignore
    }
  }
  await clearState()
}

function isLoopbackSource(ip?: string): boolean {
  if (!ip) return false
  return ip === '127.0.0.1' || ip === '::1' || ip === '::ffff:127.0.0.1'
}

function needsFlowAttribution(conn: ControllerConnectionDetail): boolean {
  if (!isLoopbackSource(conn.metadata?.sourceIP)) return false
  if (!conn.metadata?.sourcePort) return false
  const proc = (conn.metadata.process || '').trim().toLowerCase()
  return proc === '' || proc === 'sparkle-app-proxy.exe' || proc === 'sparkle-app-proxy'
}

async function fetchFlowOwners(conn: ActiveConnection): Promise<Record<string, GoFlowOwner>> {
  if (inflightFlowOwners) return inflightFlowOwners
  inflightFlowOwners = sendPipeRPC<Record<string, GoFlowOwner>>(
    conn.pipeName,
    conn.token,
    'flow_owners',
    undefined,
    600
  )
    .then((map) => {
      if (map && typeof map === 'object') {
        cachedFlowOwners = map
        lastFlowOwnersAt = Date.now()
      }
      return cachedFlowOwners
    })
    .catch(() => cachedFlowOwners)
    .finally(() => {
      inflightFlowOwners = null
    })
  return inflightFlowOwners
}

/**
 * Replaces `sparkle-app-proxy.exe` / empty (`127.0.0.1`) process metadata on Mihomo connections
 * with the real originating Windows process and executable path tracked by the Go engine.
 */
export async function enrichMihomoConnections(
  data: ControllerConnections
): Promise<ControllerConnections> {
  if (!isAppProxySupported() || !activeConn || !Array.isArray(data?.connections)) {
    return data
  }
  const candidates = data.connections.filter(needsFlowAttribution)
  if (candidates.length === 0) {
    return data
  }

  let owners = cachedFlowOwners
  const stale = Date.now() - lastFlowOwnersAt > 400
  const hasMiss = candidates.some((c) => {
    const key = `${(c.metadata.network || 'tcp').toLowerCase()}:${c.metadata.sourcePort}`
    return !owners[key]
  })
  if (stale || hasMiss) {
    owners = await fetchFlowOwners(activeConn)
  }

  for (const c of candidates) {
    const key = `${(c.metadata.network || 'tcp').toLowerCase()}:${c.metadata.sourcePort}`
    const owner = owners[key]
    if (!owner) continue
    if (owner.process) {
      c.metadata.process = owner.process
    }
    if (owner.processPath) {
      c.metadata.processPath = owner.processPath
    }
  }
  return data
}

function emitStatus(status: AppProxyStatus): void {
  try {
    mainWindow?.webContents.send('appProxyStatusUpdated', status)
    ipcMain.emit('updateTrayMenu')
  } catch {
    // ignore
  }
}

export async function getAppProxyConfig(): Promise<AppProxyConfig> {
  const appCfg = await getAppConfig()
  return normalizeAppProxyConfig(appCfg.appProxy)
}

export async function getAppProxyStatus(): Promise<AppProxyStatus> {
  const supported = isAppProxySupported()
  const available = isAppProxyAvailable()
  const isAdmin = checkIsAdmin()
  const [cfg, controled] = await Promise.all([getAppProxyConfig(), getControledMihomoConfig()])
  const pausedByTun = Boolean(controled?.tun?.enable)
  const defaultPort =
    typeof controled?.['mixed-port'] === 'number' && controled['mixed-port'] > 0
      ? controled['mixed-port']
      : 7890
  const synthesis = getLastAppProxySynthesis()

  const base: AppProxyStatus = {
    supported,
    available,
    isAdmin,
    running: false,
    enabled: cfg.enable,
    pausedByTun,
    pid: 0,
    dnscachePid: 0,
    uptimeSeconds: 0,
    ruleCount: cfg.rules.filter((r) => r.enabled && r.targets.length > 0).length,
    dnsMode: cfg.dns.mode,
    defaultPort,
    activeTcp: 0,
    totalTcp: 0,
    failedTcp: 0,
    activeUdp: 0,
    totalUdpPackets: 0,
    replyUdpPackets: 0,
    dnsProxied: 0,
    dnsLocalBypass: 0,
    holdQueueHits: 0,
    holdTimeouts: 0,
    passThruPackets: 0,
    missingTargets: synthesis?.missingTargets || {},
    lastError
  }

  if (!supported) return base

  const conn = await tryReconnectExisting()
  if (!conn) return base

  try {
    const st = await sendPipeRPC<GoEngineStatus>(conn.pipeName, conn.token, 'status', undefined, 2000)
    return {
      ...base,
      running: st.running,
      enabled: st.enabled,
      pid: st.pid,
      dnscachePid: st.dnscachePid,
      uptimeSeconds: st.uptimeSeconds,
      ruleCount: st.ruleCount,
      dnsMode: st.dnsMode || cfg.dns.mode,
      activeTcp: st.activeTcp,
      totalTcp: st.totalTcp,
      failedTcp: st.failedTcp,
      activeUdp: st.activeUdp,
      totalUdpPackets: st.totalUdpPackets,
      replyUdpPackets: st.replyUdpPackets,
      dnsProxied: st.dnsProxied,
      dnsLocalBypass: st.dnsLocalBypass,
      holdQueueHits: st.holdQueueHits,
      holdTimeouts: st.holdTimeouts,
      passThruPackets: st.passThruPackets
    }
  } catch {
    activeConn = null
    return base
  }
}

async function applyAppProxyInternal(
  nextCfg: AppProxyConfig,
  allowCoreRestart: boolean
): Promise<AppProxyApplyResult> {
  lastError = undefined
  if (!isAppProxySupported()) {
    return { status: await getAppProxyStatus(), restartedCore: false }
  }

  const [controled, runtime, profileCfg] = await Promise.all([
    getControledMihomoConfig(),
    getRuntimeConfig().catch(() => undefined),
    getProfileConfig().catch(() => undefined)
  ])
  const pausedByTun = Boolean(controled?.tun?.enable)
  const prevSynthesis = getLastAppProxySynthesis()

  // Compute what work-profile listeners/groups the new config requires.
  const extraProfiles = runtime
    ? await loadAppProxyExtraProfiles(nextCfg, profileCfg?.current)
    : undefined
  const previewSynthesis = runtime
    ? synthesizeAppProxyWorkProfile(runtime, nextCfg, extraProfiles, profileCfg?.current)
    : undefined

  const prevSig = prevSynthesis?.listenerSignature ?? ''
  const nextSig = previewSynthesis?.listenerSignature ?? ''
  const needsCoreRestart = allowCoreRestart && Boolean(runtime) && prevSig !== nextSig

  let restartedCore = false
  if (needsCoreRestart) {
    await restartCore()
    restartedCore = true
  } else if (previewSynthesis && !pausedByTun && nextCfg.enable) {
    // Hot-switch any fixed-node synthetic select group via Mihomo REST API without restarting core!
    for (const binding of Object.values(previewSynthesis.bindings)) {
      if (binding.syntheticGroupName && binding.initialNodeName) {
        const prevNode = prevSynthesis?.bindings[binding.ruleId]?.initialNodeName
        if (prevNode && prevNode !== binding.initialNodeName) {
          await mihomoChangeProxy(binding.syntheticGroupName, binding.initialNodeName).catch(
            () => {}
          )
        }
      }
    }
  }

  const effectiveBindings =
    (restartedCore ? getLastAppProxySynthesis()?.bindings : previewSynthesis?.bindings) || {}

  if (!nextCfg.enable) {
    await stopHelperInternal()
    const st = await getAppProxyStatus()
    emitStatus(st)
    return { status: st, restartedCore }
  }

  if (pausedByTun) {
    // TUN has priority: pause helper without altering user's TUN setting.
    const existing = await tryReconnectExisting()
    if (existing) {
      const { payload } = await buildEnginePayload(nextCfg, effectiveBindings, true)
      const payloadJson = JSON.stringify(payload)
      if (existing.lastPayloadJson !== payloadJson) {
        await sendPipeRPC(existing.pipeName, existing.token, 'update_config', payload).catch(() => {})
        existing.lastPayloadJson = payloadJson
      }
    }
    const st = await getAppProxyStatus()
    emitStatus(st)
    return { status: st, restartedCore }
  }

  const { payload } = await buildEnginePayload(nextCfg, effectiveBindings, false)
  const conn = await ensureHelperRunning(payload)
  const payloadJson = JSON.stringify(payload)
  if (conn.lastPayloadJson !== payloadJson) {
    await writeFile(appProxyRuntimeConfigPath(), JSON.stringify(payload, null, 2), {
      encoding: 'utf8',
      mode: 0o600
    }).catch(() => {})
    await sendPipeRPC(conn.pipeName, conn.token, 'update_config', payload)
    conn.lastPayloadJson = payloadJson
  }
  const mihomoPid = await resolveMihomoPid()
  if (conn.lastWatchedMihomoPid !== mihomoPid) {
    await sendPipeRPC(conn.pipeName, conn.token, 'update_watch_pids', {
      parentPid: process.pid,
      mihomoPid
    }).catch(() => {})
    conn.lastWatchedMihomoPid = mihomoPid
  }

  const st = await getAppProxyStatus()
  emitStatus(st)
  return { status: st, restartedCore }
}

export async function saveAppProxyConfig(raw: Partial<AppProxyConfig>): Promise<AppProxyApplyResult> {
  return enqueue(async () => {
    const normalized = normalizeAppProxyConfig(raw)
    await patchAppConfig({ appProxy: normalized })
    mainWindow?.webContents.send('appConfigUpdated')
    try {
      return await applyAppProxyInternal(normalized, true)
    } catch (e) {
      lastError = e instanceof Error ? e.message : String(e)
      const st = await getAppProxyStatus()
      emitStatus(st)
      throw e
    }
  })
}

export async function toggleAppProxy(enable: boolean): Promise<AppProxyApplyResult> {
  return enqueue(async () => {
    const current = await getAppProxyConfig()
    const next: AppProxyConfig = { ...current, enable }
    try {
      await patchAppConfig({ appProxy: next })
      const res = await applyAppProxyInternal(next, true)
      mainWindow?.webContents.send('appConfigUpdated')
      return res
    } catch (e) {
      // Roll back enabled flag if first-time driver elevation/startup was canceled or failed.
      if (enable) {
        await patchAppConfig({ appProxy: { ...current, enable: false } }).catch(() => {})
        mainWindow?.webContents.send('appConfigUpdated')
      }
      lastError = e instanceof Error ? e.message : String(e)
      const st = await getAppProxyStatus()
      emitStatus(st)
      throw e
    }
  })
}

export async function syncAppProxyWithCore(): Promise<void> {
  if (!isAppProxySupported()) return
  await enqueue(async () => {
    const cfg = await getAppProxyConfig()
    if (!cfg.enable) {
      await stopHelperInternal()
      return
    }
    try {
      // Core just started/restarted with fresh work profile; do not trigger another core restart here.
      await applyAppProxyInternal(cfg, false)
    } catch (e) {
      lastError = e instanceof Error ? e.message : String(e)
      await appendAppLog(`[AppProxy]: sync with core failed, ${lastError}\n`).catch(() => {})
      const st = await getAppProxyStatus()
      emitStatus(st)
    }
  })
}

export async function initAppProxy(): Promise<void> {
  if (!isAppProxySupported()) return
  await enqueue(async () => {
    await tryReconnectExisting()
    const cfg = await getAppProxyConfig()
    if (cfg.enable) {
      try {
        await applyAppProxyInternal(cfg, false)
      } catch (e) {
        lastError = e instanceof Error ? e.message : String(e)
        await appendAppLog(`[AppProxy]: init failed, ${lastError}\n`).catch(() => {})
      }
    } else {
      // Ensure no stray helper remains if app proxy is disabled in config.
      await stopHelperInternal()
    }
  })
}

export async function prepareAppProxyForLightweightCore(): Promise<void> {
  if (!isAppProxySupported()) return
  const conn = await tryReconnectExisting()
  if (!conn) return
  const mihomoPid = await resolveMihomoPid()
  if (mihomoPid > 0) {
    // Hand over liveness tracking solely to Mihomo PID so helper stays active while UI exits.
    await sendPipeRPC(conn.pipeName, conn.token, 'update_watch_pids', {
      parentPid: 0,
      mihomoPid
    }).catch(() => {})
  }
}

export async function stopAppProxy(): Promise<void> {
  if (!isAppProxySupported()) return
  await enqueue(async () => {
    await stopHelperInternal()
  })
}

export async function listAppProxyProcesses(): Promise<AppProxyRunningProcess[]> {
  if (!isAppProxySupported()) return []
  const conn = await tryReconnectExisting()
  if (conn) {
    try {
      const list = await sendPipeRPC<AppProxyRunningProcess[]>(
        conn.pipeName,
        conn.token,
        'list_processes',
        undefined,
        3000
      )
      if (Array.isArray(list)) return list
    } catch {
      // fall through to PowerShell fallback when helper isn't running yet
    }
  }
  try {
    const ps =
      '$OutputEncoding = [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath } | Select-Object @{n="pid";e={[int]$_.ProcessId}},@{n="parentPid";e={[int]$_.ParentProcessId}},@{n="name";e={$_.Name}},@{n="path";e={$_.ExecutablePath}} | ConvertTo-Json -Compress'
    const { stdout } = await execFileAsync(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-Command', ps],
      { windowsHide: true, timeout: 8000, maxBuffer: 2 * 1024 * 1024, encoding: 'utf8' }
    )
    const trimmed = stdout.trim()
    if (!trimmed) return []
    const parsed = JSON.parse(trimmed)
    const items = Array.isArray(parsed) ? parsed : [parsed]
    return items
      .filter((p) => p && typeof p.path === 'string' && p.path.length > 0)
      .map((p) => ({
        pid: Number(p.pid) || 0,
        parentPid: Number(p.parentPid) || 0,
        name: String(p.name || path.basename(p.path)),
        path: String(p.path),
        dir: path.dirname(String(p.path))
      }))
      .sort((a, b) => a.name.toLowerCase().localeCompare(b.name.toLowerCase()))
  } catch {
    return []
  }
}

export async function importProxifierPpx(filePath?: string): Promise<AppProxyPpxImportResult> {
  let targetPath = filePath
  if (!targetPath) {
    const defaultDir = process.env.APPDATA
      ? path.join(process.env.APPDATA, 'Proxifier4', 'Profiles')
      : undefined
    const picked = await dialog.showOpenDialog({
      title: '选择 Proxifier 配置文件 (.ppx)',
      defaultPath: defaultDir && existsSync(defaultDir) ? defaultDir : undefined,
      filters: [{ name: 'Proxifier Profile', extensions: ['ppx', 'xml'] }],
      properties: ['openFile']
    })
    if (picked.canceled || picked.filePaths.length === 0) {
      return { canceled: true, rules: [], skippedNames: [] }
    }
    targetPath = picked.filePaths[0]
  }
  const xml = await readFile(targetPath, 'utf8')
  const parsed = parseProxifierPpx(xml)
  return {
    ...parsed,
    filePath: targetPath
  }
}

export async function browseAppProxyExe(): Promise<string | null> {
  const picked = await dialog.showOpenDialog({
    title: '选择目标应用程序 (.exe)',
    filters: [{ name: 'Windows 应用程序', extensions: ['exe'] }],
    properties: ['openFile']
  })
  if (picked.canceled || picked.filePaths.length === 0) return null
  return picked.filePaths[0]
}

export async function getAppProxyProfileNodes(): Promise<AppProxyProfileNodeSource[]> {
  const profileCfg = await getProfileConfig().catch(() => ({ items: [] }) as ProfileConfig)
  const items = Array.isArray(profileCfg?.items) ? profileCfg.items : []
  const currentId = profileCfg?.current

  const sources = await Promise.all(
    items.map(async (item): Promise<AppProxyProfileNodeSource> => {
      const nodes: string[] = []
      try {
        const raw = await getProfileStr(item.id)
        const parsed = parseYaml<MihomoConfig>(raw)
        if (parsed && Array.isArray(parsed.proxies)) {
          for (const p of parsed.proxies as unknown as Record<string, unknown>[]) {
            const name = p && typeof p === 'object' ? String(p.name ?? '').trim() : ''
            if (name) nodes.push(name)
          }
        }
      } catch {
        // Ignore unparseable/empty profiles so valid subscriptions remain selectable.
      }
      return {
        id: item.id,
        name: item.name || item.id,
        isCurrent: item.id === currentId,
        nodes
      }
    })
  )

  return sources.sort((a, b) => Number(b.isCurrent) - Number(a.isCurrent))
}

export async function browseAppProxyDir(): Promise<string | null> {
  const picked = await dialog.showOpenDialog({
    title: '选择应用安装目录（匹配该目录及子目录下所有 EXE）',
    properties: ['openDirectory']
  })
  if (picked.canceled || picked.filePaths.length === 0) return null
  return picked.filePaths[0]
}
