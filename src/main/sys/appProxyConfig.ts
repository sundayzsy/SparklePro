export const DEFAULT_APP_PROXY_CONFIG: AppProxyConfig = {
  enable: false,
  bypassPrivateNetwork: true,
  dns: {
    mode: 'smart',
    interceptDnscache: true,
    upstreams: ['1.1.1.1:53', '8.8.8.8:53'],
    exclusions: ['localhost', '*.local', '*.lan', '%ComputerName%'],
    domesticSuffixes: []
  },
  rules: []
}

const APP_PROXY_PORT_BASE = 17891
const SYNTHETIC_GROUP_PREFIX = 'AppProxy::'

export interface SynthesizedRuleBinding {
  ruleId: string
  address: string
  splitUdpByDestination: boolean
  syntheticGroupName?: string
  initialNodeName?: string
}

export interface ExternalAppProxyProfile {
  id: string
  name: string
  profile: MihomoConfig
}

export interface WorkProfileSynthesisResult {
  workProfile: MihomoConfig
  bindings: Record<string, SynthesizedRuleBinding>
  missingTargets: Record<string, string>
  listenerSignature: string
}

export function resolveAppProxyMatchKind(
  rawKind: unknown,
  value: string
): Exclude<AppProxyMatchKind, 'auto'> {
  if (rawKind === 'exact' || rawKind === 'dir' || rawKind === 'glob' || rawKind === 'name') {
    return rawKind
  }
  const normalized = value.trim().replace(/\//g, '\\')
  if (/[*?]/.test(normalized)) {
    return 'glob'
  }
  if (normalized.endsWith('\\')) {
    return 'dir'
  }
  if (normalized.includes('\\')) {
    const base = normalized.slice(normalized.lastIndexOf('\\') + 1).toLowerCase()
    if (!base.endsWith('.exe') && !base.includes('.')) {
      return 'dir'
    }
    return 'exact'
  }
  return 'name'
}

export function normalizeAppProxyConfig(raw?: Partial<AppProxyConfig>): AppProxyConfig {
  const dnsRaw = raw?.dns
  const mode: AppProxyDNSMode =
    dnsRaw?.mode === 'strict' || dnsRaw?.mode === 'off' || dnsRaw?.mode === 'smart'
      ? dnsRaw.mode
      : 'smart'

  const rules: AppProxyRule[] = Array.isArray(raw?.rules)
    ? raw.rules
        .filter((r): r is AppProxyRule => Boolean(r && typeof r === 'object'))
        .map((r, idx) => ({
          id: typeof r.id === 'string' && r.id.trim() ? r.id.trim() : `rule-${idx + 1}`,
          name: typeof r.name === 'string' && r.name.trim() ? r.name.trim() : `规则 ${idx + 1}`,
          enabled: r.enabled !== false,
          action: r.action === 'direct' ? 'direct' : 'proxy',
          protocol:
            r.protocol === 'tcp' || r.protocol === 'udp' || r.protocol === 'both'
              ? r.protocol
              : 'both',
          targets: Array.isArray(r.targets)
            ? r.targets
                .filter((t): t is AppProxyTarget => Boolean(t && typeof t.value === 'string'))
                .map((t): AppProxyTarget => {
                  const val = t.value.trim()
                  return {
                    kind: resolveAppProxyMatchKind(t.kind, val),
                    value: val
                  }
                })
                .filter((t) => t.value.length > 0)
            : [],
          ports: typeof r.ports === 'string' ? r.ports.trim() : '',
          includeChildren: Boolean(r.includeChildren),
          childExclusions: Array.isArray(r.childExclusions)
            ? r.childExclusions.map((s) => String(s).trim()).filter(Boolean)
            : [],
          outboundMode:
            r.outboundMode === 'group' || r.outboundMode === 'node' ? r.outboundMode : 'rule',
          outboundName:
            typeof r.outboundName === 'string' && r.outboundName.trim()
              ? r.outboundName.trim()
              : undefined,
          outboundProfileId:
            r.outboundMode === 'node' &&
            typeof r.outboundProfileId === 'string' &&
            r.outboundProfileId.trim()
              ? r.outboundProfileId.trim()
              : undefined,
          outboundProfileName:
            r.outboundMode === 'node' &&
            typeof r.outboundProfileName === 'string' &&
            r.outboundProfileName.trim()
              ? r.outboundProfileName.trim()
              : undefined
        }))
    : []

  return {
    enable: Boolean(raw?.enable),
    bypassPrivateNetwork: raw?.bypassPrivateNetwork !== false,
    dns: {
      mode,
      interceptDnscache: dnsRaw?.interceptDnscache !== false,
      upstreams:
        Array.isArray(dnsRaw?.upstreams) && dnsRaw.upstreams.length > 0
          ? dnsRaw.upstreams.map((s) => String(s).trim()).filter(Boolean)
          : [...DEFAULT_APP_PROXY_CONFIG.dns.upstreams],
      exclusions: Array.isArray(dnsRaw?.exclusions)
        ? dnsRaw.exclusions.map((s) => String(s).trim()).filter(Boolean)
        : [...DEFAULT_APP_PROXY_CONFIG.dns.exclusions],
      domesticSuffixes: Array.isArray(dnsRaw?.domesticSuffixes)
        ? dnsRaw.domesticSuffixes.map((s) => String(s).trim()).filter(Boolean)
        : []
    },
    rules
  }
}

export function syntheticGroupNameForRule(ruleId: string): string {
  return `${SYNTHETIC_GROUP_PREFIX}${ruleId}`
}

function collectUsedPorts(profile: MihomoConfig): Set<number> {
  const used = new Set<number>()
  for (const key of [
    'mixed-port',
    'port',
    'socks-port',
    'redir-port',
    'tproxy-port'
  ] as const) {
    const val = profile[key]
    if (typeof val === 'number' && val > 0 && val <= 65535) {
      used.add(val)
    }
  }
  const listeners = (profile as MihomoConfig & { listeners?: Record<string, unknown>[] }).listeners
  if (Array.isArray(listeners)) {
    for (const l of listeners) {
      const p = Number(l?.port)
      if (Number.isInteger(p) && p > 0 && p <= 65535) {
        used.add(p)
      }
    }
  }
  return used
}

function allocatePort(used: Set<number>, cursor: { next: number }): number {
  while (used.has(cursor.next) && cursor.next < 65000) {
    cursor.next++
  }
  const chosen = cursor.next
  used.add(chosen)
  cursor.next++
  return chosen
}

function extractNamedItems(list: unknown): string[] {
  if (!Array.isArray(list)) return []
  const names: string[] = []
  for (const item of list) {
    if (item && typeof item === 'object' && 'name' in item) {
      const name = String((item as { name?: unknown }).name ?? '').trim()
      if (name) names.push(name)
    }
  }
  return names
}

function uniqueProxyName(preferred: string, usedNames: Set<string>): string {
  if (!usedNames.has(preferred)) {
    usedNames.add(preferred)
    return preferred
  }
  for (let i = 2; i < 1000; i++) {
    const candidate = `${preferred} #${i}`
    if (!usedNames.has(candidate)) {
      usedNames.add(candidate)
      return candidate
    }
  }
  const fallback = `${preferred} #${Date.now()}`
  usedNames.add(fallback)
  return fallback
}

/**
 * Synthesizes loopback SOCKS5 listeners (and dedicated `select` groups for single-node rules)
 * strictly onto a cloned work profile so the in-memory runtime snapshot, Gist, and WebDAV stay pure.
 * When a single-node rule targets another subscription (`outboundProfileId`), only the referenced
 * proxy node (and its `dialer-proxy` chain if any) is cloned into `workProfile.proxies`.
 */
export function synthesizeAppProxyWorkProfile(
  baseProfile: MihomoConfig,
  rawCfg?: Partial<AppProxyConfig>,
  extraProfiles?: Map<string, ExternalAppProxyProfile>,
  currentProfileId?: string
): WorkProfileSynthesisResult {
  const workProfile = structuredClone(baseProfile)
  const cfg = normalizeAppProxyConfig(rawCfg)
  const mixedPort =
    typeof workProfile['mixed-port'] === 'number' && workProfile['mixed-port'] > 0
      ? workProfile['mixed-port']
      : 7890
  const defaultAddr = `127.0.0.1:${mixedPort}`

  const bindings: Record<string, SynthesizedRuleBinding> = {}
  const missingTargets: Record<string, string> = {}

  if (!cfg.enable || workProfile.tun?.enable) {
    return {
      workProfile,
      bindings,
      missingTargets,
      listenerSignature: ''
    }
  }

  const groupNames = extractNamedItems(workProfile['proxy-groups'])
  const proxyNames = extractNamedItems(workProfile.proxies)
  const groupSet = new Set(groupNames)
  const proxySet = new Set(proxyNames)
  const allUsedNames = new Set<string>([...groupNames, ...proxyNames, 'DIRECT', 'REJECT', 'GLOBAL'])
  const usedPorts = collectUsedPorts(workProfile)
  const portCursor = { next: APP_PROXY_PORT_BASE }

  const existingListeners = Array.isArray(workProfile.listeners)
    ? [...workProfile.listeners]
    : []
  const existingGroups = Array.isArray(workProfile['proxy-groups'])
    ? [...(workProfile['proxy-groups'] as Record<string, unknown>[])]
    : []
  const existingProxies = Array.isArray(workProfile.proxies)
    ? [...(workProfile.proxies as unknown as Record<string, unknown>[])]
    : []

  const groupPortMap = new Map<string, number>()
  const injectedExternalProxies = new Map<string, string>()
  const signatureParts: string[] = []
  let addedListeners = false
  let addedGroups = false
  let addedProxies = false

  const injectExternalProxy = (
    ext: ExternalAppProxyProfile,
    origName: string,
    visiting = new Set<string>()
  ): string | undefined => {
    const cacheKey = `${ext.id}::${origName}`
    const cached = injectedExternalProxies.get(cacheKey)
    if (cached) return cached
    if (visiting.has(cacheKey)) return undefined
    visiting.add(cacheKey)

    const sourceList = Array.isArray(ext.profile.proxies)
      ? (ext.profile.proxies as unknown as Record<string, unknown>[])
      : []
    const found = sourceList.find(
      (p) => p && typeof p === 'object' && String(p.name ?? '').trim() === origName
    )
    if (!found) return undefined

    const cloned = structuredClone(found)
    const dialer = typeof cloned['dialer-proxy'] === 'string' ? cloned['dialer-proxy'].trim() : ''
    if (dialer) {
      const injectedDialer = injectExternalProxy(ext, dialer, visiting)
      if (injectedDialer) {
        cloned['dialer-proxy'] = injectedDialer
      }
    }

    const displayName = uniqueProxyName(`[${ext.name}] ${origName}`, allUsedNames)
    cloned.name = displayName
    existingProxies.push(cloned)
    addedProxies = true
    injectedExternalProxies.set(cacheKey, displayName)
    return displayName
  }

  for (const rule of cfg.rules) {
    if (!rule.enabled || rule.action !== 'proxy' || rule.targets.length === 0) {
      continue
    }

    if (rule.outboundMode === 'rule' || !rule.outboundName) {
      bindings[rule.id] = {
        ruleId: rule.id,
        address: defaultAddr,
        splitUdpByDestination: true
      }
      continue
    }

    if (rule.outboundMode === 'group') {
      if (!groupSet.has(rule.outboundName)) {
        missingTargets[rule.id] = `策略组「${rule.outboundName}」在当前订阅中不存在`
        continue
      }
      let port = groupPortMap.get(rule.outboundName)
      if (!port) {
        port = allocatePort(usedPorts, portCursor)
        groupPortMap.set(rule.outboundName, port)
        existingListeners.push({
          name: `sparklepro-group-${groupPortMap.size}`,
          type: 'socks',
          listen: '127.0.0.1',
          port,
          udp: true,
          proxy: rule.outboundName
        })
        addedListeners = true
        signatureParts.push(`group:${rule.outboundName}:${port}`)
      }
      bindings[rule.id] = {
        ruleId: rule.id,
        address: `127.0.0.1:${port}`,
        splitUdpByDestination: false
      }
      continue
    }

    if (rule.outboundMode === 'node') {
      const isExternal = Boolean(
        rule.outboundProfileId && (!currentProfileId || rule.outboundProfileId !== currentProfileId)
      )
      const synthGroup = syntheticGroupNameForRule(rule.id)

      if (isExternal && rule.outboundProfileId) {
        const ext = extraProfiles?.get(rule.outboundProfileId)
        if (!ext) {
          missingTargets[rule.id] =
            `订阅「${rule.outboundProfileName || rule.outboundProfileId}」不存在或无法解析`
          continue
        }
        const injectedName = injectExternalProxy(ext, rule.outboundName)
        if (!injectedName) {
          missingTargets[rule.id] = `节点「${rule.outboundName}」在订阅「${ext.name}」中不存在`
          continue
        }

        existingGroups.push({
          name: synthGroup,
          type: 'select',
          hidden: true,
          proxies: [injectedName, 'DIRECT']
        })
        addedGroups = true

        const port = allocatePort(usedPorts, portCursor)
        existingListeners.push({
          name: `sparklepro-node-${rule.id}`,
          type: 'socks',
          listen: '127.0.0.1',
          port,
          udp: true,
          proxy: synthGroup
        })
        addedListeners = true
        signatureParts.push(`extnode:${rule.outboundProfileId}:${injectedName}:${synthGroup}:${port}`)

        bindings[rule.id] = {
          ruleId: rule.id,
          address: `127.0.0.1:${port}`,
          splitUdpByDestination: false,
          syntheticGroupName: synthGroup,
          initialNodeName: injectedName
        }
        continue
      }

      const targetExists = proxySet.has(rule.outboundName) || groupSet.has(rule.outboundName)
      if (!targetExists) {
        missingTargets[rule.id] = `节点「${rule.outboundName}」在当前订阅中不存在`
        continue
      }
      const candidates = [rule.outboundName, ...proxyNames.filter((n) => n !== rule.outboundName)]
      if (!candidates.includes('DIRECT')) {
        candidates.push('DIRECT')
      }
      existingGroups.push({
        name: synthGroup,
        type: 'select',
        hidden: true,
        proxies: candidates
      })
      addedGroups = true

      const port = allocatePort(usedPorts, portCursor)
      existingListeners.push({
        name: `sparklepro-node-${rule.id}`,
        type: 'socks',
        listen: '127.0.0.1',
        port,
        udp: true,
        proxy: synthGroup
      })
      addedListeners = true
      signatureParts.push(`node:${synthGroup}:${port}`)

      bindings[rule.id] = {
        ruleId: rule.id,
        address: `127.0.0.1:${port}`,
        splitUdpByDestination: false,
        syntheticGroupName: synthGroup,
        initialNodeName: rule.outboundName
      }
    }
  }

  if (addedProxies) {
    workProfile.proxies = existingProxies as unknown as []
  }
  if (addedGroups) {
    workProfile['proxy-groups'] = existingGroups as unknown as []
  }
  if (addedListeners) {
    workProfile.listeners = existingListeners
  }

  return {
    workProfile,
    bindings,
    missingTargets,
    listenerSignature: signatureParts.sort().join('|')
  }
}
