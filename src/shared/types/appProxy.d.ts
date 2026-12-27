type AppProxyDNSMode = 'smart' | 'strict' | 'off'
type AppProxyRuleAction = 'proxy' | 'direct'
type AppProxyRuleProtocol = 'both' | 'tcp' | 'udp'
type AppProxyMatchKind = 'auto' | 'exact' | 'dir' | 'glob' | 'name'
type AppProxyOutboundMode = 'rule' | 'group' | 'node'

interface AppProxyTarget {
  kind: AppProxyMatchKind
  value: string
}

interface AppProxyRule {
  id: string
  name: string
  enabled: boolean
  action: AppProxyRuleAction
  protocol: AppProxyRuleProtocol
  targets: AppProxyTarget[]
  ports: string
  includeChildren: boolean
  childExclusions: string[]
  outboundMode: AppProxyOutboundMode
  outboundName?: string
  outboundProfileId?: string
  outboundProfileName?: string
}

interface AppProxyProfileNodeSource {
  id: string
  name: string
  isCurrent: boolean
  nodes: string[]
}

interface AppProxyDNSConfig {
  mode: AppProxyDNSMode
  interceptDnscache: boolean
  upstreams: string[]
  exclusions: string[]
  domesticSuffixes: string[]
}

interface AppProxyConfig {
  enable: boolean
  bypassPrivateNetwork: boolean
  dns: AppProxyDNSConfig
  rules: AppProxyRule[]
}

interface AppProxyRunningProcess {
  pid: number
  parentPid: number
  name: string
  path: string
  dir: string
}

interface AppProxyStatus {
  supported: boolean
  available: boolean
  isAdmin: boolean
  running: boolean
  enabled: boolean
  pausedByTun: boolean
  pid: number
  dnscachePid: number
  uptimeSeconds: number
  ruleCount: number
  dnsMode: AppProxyDNSMode
  defaultPort: number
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
  missingTargets: Record<string, string>
  lastError?: string
}

interface AppProxyPpxImportResult {
  canceled?: boolean
  filePath?: string
  rules: AppProxyRule[]
  skippedNames: string[]
  viaProxyDns?: boolean
  dnsExclusions?: string[]
}

interface AppProxyApplyResult {
  status: AppProxyStatus
  restartedCore: boolean
}
