import crypto from 'crypto'
import { resolveAppProxyMatchKind } from './appProxyConfig'

function decodeXmlEntities(input: string): string {
  return input
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
}

function readTagValue(block: string, tag: string): string {
  const re = new RegExp(`<${tag}(?:\\s[^>]*)?>([\\s\\S]*?)</${tag}>`, 'i')
  const match = re.exec(block)
  return match ? decodeXmlEntities(match[1]).trim() : ''
}

function splitSemicolonList(raw: string): string[] {
  return raw
    .split(/[;,\r\n]+/)
    .map((item) => item.trim().replace(/^"+|"+$/g, ''))
    .filter(Boolean)
}

function isBuiltInBypassRule(
  name: string,
  actionType: string,
  apps: string[],
  targets: string[]
): boolean {
  const lowerName = name.toLowerCase()
  if (lowerName === 'default' || lowerName === 'localhost') {
    return true
  }
  if (actionType.toLowerCase() === 'direct') {
    if (apps.length === 0 && targets.length === 0) return true
    const allSelf =
      apps.length > 0 &&
      apps.every((a) => /^(sparkle|mihomo|sparkle-app-proxy)(\.exe)?$/i.test(a.trim()))
    if (allSelf) return true
    const allLocalTargets =
      targets.length > 0 &&
      apps.length === 0 &&
      targets.every((t) => /^(localhost|127\.0\.0\.1|::1|%computername%)$/i.test(t.trim()))
    if (allLocalTargets) return true
  }
  return false
}

export function parseProxifierPpx(xml: string): AppProxyPpxImportResult {
  const rules: AppProxyRule[] = []
  const skippedNames: string[] = []

  const viaProxyMatch = /<ViaProxy\s+[^>]*enabled="(true|false)"/i.exec(xml)
  const viaProxyDns = viaProxyMatch ? viaProxyMatch[1].toLowerCase() === 'true' : undefined

  const exclRaw = readTagValue(xml, 'ExclusionList')
  const dnsExclusions = exclRaw ? splitSemicolonList(exclRaw) : undefined

  const ruleListMatch = /<RuleList>([\s\S]*?)<\/RuleList>/i.exec(xml)
  if (!ruleListMatch) {
    return { rules, skippedNames, viaProxyDns, dnsExclusions }
  }

  const ruleRegex = /<Rule\b([^>]*)>([\s\S]*?)<\/Rule>/gi
  let match: RegExpExecArray | null
  while ((match = ruleRegex.exec(ruleListMatch[1])) !== null) {
    const attrs = match[1]
    const body = match[2]

    const enabledMatch = /\benabled="(true|false)"/i.exec(attrs)
    const enabled = enabledMatch ? enabledMatch[1].toLowerCase() === 'true' : true

    const name = readTagValue(body, 'Name') || '未命名规则'
    const actionMatch = /<Action\b[^>]*type="([^"]+)"/i.exec(body)
    const actionType = actionMatch ? actionMatch[1].trim() : 'Proxy'

    const appsRaw = readTagValue(body, 'Applications')
    const targetsRaw = readTagValue(body, 'Targets')
    const portsRaw = readTagValue(body, 'Ports')

    const apps = splitSemicolonList(appsRaw)
    const netTargets = splitSemicolonList(targetsRaw)

    if (
      actionType.toLowerCase() === 'block' ||
      isBuiltInBypassRule(name, actionType, apps, netTargets) ||
      apps.length === 0
    ) {
      skippedNames.push(name)
      continue
    }

    const action: AppProxyRuleAction =
      actionType.toLowerCase() === 'direct' ? 'direct' : 'proxy'

    const ruleTargets: AppProxyTarget[] = apps.map((app) => ({
      kind: resolveAppProxyMatchKind('auto', app),
      value: app
    }))

    const normalizedPorts = splitSemicolonList(portsRaw).join(', ')

    rules.push({
      id: `ppx-${crypto.randomBytes(4).toString('hex')}`,
      name,
      enabled,
      action,
      protocol: 'both',
      targets: ruleTargets,
      ports: normalizedPorts,
      includeChildren: false,
      childExclusions: [],
      outboundMode: 'rule'
    })
  }

  return {
    rules,
    skippedNames,
    viaProxyDns,
    dnsExclusions
  }
}
