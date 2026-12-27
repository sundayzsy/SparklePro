import { Button, Spinner, Switch, Tabs } from '@heroui/react'
import React, { type Key, useEffect, useMemo, useState } from 'react'
import {
  IoAdd,
  IoCloudUploadOutline,
  IoCreateOutline,
  IoTrashOutline,
  IoWarningOutline
} from 'react-icons/io5'
import useSWR from 'swr'
import AppProxyRuleModal from '@renderer/components/app-proxy/rule-modal'
import ConfirmModal from '@renderer/components/base/base-confirm'
import EditableList from '@renderer/components/base/base-list-editor'
import BasePage from '@renderer/components/base/base-page'
import SettingCard from '@renderer/components/base/base-setting-card'
import SettingItem from '@renderer/components/base/base-setting-item'
import { useAppConfig } from '@renderer/hooks/use-app-config'
import {
  getAppProxyConfig,
  getAppProxyProfileNodes,
  getAppProxyStatus,
  importProxifierPpx,
  mihomoGroups,
  mihomoProxies,
  saveAppProxyConfig,
  toggleAppProxy
} from '@renderer/utils/ipc'
import { notify } from '@renderer/utils/notification'

const SYNTHETIC_GROUP_PREFIX = 'AppProxy::'

function summarizeTargets(targets: AppProxyTarget[]): string {
  if (targets.length === 0) return '无目标'
  const first = targets[0].value.replace(/[\\/]+$/, '').split(/[\\/]/).pop() || targets[0].value
  if (targets.length === 1) return first
  return `${first} +${targets.length - 1}`
}

const AppProxy: React.FC = () => {
  const { mutateAppConfig } = useAppConfig()
  const { data: cfg, mutate: mutateCfg } = useSWR('app-proxy-config', getAppProxyConfig, {
    shouldRetryOnError: false
  })
  const { data: status, mutate: mutateStatus } = useSWR('app-proxy-status', getAppProxyStatus, {
    refreshInterval: 3000,
    shouldRetryOnError: false
  })
  const { data: rawGroups } = useSWR('app-proxy-mihomo-groups', mihomoGroups, {
    shouldRetryOnError: false
  })
  const { data: rawProxies } = useSWR('app-proxy-mihomo-proxies', mihomoProxies, {
    shouldRetryOnError: false
  })
  const { data: profileSources = [] } = useSWR(
    'app-proxy-profile-nodes',
    getAppProxyProfileNodes,
    {
      shouldRetryOnError: false
    }
  )

  const [busy, setBusy] = useState(false)
  const [confirmEnableOpen, setConfirmEnableOpen] = useState(false)
  const [editingRule, setEditingRule] = useState<AppProxyRule | null | undefined>(undefined)

  // Local editable DNS draft state to avoid saving on every keystroke.
  const [dnsDirty, setDnsDirty] = useState(false)
  const [dnsUpstreams, setDnsUpstreams] = useState<string[]>([])
  const [dnsExclusions, setDnsExclusions] = useState<string[]>([])

  useEffect(() => {
    if (!cfg || dnsDirty) return
    setDnsUpstreams(cfg.dns.upstreams)
    setDnsExclusions(cfg.dns.exclusions)
  }, [cfg, dnsDirty])

  useEffect(() => {
    const onStatus = (_e: unknown, nextStatus: AppProxyStatus): void => {
      void mutateStatus(nextStatus, false)
    }
    window.electron.ipcRenderer.on('appProxyStatusUpdated', onStatus)
    return () => {
      window.electron.ipcRenderer.removeListener('appProxyStatusUpdated', onStatus)
    }
  }, [mutateStatus])

  const groups = useMemo(() => {
    if (!Array.isArray(rawGroups)) return []
    return rawGroups
      .map((g) => g.name)
      .filter((name) => name && !name.startsWith(SYNTHETIC_GROUP_PREFIX))
  }, [rawGroups])

  const nodes = useMemo(() => {
    const proxiesObj = rawProxies?.proxies
    if (!proxiesObj) return []
    const groupTypes = new Set([
      'Selector',
      'URLTest',
      'Fallback',
      'LoadBalance',
      'Relay',
      'Compatible',
      'Pass',
      'Reject',
      'RejectDrop'
    ])
    return Object.entries(proxiesObj)
      .filter(
        ([name, detail]) =>
          !name.startsWith(SYNTHETIC_GROUP_PREFIX) &&
          name !== 'GLOBAL' &&
          name !== 'DIRECT' &&
          name !== 'REJECT' &&
          !groupTypes.has(detail?.type || '')
      )
      .map(([name]) => name)
  }, [rawProxies])

  const persistConfig = async (next: AppProxyConfig, toastMsg?: string): Promise<void> => {
    setBusy(true)
    try {
      const res = await saveAppProxyConfig(next)
      await Promise.all([mutateCfg(next, false), mutateStatus(res.status, false), mutateAppConfig()])
      if (toastMsg) {
        notify(res.restartedCore ? `${toastMsg}（已更新专用入站并重载内核）` : toastMsg)
      }
    } catch (e) {
      notify(e, { variant: 'danger' })
      await Promise.all([mutateCfg(), mutateStatus()])
    } finally {
      setBusy(false)
    }
  }

  const handleToggle = async (nextEnable: boolean): Promise<void> => {
    if (busy) return
    if (nextEnable && !status?.running) {
      setConfirmEnableOpen(true)
      return
    }
    setBusy(true)
    try {
      const res = await toggleAppProxy(nextEnable)
      await Promise.all([mutateCfg(), mutateStatus(res.status, false), mutateAppConfig()])
      if (nextEnable && res.status.pausedByTun) {
        notify('虚拟网卡运行中，应用代理已暂挂，关闭虚拟网卡后自动生效', { variant: 'warning' })
      }
    } catch (e) {
      notify(e, { variant: 'danger' })
      await Promise.all([mutateCfg(), mutateStatus()])
    } finally {
      setBusy(false)
    }
  }

  const handleImportPpx = async (): Promise<void> => {
    if (!cfg) return
    try {
      const imported = await importProxifierPpx()
      if (imported.canceled) return
      if (imported.rules.length === 0) {
        notify('未在该 .ppx 文件中解析到可导入的应用代理规则', { variant: 'warning' })
        return
      }
      const nextRules = [...cfg.rules, ...imported.rules]
      const nextExclusions =
        imported.dnsExclusions && imported.dnsExclusions.length > 0
          ? Array.from(new Set([...cfg.dns.exclusions, ...imported.dnsExclusions]))
          : cfg.dns.exclusions
      const nextCfg: AppProxyConfig = {
        ...cfg,
        dns: {
          ...cfg.dns,
          exclusions: nextExclusions
        },
        rules: nextRules
      }
      setDnsDirty(false)
      const skippedHint =
        imported.skippedNames.length > 0
          ? `，已自动跳过防回环/默认规则：${imported.skippedNames.join('、')}`
          : ''
      await persistConfig(nextCfg, `已导入 ${imported.rules.length} 条 Proxifier 规则${skippedHint}`)
    } catch (e) {
      notify(e, { variant: 'danger' })
    }
  }

  const handleSaveRule = async (rule: AppProxyRule): Promise<void> => {
    if (!cfg) return
    const exists = cfg.rules.some((r) => r.id === rule.id)
    const nextRules = exists
      ? cfg.rules.map((r) => (r.id === rule.id ? rule : r))
      : [...cfg.rules, rule]
    await persistConfig({ ...cfg, rules: nextRules }, exists ? '规则已更新' : '规则已添加')
  }

  const handleDeleteRule = async (ruleId: string): Promise<void> => {
    if (!cfg) return
    const nextRules = cfg.rules.filter((r) => r.id !== ruleId)
    await persistConfig({ ...cfg, rules: nextRules }, '规则已删除')
  }

  const handleToggleRule = async (ruleId: string, enabled: boolean): Promise<void> => {
    if (!cfg) return
    const nextRules = cfg.rules.map((r) => (r.id === ruleId ? { ...r, enabled } : r))
    await persistConfig({ ...cfg, rules: nextRules })
  }

  const statusBadge = useMemo(() => {
    if (!status) return { text: '加载中', cls: 'bg-default-200 text-default-600' }
    if (!status.available) {
      return { text: '缺少驱动组件', cls: 'bg-danger/15 text-danger' }
    }
    if (status.pausedByTun && status.enabled) {
      return { text: '已暂挂（TUN 运行中）', cls: 'bg-warning/15 text-warning' }
    }
    if (status.running && status.enabled) {
      return {
        text: `运行中 ${status.ruleCount} 条规则生效`,
        cls: 'bg-success/15 text-success'
      }
    }
    return { text: '未启用', cls: 'bg-default-200 text-default-600' }
  }, [status])

  return (
    <BasePage
      title="应用代理"
      contentClassName="no-scrollbar"
      header={
        <div className="flex items-center gap-2 app-nodrag">
          <span className={`rounded-full px-2.5 py-0.5 text-xs font-medium ${statusBadge.cls}`}>
            {statusBadge.text}
          </span>
          <Button size="sm" variant="secondary" isDisabled={busy || !cfg} onPress={handleImportPpx}>
            <IoCloudUploadOutline className="text-base" />
            导入 .ppx
          </Button>
          <Button
            size="sm"
            variant="primary"
            isDisabled={busy || !cfg}
            onPress={() => setEditingRule(null)}
          >
            <IoAdd className="text-base" />
            添加规则
          </Button>
        </div>
      }
    >
      {confirmEnableOpen ? (
        <ConfirmModal
          onChange={setConfirmEnableOpen}
          title="启用应用代理"
          description="首次启用应用代理需要加载官方已签名的 WinDivert 网络过滤驱动，并在必要时请求管理员权限启动后台转接进程。关闭后将释放驱动句柄，原有系统代理和虚拟网卡设置不会被改动。"
          confirmText="继续启用"
          cancelText="取消"
          onConfirm={async () => {
            setBusy(true)
            try {
              const res = await toggleAppProxy(true)
              await Promise.all([mutateCfg(), mutateStatus(res.status, false), mutateAppConfig()])
              if (res.status.pausedByTun) {
                notify('虚拟网卡运行中，应用代理已暂挂，关闭虚拟网卡后自动生效', {
                  variant: 'warning'
                })
              }
            } catch (e) {
              notify(e, { variant: 'danger' })
              await Promise.all([mutateCfg(), mutateStatus()])
            } finally {
              setBusy(false)
            }
          }}
        />
      ) : null}

      {editingRule !== undefined ? (
        <AppProxyRuleModal
          initialRule={editingRule || undefined}
          groups={groups}
          nodes={nodes}
          profileSources={profileSources}
          onClose={() => setEditingRule(undefined)}
          onSave={handleSaveRule}
        />
      ) : null}

      {!cfg ? (
        <div className="flex items-center justify-center py-12 text-sm text-default-400 gap-2">
          <Spinner size="sm" />
          正在加载应用代理配置...
        </div>
      ) : (
        <>
          <SettingCard header="基础设置">
            {status?.lastError ? (
              <div className="mb-3 rounded-lg bg-danger/10 px-3 py-2 text-xs text-danger">
                最近错误：{status.lastError}
              </div>
            ) : null}

            <SettingItem compatKey="legacy" title="启用应用代理" divider>
              <Switch
                size="sm"
                isSelected={cfg.enable}
                isDisabled={busy || !status?.available}
                onChange={handleToggle}
                aria-label="启用应用代理"
              >
                <Switch.Content>
                  <Switch.Control>
                    <Switch.Thumb />
                  </Switch.Control>
                </Switch.Content>
              </Switch>
            </SettingItem>

            <SettingItem compatKey="legacy" title="引擎与驱动状态" divider>
              <div className="text-right text-xs text-default-500">
                {status?.running ? (
                  <div className="space-y-0.5">
                    <div className="flex flex-wrap justify-end gap-x-3">
                      <span>WinDivert 已加载</span>
                      <span>进程 PID {status.pid}</span>
                      <span>默认入口 127.0.0.1:{status.defaultPort}</span>
                    </div>
                    <div className="flex flex-wrap justify-end gap-x-3 text-[11px] text-default-400">
                      <span>
                        TCP 活跃/总计 {status.activeTcp}/{status.totalTcp}
                      </span>
                      <span>
                        UDP 会话/包 {status.activeUdp}/{status.totalUdpPackets}
                      </span>
                      <span>
                        DNS 代理/本地 {status.dnsProxied}/{status.dnsLocalBypass}
                      </span>
                    </div>
                  </div>
                ) : (
                  <div className="flex flex-wrap justify-end gap-x-3">
                    {status?.available ? (
                      <>
                        <span>未运行</span>
                        <span>默认入口 127.0.0.1:{status.defaultPort}</span>
                      </>
                    ) : (
                      <span>缺少 extra/app-proxy 驱动或转接程序</span>
                    )}
                  </div>
                )}
              </div>
            </SettingItem>

            <SettingItem compatKey="legacy" title="跳过局域网与私有网段（53 端口 DNS 豁免）" divider>
              <Switch
                size="sm"
                isSelected={cfg.bypassPrivateNetwork}
                isDisabled={busy}
                onChange={(v) => persistConfig({ ...cfg, bypassPrivateNetwork: v })}
                aria-label="跳过局域网与私有网段"
              >
                <Switch.Content>
                  <Switch.Control>
                    <Switch.Thumb />
                  </Switch.Control>
                </Switch.Content>
              </Switch>
            </SettingItem>

            <SettingItem compatKey="legacy" title="自动防回环" divider={false}>
              <span className="text-xs text-default-400">
                已按实时 PID 自动排除 Localhost、Sparkle、Mihomo 与转接引擎
              </span>
            </SettingItem>
          </SettingCard>

          <SettingCard header="DNS 防泄露设置">
            <SettingItem compatKey="legacy" title="DNS 解析策略" divider>
              <Tabs
                className="tabs--auto"
                selectedKey={cfg.dns.mode}
                onSelectionChange={(k: Key) => {
                  const nextMode = k as AppProxyDNSMode
                  void persistConfig(
                    { ...cfg, dns: { ...cfg.dns, mode: nextMode } },
                    'DNS 策略已更新'
                  )
                }}
                data-color="primary"
                data-size="sm"
                data-full-width={false}
              >
                <Tabs.ListContainer>
                  <Tabs.List aria-label="DNS 解析策略">
                    <Tabs.Tab key="smart" id="smart">
                      智能防泄露（推荐）
                      <Tabs.Indicator />
                    </Tabs.Tab>
                    <Tabs.Tab key="strict" id="strict">
                      严格全代理
                      <Tabs.Indicator />
                    </Tabs.Tab>
                    <Tabs.Tab key="off" id="off">
                      关闭
                      <Tabs.Indicator />
                    </Tabs.Tab>
                  </Tabs.List>
                </Tabs.ListContainer>
              </Tabs>
            </SettingItem>

            <div className="mb-3 rounded-lg bg-content2/40 px-3 py-2 text-xs text-default-500 leading-relaxed">
              {cfg.dns.mode === 'smart'
                ? '智能防泄露：本机/内网排除域走本地 DNS；国内常见域名直连解析，保证未选国内软件 CDN 速度；其余国外域名及选中 EXE 直发 53 均通过 SOCKS5 TCP-DNS 远端解析，返回真实未污染 IP 并还原域名给 Mihomo。'
                : cfg.dns.mode === 'strict'
                  ? '严格全代理：除下方内网排除列表外，所有 53 端口 DNS 查询全部通过代理 TCP-DNS 远端解析，杜绝本地运营商 DNS 泄露。'
                  : '关闭：不接管 53 端口 DNS，沿用系统默认 DNS 解析。'}
            </div>

            {cfg.dns.mode !== 'off' ? (
              <>
                <SettingItem
                  compatKey="legacy"
                  title={`接管系统 Dnscache 服务 53 端口${status?.dnscachePid ? ` (PID ${status.dnscachePid})` : ''}`}
                  divider
                >
                  <Switch
                    size="sm"
                    isSelected={cfg.dns.interceptDnscache}
                    isDisabled={busy}
                    onChange={(v) =>
                      persistConfig({ ...cfg, dns: { ...cfg.dns, interceptDnscache: v } })
                    }
                    aria-label="接管系统 Dnscache 53 端口"
                  >
                    <Switch.Content>
                      <Switch.Control>
                        <Switch.Thumb />
                      </Switch.Control>
                    </Switch.Content>
                  </Switch>
                </SettingItem>

                <EditableList
                  title="远端纯净 DNS 上游（经代理 TCP-DNS）"
                  items={dnsUpstreams}
                  placeholder="例：1.1.1.1:53"
                  onChange={(list) => {
                    setDnsUpstreams(list as string[])
                    setDnsDirty(true)
                  }}
                />

                <EditableList
                  title="本机与内网排除域名（直连本地 DNS）"
                  items={dnsExclusions}
                  placeholder="例：*.local 或 *.corp.internal"
                  onChange={(list) => {
                    setDnsExclusions(list as string[])
                    setDnsDirty(true)
                  }}
                  divider={dnsDirty}
                />

                {dnsDirty ? (
                  <div className="mt-2 flex justify-end gap-2">
                    <Button
                      size="sm"
                      variant="secondary"
                      onPress={() => {
                        setDnsUpstreams(cfg.dns.upstreams)
                        setDnsExclusions(cfg.dns.exclusions)
                        setDnsDirty(false)
                      }}
                    >
                      还原
                    </Button>
                    <Button
                      size="sm"
                      variant="primary"
                      isPending={busy}
                      onPress={async () => {
                        await persistConfig(
                          {
                            ...cfg,
                            dns: {
                              ...cfg.dns,
                              upstreams: dnsUpstreams.map((s) => s.trim()).filter(Boolean),
                              exclusions: dnsExclusions.map((s) => s.trim()).filter(Boolean)
                            }
                          },
                          'DNS 配置已保存'
                        )
                        setDnsDirty(false)
                      }}
                    >
                      保存 DNS 设置
                    </Button>
                  </div>
                ) : null}
              </>
            ) : null}
          </SettingCard>

          <SettingCard
            header={`应用规则（${cfg.rules.length}）`}
            itemId="app-proxy-rules"
            defaultExpanded
          >
            {cfg.rules.length === 0 ? (
              <div className="py-6 text-center text-xs text-default-400 space-y-2">
                <div>暂无应用代理规则</div>
                <div>
                  点击右上角「+ 添加规则」选择程序或安装目录，或点击「导入 .ppx」一键迁入 Proxifier 规则
                </div>
              </div>
            ) : (
              <div className="divide-y divide-default-200">
                {cfg.rules.map((rule) => {
                  const missingMsg = status?.missingTargets?.[rule.id]
                  const hasDir = rule.targets.some((t) => t.kind === 'dir')
                  const matchedProfile = rule.outboundProfileId
                    ? profileSources.find((p) => p.id === rule.outboundProfileId)
                    : undefined
                  const externalProfileName =
                    rule.outboundProfileId && !matchedProfile?.isCurrent
                      ? matchedProfile?.name || rule.outboundProfileName || rule.outboundProfileId
                      : undefined
                  const outboundLabel =
                    rule.action === 'direct'
                      ? '强制直连'
                      : rule.outboundMode === 'rule' || !rule.outboundName
                        ? '跟随规则'
                        : rule.outboundMode === 'group'
                          ? `组：${rule.outboundName}`
                          : externalProfileName
                            ? `节点：[${externalProfileName}] ${rule.outboundName}`
                            : `节点：${rule.outboundName}`

                  return (
                    <div
                      key={rule.id}
                      className="flex items-center justify-between gap-3 py-2.5 first:pt-0 last:pb-0"
                    >
                      <div className="min-w-0 flex-1 space-y-1">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="font-medium text-sm">{rule.name}</span>
                          <span className="rounded bg-default-100 px-1.5 py-0.5 font-mono text-[11px] text-default-600">
                            {summarizeTargets(rule.targets)}
                          </span>
                          {hasDir ? (
                            <span className="rounded bg-primary/10 px-1.5 py-0.5 text-[10px] text-primary">
                              同目录
                            </span>
                          ) : null}
                          {rule.includeChildren ? (
                            <span className="rounded bg-primary/10 px-1.5 py-0.5 text-[10px] text-primary">
                              含子进程
                            </span>
                          ) : null}
                          {rule.ports ? (
                            <span className="rounded bg-default-200 px-1.5 py-0.5 text-[10px] text-default-600">
                              端口 {rule.ports}
                            </span>
                          ) : null}
                          {rule.protocol !== 'both' ? (
                            <span className="rounded bg-default-200 px-1.5 py-0.5 text-[10px] text-default-600">
                              仅 {rule.protocol.toUpperCase()}
                            </span>
                          ) : null}
                        </div>
                        {missingMsg ? (
                          <div className="flex items-center gap-1 text-[11px] text-warning">
                            <IoWarningOutline className="shrink-0" />
                            <span>{missingMsg}（请点击编辑重新选择）</span>
                          </div>
                        ) : null}
                      </div>

                      <div className="flex items-center gap-2 shrink-0">
                        <span
                          className={[
                            'max-w-44 truncate rounded-full px-2.5 py-0.5 text-xs',
                            rule.action === 'direct'
                              ? 'bg-default-200 text-default-600'
                              : missingMsg
                                ? 'bg-warning/15 text-warning'
                                : 'bg-primary/15 text-primary'
                          ].join(' ')}
                          title={outboundLabel}
                        >
                          {outboundLabel}
                        </span>
                        <Switch
                          size="sm"
                          isSelected={rule.enabled}
                          isDisabled={busy}
                          onChange={(v) => handleToggleRule(rule.id, v)}
                          aria-label={`启用规则 ${rule.name}`}
                        >
                          <Switch.Content>
                            <Switch.Control>
                              <Switch.Thumb />
                            </Switch.Control>
                          </Switch.Content>
                        </Switch>
                        <Button
                          isIconOnly
                          size="sm"
                          variant="ghost"
                          isDisabled={busy}
                          onPress={() => setEditingRule(rule)}
                        >
                          <IoCreateOutline className="text-base" />
                        </Button>
                        <Button
                          isIconOnly
                          size="sm"
                          variant="ghost"
                          isDisabled={busy}
                          onPress={() => handleDeleteRule(rule.id)}
                        >
                          <IoTrashOutline className="text-base text-danger" />
                        </Button>
                      </div>
                    </div>
                  )
                })}
              </div>
            )}
          </SettingCard>
        </>
      )}
    </BasePage>
  )
}

export default AppProxy
