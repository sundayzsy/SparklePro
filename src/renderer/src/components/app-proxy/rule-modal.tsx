import { Button, Input, Modal, Spinner, Switch, Tabs } from '@heroui/react'
import React, { type Key, useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  IoChevronDown,
  IoChevronUp,
  IoFolderOpenOutline,
  IoListOutline,
  IoRefreshOutline,
  IoSearchOutline,
  IoTrashOutline
} from 'react-icons/io5'
import {
  browseAppProxyDir,
  browseAppProxyExe,
  listAppProxyProcesses
} from '@renderer/utils/ipc'

interface Props {
  initialRule?: AppProxyRule
  groups: string[]
  nodes: string[]
  profileSources: AppProxyProfileNodeSource[]
  onClose: () => void
  onSave: (rule: AppProxyRule) => Promise<void>
}

const kindLabels: Record<AppProxyMatchKind, string> = {
  auto: '自动',
  exact: '精确路径',
  dir: '同目录',
  glob: '通配',
  name: '程序名'
}

function createRuleId(): string {
  return `rule-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`
}

const AppProxyRuleModal: React.FC<Props> = ({
  initialRule,
  groups,
  nodes,
  profileSources,
  onClose,
  onSave
}) => {
  const [name, setName] = useState(initialRule?.name || '')
  const [action, setAction] = useState<AppProxyRuleAction>(initialRule?.action || 'proxy')
  const [protocol, setProtocol] = useState<AppProxyRuleProtocol>(initialRule?.protocol || 'both')
  const [targets, setTargets] = useState<AppProxyTarget[]>(initialRule?.targets || [])
  const [ports, setPorts] = useState(initialRule?.ports || '')
  const [includeChildren, setIncludeChildren] = useState(Boolean(initialRule?.includeChildren))
  const [childExclusionsText, setChildExclusionsText] = useState(
    (initialRule?.childExclusions || []).join(', ')
  )
  const [outboundMode, setOutboundMode] = useState<AppProxyOutboundMode>(
    initialRule?.outboundMode || 'rule'
  )
  const [outboundName, setOutboundName] = useState(initialRule?.outboundName || '')
  const [outboundProfileId, setOutboundProfileId] = useState(initialRule?.outboundProfileId || '')

  const [showAdvanced, setShowAdvanced] = useState(
    Boolean(
      initialRule &&
        (initialRule.ports ||
          initialRule.protocol !== 'both' ||
          initialRule.action !== 'proxy' ||
          initialRule.childExclusions.length > 0)
    )
  )

  const [pickerOpen, setPickerOpen] = useState(true)
  const [pickerLoading, setPickerLoading] = useState(false)
  const [pickerRefreshing, setPickerRefreshing] = useState(false)
  const [processes, setProcesses] = useState<AppProxyRunningProcess[]>([])
  const [processSearch, setProcessSearch] = useState('')
  const [outboundSearch, setOutboundSearch] = useState('')
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const mountedRef = useRef(true)
  const fetchInFlightRef = useRef(false)
  const hasLoadedOnceRef = useRef(false)
  const lastProcSigRef = useRef('')

  useEffect(() => {
    mountedRef.current = true
    return () => {
      mountedRef.current = false
    }
  }, [])

  const refreshProcesses = useCallback(async (showSpinner: boolean): Promise<void> => {
    if (fetchInFlightRef.current) return
    fetchInFlightRef.current = true
    if (showSpinner && !hasLoadedOnceRef.current) {
      setPickerLoading(true)
    } else if (showSpinner) {
      setPickerRefreshing(true)
    }
    try {
      const list = await listAppProxyProcesses()
      if (!mountedRef.current) return
      hasLoadedOnceRef.current = true
      const sig = list.map((p) => `${p.pid}|${p.path}`).join('\n')
      if (sig !== lastProcSigRef.current) {
        lastProcSigRef.current = sig
        setProcesses(list)
      }
    } catch {
      if (mountedRef.current && !hasLoadedOnceRef.current) {
        setProcesses([])
      }
    } finally {
      fetchInFlightRef.current = false
      if (mountedRef.current) {
        setPickerLoading(false)
        setPickerRefreshing(false)
      }
    }
  }, [])

  useEffect(() => {
    if (!pickerOpen) return
    let cancelled = false
    let timer: number | undefined

    const scheduleNext = (): void => {
      if (cancelled) return
      timer = window.setTimeout(async () => {
        if (cancelled) return
        if (document.visibilityState === 'visible') {
          await refreshProcesses(false)
        }
        scheduleNext()
      }, 3000)
    }

    void refreshProcesses(!hasLoadedOnceRef.current).finally(scheduleNext)

    const onFocus = (): void => {
      if (!cancelled) {
        void refreshProcesses(false)
      }
    }
    window.addEventListener('focus', onFocus)
    return () => {
      cancelled = true
      if (timer !== undefined) window.clearTimeout(timer)
      window.removeEventListener('focus', onFocus)
    }
  }, [pickerOpen, refreshProcesses])

  const addTarget = (target: AppProxyTarget): void => {
    const val = target.value.trim()
    if (!val) return
    setTargets((prev) => {
      const exists = prev.some(
        (t) => t.kind === target.kind && t.value.toLowerCase() === val.toLowerCase()
      )
      if (exists) return prev
      return [...prev, { kind: target.kind, value: val }]
    })
    if (!name.trim()) {
      const clean = val.replace(/[\\/]+$/, '')
      const seg = clean.split(/[\\/]/).pop() || clean
      setName(seg.replace(/\.exe$/i, ''))
    }
  }

  const removeTarget = (index: number): void => {
    setTargets((prev) => prev.filter((_, idx) => idx !== index))
  }

  // Deduplicate running processes by executable path while counting active instances & sibling EXEs in same dir.
  const uniqueProcesses = useMemo(() => {
    const byPath = new Map<
      string,
      { proc: AppProxyRunningProcess; count: number; siblingCount: number }
    >()
    const dirCounts = new Map<string, Set<string>>()
    for (const p of processes) {
      const dKey = p.dir.toLowerCase()
      const pKey = p.path.toLowerCase()
      if (!dirCounts.has(dKey)) dirCounts.set(dKey, new Set())
      dirCounts.get(dKey)!.add(pKey)
    }
    for (const p of processes) {
      const key = p.path.toLowerCase()
      const existing = byPath.get(key)
      if (existing) {
        existing.count++
      } else {
        byPath.set(key, {
          proc: p,
          count: 1,
          siblingCount: dirCounts.get(p.dir.toLowerCase())?.size || 1
        })
      }
    }
    const q = processSearch.trim().toLowerCase()
    return Array.from(byPath.values()).filter(({ proc }) => {
      if (!q) return true
      return proc.name.toLowerCase().includes(q) || proc.path.toLowerCase().includes(q)
    })
  }, [processes, processSearch])

  const otherProfiles = useMemo(
    () => profileSources.filter((p) => !p.isCurrent),
    [profileSources]
  )
  const selectedExternalProfile = useMemo(
    () => (outboundProfileId ? otherProfiles.find((p) => p.id === outboundProfileId) : undefined),
    [outboundProfileId, otherProfiles]
  )

  const filteredOutbounds = useMemo(() => {
    const list =
      outboundMode === 'group'
        ? groups
        : selectedExternalProfile
          ? selectedExternalProfile.nodes
          : nodes
    const q = outboundSearch.trim().toLowerCase()
    if (!q) return list
    return list.filter((item) => item.toLowerCase().includes(q))
  }, [outboundMode, groups, nodes, selectedExternalProfile, outboundSearch])

  const handleSubmit = async (): Promise<void> => {
    if (targets.length === 0) {
      setError('请至少添加一个目标程序或目录')
      return
    }
    if (action === 'proxy' && outboundMode !== 'rule' && !outboundName.trim()) {
      setError(outboundMode === 'group' ? '请选择一个策略组' : '请选择一个具体节点')
      return
    }
    setSaving(true)
    setError('')
    try {
      const childExclusions = childExclusionsText
        .split(/[,;\s]+/)
        .map((s) => s.trim())
        .filter(Boolean)
      await onSave({
        id: initialRule?.id || createRuleId(),
        name: name.trim() || targets[0].value.split(/[\\/]/).pop() || '未命名规则',
        enabled: initialRule ? initialRule.enabled : true,
        action,
        protocol,
        targets,
        ports: ports.trim(),
        includeChildren,
        childExclusions,
        outboundMode: action === 'direct' ? 'rule' : outboundMode,
        outboundName:
          action === 'proxy' && outboundMode !== 'rule' ? outboundName.trim() : undefined,
        outboundProfileId:
          action === 'proxy' && outboundMode === 'node' && selectedExternalProfile
            ? selectedExternalProfile.id
            : undefined,
        outboundProfileName:
          action === 'proxy' && outboundMode === 'node' && selectedExternalProfile
            ? selectedExternalProfile.name
            : undefined
      })
      onClose()
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setSaving(false)
    }
  }

  return (
    <Modal>
      <Modal.Backdrop
        isOpen={true}
        onOpenChange={(open) => {
          if (!open && !saving) onClose()
        }}
        variant="blur"
        className="top-12 h-[calc(100%-48px)]"
      >
        <Modal.Container scroll="inside">
          <Modal.Dialog className="w-[620px] max-w-[92vw]">
            <Modal.Header>
              <Modal.Heading>{initialRule ? '编辑应用规则' : '添加应用规则'}</Modal.Heading>
            </Modal.Header>
            <Modal.Body className="space-y-4">
              {error ? (
                <div className="rounded-lg bg-danger/10 px-3 py-2 text-xs text-danger">{error}</div>
              ) : null}

              <div className="space-y-1.5">
                <div className="text-xs font-medium text-default-500">规则名称（按场景分组）</div>
                <Input
                  value={name}
                  placeholder="例如：AI IDE、Codex、Telegram、Steam Web UI"
                  onChange={(e) => setName(e.target.value)}
                  fullWidth
                />
              </div>

              <div className="space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-medium text-default-500">
                    目标程序 / 目录（一条规则可包含多个 EXE）
                  </span>
                  <div className="flex items-center gap-1.5">
                    <Button
                      size="sm"
                      variant={pickerOpen ? 'primary' : 'secondary'}
                      onPress={() => setPickerOpen((v) => !v)}
                    >
                      <IoListOutline className="text-base" />
                      运行中进程
                    </Button>
                    <Button
                      size="sm"
                      variant="secondary"
                      onPress={async () => {
                        const file = await browseAppProxyExe()
                        if (file) addTarget({ kind: 'exact', value: file })
                      }}
                    >
                      <IoFolderOpenOutline className="text-base" />
                      选 EXE
                    </Button>
                    <Button
                      size="sm"
                      variant="secondary"
                      onPress={async () => {
                        const dir = await browseAppProxyDir()
                        if (dir) addTarget({ kind: 'dir', value: dir })
                      }}
                    >
                      选目录
                    </Button>
                  </div>
                </div>

                {pickerOpen ? (
                  <div className="rounded-lg border border-default-200 bg-content2/40 p-2.5 space-y-2">
                    <div className="flex items-center gap-2">
                      <IoSearchOutline className="text-default-400 shrink-0" />
                      <Input
                        value={processSearch}
                        placeholder="搜索进程名或路径（如 codex、antigravity、telegram）"
                        onChange={(e) => setProcessSearch(e.target.value)}
                        fullWidth
                      />
                      <Button
                        isIconOnly
                        size="sm"
                        variant="ghost"
                        isDisabled={pickerLoading || pickerRefreshing}
                        aria-label="刷新运行中进程"
                        onPress={() => void refreshProcesses(true)}
                      >
                        <IoRefreshOutline
                          className={`text-base ${pickerRefreshing ? 'animate-spin' : ''}`}
                        />
                      </Button>
                    </div>
                    {pickerLoading ? (
                      <div className="flex items-center justify-center py-4 text-xs text-default-400 gap-2">
                        <Spinner size="sm" />
                        正在枚举运行中进程...
                      </div>
                    ) : (
                      <div className="max-h-44 overflow-y-auto space-y-1 pr-1">
                        {uniqueProcesses.slice(0, 80).map(({ proc, count, siblingCount }) => (
                          <div
                            key={proc.path}
                            className="flex items-center justify-between gap-2 rounded-md px-2 py-1.5 hover:bg-default-100 text-xs"
                          >
                            <div className="min-w-0 flex-1">
                              <div className="flex items-center gap-1.5 font-medium truncate">
                                <span>{proc.name}</span>
                                {count > 1 ? (
                                  <span className="rounded bg-default-200 px-1 text-[10px] text-default-600">
                                    {count} 进程
                                  </span>
                                ) : null}
                                {siblingCount > 1 ? (
                                  <span className="rounded bg-primary/15 px-1 text-[10px] text-primary">
                                    同目录 {siblingCount} 个 EXE
                                  </span>
                                ) : null}
                              </div>
                              <div className="truncate text-[11px] text-default-400">
                                {proc.path}
                              </div>
                            </div>
                            <div className="flex items-center gap-1 shrink-0">
                              <Button
                                size="sm"
                                variant="secondary"
                                onPress={() => addTarget({ kind: 'exact', value: proc.path })}
                              >
                                + 精确
                              </Button>
                              <Button
                                size="sm"
                                variant="secondary"
                                onPress={() => addTarget({ kind: 'dir', value: proc.dir })}
                              >
                                + 同目录
                              </Button>
                              <Button
                                size="sm"
                                variant="ghost"
                                onPress={() => addTarget({ kind: 'name', value: proc.name })}
                              >
                                + 仅名称
                              </Button>
                            </div>
                          </div>
                        ))}
                        {uniqueProcesses.length === 0 ? (
                          <div className="py-3 text-center text-xs text-default-400">
                            没有匹配的运行中进程
                          </div>
                        ) : null}
                      </div>
                    )}
                  </div>
                ) : null}

                {targets.length > 0 ? (
                  <div className="max-h-36 overflow-y-auto space-y-1 rounded-lg border border-default-200 p-2">
                    {targets.map((t, idx) => (
                      <div
                        key={`${t.kind}-${t.value}-${idx}`}
                        className="flex items-center justify-between gap-2 rounded-md bg-content2/50 px-2 py-1 text-xs"
                      >
                        <div className="flex items-center gap-2 min-w-0">
                          <span className="shrink-0 rounded bg-primary/15 px-1.5 py-0.5 text-[10px] font-medium text-primary">
                            {kindLabels[t.kind]}
                          </span>
                          <span className="truncate font-mono text-[11px]">{t.value}</span>
                        </div>
                        <Button
                          isIconOnly
                          size="sm"
                          variant="ghost"
                          onPress={() => removeTarget(idx)}
                        >
                          <IoTrashOutline className="text-sm text-danger" />
                        </Button>
                      </div>
                    ))}
                  </div>
                ) : (
                  <div className="rounded-lg border border-dashed border-default-300 px-3 py-2.5 text-center text-xs text-default-400">
                    尚未添加目标，请从上方运行中进程选择，或点击「选 EXE」「选目录」添加
                  </div>
                )}
              </div>

              <div className="flex items-center justify-between rounded-lg bg-content2/40 px-3 py-2">
                <div>
                  <div className="text-sm font-medium">同时接管派生子进程</div>
                  <div className="text-xs text-default-400">
                    覆盖主程序拉起的语言服务/辅助进程（带创建时间戳校验防 PID 复用）
                  </div>
                </div>
                <Switch
                  size="sm"
                  isSelected={includeChildren}
                  onChange={setIncludeChildren}
                  aria-label="同时接管派生子进程"
                >
                  <Switch.Content>
                    <Switch.Control>
                      <Switch.Thumb />
                    </Switch.Control>
                  </Switch.Content>
                </Switch>
              </div>

              {action === 'proxy' ? (
                <div className="space-y-2">
                  <div className="text-xs font-medium text-default-500">代理出口</div>
                  <Tabs
                    className="tabs--auto"
                    selectedKey={outboundMode}
                    onSelectionChange={(k: Key) => {
                      const nextMode = k as AppProxyOutboundMode
                      setOutboundMode(nextMode)
                      setOutboundSearch('')
                      if (nextMode === 'rule') {
                        setOutboundName('')
                        setOutboundProfileId('')
                      } else if (nextMode === 'group') {
                        setOutboundProfileId('')
                      }
                    }}
                    data-color="primary"
                    data-size="sm"
                    data-full-width={false}
                  >
                    <Tabs.ListContainer>
                      <Tabs.List aria-label="出口模式">
                        <Tabs.Tab key="rule" id="rule">
                          跟随规则
                          <Tabs.Indicator />
                        </Tabs.Tab>
                        <Tabs.Tab key="group" id="group">
                          指定策略组
                          <Tabs.Indicator />
                        </Tabs.Tab>
                        <Tabs.Tab key="node" id="node">
                          指定单个节点
                          <Tabs.Indicator />
                        </Tabs.Tab>
                      </Tabs.List>
                    </Tabs.ListContainer>
                  </Tabs>

                  {outboundMode !== 'rule' ? (
                    <div className="space-y-1.5 rounded-lg border border-default-200 p-2.5">
                      {outboundMode === 'node' && otherProfiles.length > 0 ? (
                        <div className="flex flex-wrap items-center gap-1.5 pb-1">
                          <span className="text-[11px] text-default-500">来源订阅：</span>
                          <button
                            type="button"
                            onClick={() => {
                              setOutboundProfileId('')
                              setOutboundSearch('')
                              if (!nodes.includes(outboundName)) {
                                setOutboundName('')
                              }
                            }}
                            className={[
                              'rounded-md px-2 py-0.5 text-[11px] transition-colors',
                              !outboundProfileId
                                ? 'bg-primary text-primary-foreground font-medium'
                                : 'bg-content2/60 hover:bg-default-200 text-foreground'
                            ].join(' ')}
                          >
                            当前订阅
                          </button>
                          {otherProfiles.map((prof) => {
                            const active = outboundProfileId === prof.id
                            return (
                              <button
                                key={prof.id}
                                type="button"
                                onClick={() => {
                                  setOutboundProfileId(prof.id)
                                  setOutboundSearch('')
                                  if (!prof.nodes.includes(outboundName)) {
                                    setOutboundName('')
                                  }
                                }}
                                className={[
                                  'rounded-md px-2 py-0.5 text-[11px] transition-colors',
                                  active
                                    ? 'bg-primary text-primary-foreground font-medium'
                                    : 'bg-content2/60 hover:bg-default-200 text-foreground'
                                ].join(' ')}
                                title={`${prof.name} (${prof.nodes.length} 个节点)`}
                              >
                                {prof.name} ({prof.nodes.length})
                              </button>
                            )
                          })}
                        </div>
                      ) : null}
                      <Input
                        value={outboundSearch}
                        placeholder={
                          outboundMode === 'group' ? '搜索策略组名称' : '搜索节点名称'
                        }
                        onChange={(e) => setOutboundSearch(e.target.value)}
                        fullWidth
                      />
                      <div className="max-h-36 overflow-y-auto grid grid-cols-2 gap-1 pt-1">
                        {filteredOutbounds.map((item) => {
                          const active = outboundName === item
                          return (
                            <button
                              key={item}
                              type="button"
                              onClick={() => setOutboundName(item)}
                              className={[
                                'truncate rounded-md px-2 py-1.5 text-left text-xs transition-colors',
                                active
                                  ? 'bg-primary text-primary-foreground font-medium'
                                  : 'bg-content2/50 hover:bg-default-200 text-foreground'
                              ].join(' ')}
                              title={item}
                            >
                              {item}
                            </button>
                          )
                        })}
                        {filteredOutbounds.length === 0 ? (
                          <div className="col-span-2 py-3 text-center text-xs text-default-400">
                            未找到可用{outboundMode === 'group' ? '策略组' : '节点'}
                          </div>
                        ) : null}
                      </div>
                      {outboundMode === 'node' ? (
                        <div className="text-[11px] text-default-400">
                          {selectedExternalProfile
                            ? `仅将该节点按需注入本次运行配置，不影响当前主订阅的代理组和规则（${selectedExternalProfile.name} 更新后自动同步）。`
                            : '后台自动合成专属 select 策略组：后续更换当前订阅节点经 Mihomo API 热切不断流，节点改名不会拖垮内核。'}
                        </div>
                      ) : null}
                    </div>
                  ) : null}
                </div>
              ) : null}

              <div className="border-t border-default-200 pt-2">
                <button
                  type="button"
                  onClick={() => setShowAdvanced((v) => !v)}
                  className="flex items-center gap-1 text-xs font-medium text-default-500 hover:text-foreground"
                >
                  {showAdvanced ? <IoChevronUp /> : <IoChevronDown />}
                  高级条件（协议 / 目标端口限定 / 动作 / 子进程排除）
                </button>
                {showAdvanced ? (
                  <div className="mt-3 space-y-3 rounded-lg bg-content2/30 p-3">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs text-default-500">传输协议</span>
                      <Tabs
                        className="tabs--auto"
                        selectedKey={protocol}
                        onSelectionChange={(k: Key) => setProtocol(k as AppProxyRuleProtocol)}
                        data-size="sm"
                        data-full-width={false}
                      >
                        <Tabs.ListContainer>
                          <Tabs.List aria-label="协议">
                            <Tabs.Tab key="both" id="both">
                              TCP + UDP
                              <Tabs.Indicator />
                            </Tabs.Tab>
                            <Tabs.Tab key="tcp" id="tcp">
                              仅 TCP
                              <Tabs.Indicator />
                            </Tabs.Tab>
                            <Tabs.Tab key="udp" id="udp">
                              仅 UDP
                              <Tabs.Indicator />
                            </Tabs.Tab>
                          </Tabs.List>
                        </Tabs.ListContainer>
                      </Tabs>
                    </div>

                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs text-default-500">规则动作</span>
                      <Tabs
                        className="tabs--auto"
                        selectedKey={action}
                        onSelectionChange={(k: Key) => setAction(k as AppProxyRuleAction)}
                        data-size="sm"
                        data-full-width={false}
                      >
                        <Tabs.ListContainer>
                          <Tabs.List aria-label="动作">
                            <Tabs.Tab key="proxy" id="proxy">
                              走代理
                              <Tabs.Indicator />
                            </Tabs.Tab>
                            <Tabs.Tab key="direct" id="direct">
                              强制直连
                              <Tabs.Indicator />
                            </Tabs.Tab>
                          </Tabs.List>
                        </Tabs.ListContainer>
                      </Tabs>
                    </div>

                    <div className="space-y-1">
                      <div className="text-xs text-default-500">
                        目标端口限定（留空表示全部端口，例：80, 443 或 8000-8080）
                      </div>
                      <Input
                        value={ports}
                        placeholder="例：80, 443"
                        onChange={(e) => setPorts(e.target.value)}
                        fullWidth
                      />
                    </div>

                    {includeChildren ? (
                      <div className="space-y-1">
                        <div className="text-xs text-default-500">
                          子进程排除程序名（逗号分隔，默认已排除 conhost.exe、openconsole.exe）
                        </div>
                        <Input
                          value={childExclusionsText}
                          placeholder="例：powershell.exe, pwsh.exe, cmd.exe"
                          onChange={(e) => setChildExclusionsText(e.target.value)}
                          fullWidth
                        />
                      </div>
                    ) : null}
                  </div>
                ) : null}
              </div>
            </Modal.Body>
            <Modal.Footer className="space-x-2">
              <Button size="sm" variant="secondary" isDisabled={saving} onPress={onClose}>
                取消
              </Button>
              <Button size="sm" variant="primary" isPending={saving} onPress={handleSubmit}>
                保存规则
              </Button>
            </Modal.Footer>
            <Modal.CloseTrigger className="app-nodrag" />
          </Modal.Dialog>
        </Modal.Container>
      </Modal.Backdrop>
    </Modal>
  )
}

export default AppProxyRuleModal
