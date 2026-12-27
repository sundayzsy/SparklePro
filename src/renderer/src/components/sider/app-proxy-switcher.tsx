import { Button, Card } from '@heroui/react'
import { useSortable } from '@dnd-kit/sortable'
import { CSS } from '@dnd-kit/utilities'
import React, { useState } from 'react'
import { TbApps } from 'react-icons/tb'
import { useLocation } from 'react-router-dom'
import useSWR from 'swr'
import BorderSwitch from '@renderer/components/base/border-swtich'
import ConfirmModal from '@renderer/components/base/base-confirm'
import { useAppConfig } from '@renderer/hooks/use-app-config'
import { getAppProxyStatus, toggleAppProxy } from '@renderer/utils/ipc'
import { notify } from '@renderer/utils/notification'
import SiderItem from './sider-item'

interface Props {
  iconOnly?: boolean
  expanded?: boolean
}

const AppProxySwitcher: React.FC<Props> = (props) => {
  const { iconOnly, expanded } = props
  const location = useLocation()
  const match = location.pathname.includes('/app-proxy') || false
  const { appConfig, mutateAppConfig } = useAppConfig()
  const { appProxyCardStatus = 'col-span-1', disableAnimation = false, appProxy } = appConfig || {}
  const { data: status, mutate: mutateStatus } = useSWR('app-proxy-status', getAppProxyStatus, {
    refreshInterval: 4000,
    shouldRetryOnError: false
  })
  const [confirmOpen, setConfirmOpen] = useState(false)
  const [busy, setBusy] = useState(false)

  const enable = Boolean(appProxy?.enable)

  const {
    attributes,
    listeners,
    setNodeRef,
    transform: tf,
    transition,
    isDragging
  } = useSortable({
    id: 'appProxy'
  })
  const transform = tf ? { x: tf.x, y: tf.y, scaleX: 1, scaleY: 1 } : null

  const applyToggle = async (next: boolean): Promise<void> => {
    setBusy(true)
    try {
      const res = await toggleAppProxy(next)
      await Promise.all([mutateAppConfig(), mutateStatus(res.status, false)])
      window.electron.ipcRenderer.send('updateTrayMenu')
      if (next && res.status.pausedByTun) {
        notify('虚拟网卡运行中，应用代理已暂挂，关闭虚拟网卡后自动恢复', { variant: 'warning' })
      }
    } catch (e) {
      notify(e, { variant: 'danger' })
      await Promise.all([mutateAppConfig(), mutateStatus()])
    } finally {
      setBusy(false)
    }
  }

  const onChange = async (next: boolean): Promise<void> => {
    if (busy) return
    if (next && !status?.running) {
      setConfirmOpen(true)
      return
    }
    await applyToggle(next)
  }

  const confirmDialog = confirmOpen ? (
    <ConfirmModal
      onChange={setConfirmOpen}
      title="启用应用代理"
      description="首次启用应用代理需要加载官方已签名的 WinDivert 网络过滤驱动，并在必要时请求管理员权限启动后台转接进程。关闭后将释放驱动句柄，原有系统代理和虚拟网卡设置不会被改动。"
      confirmText="继续启用"
      cancelText="取消"
      onConfirm={async () => {
        await applyToggle(true)
      }}
    />
  ) : null

  if (iconOnly) {
    return (
      <>
        {confirmDialog}
        <SiderItem
          className={appProxyCardStatus}
          title="应用代理"
          route="/app-proxy"
          icon={<TbApps className="text-[20px]" />}
          expanded={expanded}
        >
          <BorderSwitch
            isShowBorder={match && enable}
            isSelected={enable}
            onValueChange={onChange}
          />
        </SiderItem>
      </>
    )
  }

  return (
    <>
      {confirmDialog}
      <div
        ref={setNodeRef}
        style={{
          position: 'relative',
          transform: CSS.Transform.toString(transform),
          transition,
          zIndex: isDragging ? 'calc(infinity)' : undefined
        }}
        className={`${appProxyCardStatus} app-proxy-card`}
      >
        <Card
          {...attributes}
          {...listeners}
          className={[
            'w-full',
            `${match ? 'bg-primary' : 'hover:bg-primary/30'} ${isDragging ? `${disableAnimation ? '' : 'scale-[0.95]'} tap-highlight-transparent` : ''}`
          ]
            .filter(Boolean)
            .join(' ')}
        >
          <Card.Content className="pb-1 pt-0 px-0 overflow-y-visible">
            <div className="flex justify-between">
              <Button
                isIconOnly
                variant="secondary"
                data-color="default"
                className="bg-transparent pointer-events-none"
              >
                <TbApps
                  className={`${match ? 'text-primary-foreground' : 'text-foreground'} text-[24px] font-bold`}
                />
              </Button>
              <BorderSwitch
                isShowBorder={match && enable}
                isSelected={enable}
                onValueChange={onChange}
              />
            </div>
          </Card.Content>
          <Card.Footer className="pt-1">
            <h3
              className={`text-md font-bold ${match ? 'text-primary-foreground' : 'text-foreground'}`}
            >
              应用代理
            </h3>
          </Card.Footer>
        </Card>
      </div>
    </>
  )
}

export default AppProxySwitcher
