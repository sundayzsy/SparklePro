import { is } from '@electron-toolkit/utils'
import { app } from 'electron'
import { execFileSync, execSync, spawn } from 'child_process'
import { existsSync, writeFileSync } from 'fs'
import path from 'path'
import { exePath, taskDir } from '../utils/dirs'
import { createElevateTaskSync } from './misc'

const ELEVATED_LAUNCH_FLAG = '--elevated-launch'

function requestFirstRunElevation(): boolean {
  if (process.argv.includes(ELEVATED_LAUNCH_FLAG)) {
    return false
  }
  const forwardArgs = [
    ELEVATED_LAUNCH_FLAG,
    ...process.argv.slice(1).filter((arg) => arg !== ELEVATED_LAUNCH_FLAG)
  ]
  try {
    execFileSync(
      'powershell.exe',
      [
        '-NoProfile',
        '-NonInteractive',
        '-WindowStyle',
        'Hidden',
        '-Command',
        '$a = [string[]]@($env:SPARKLE_ELEVATE_ARGS.Split([char]31)); Start-Process -FilePath $env:SPARKLE_ELEVATE_EXE -ArgumentList $a -Verb RunAs'
      ],
      {
        stdio: 'ignore',
        windowsHide: true,
        env: {
          ...process.env,
          SPARKLE_ELEVATE_EXE: exePath(),
          SPARKLE_ELEVATE_ARGS: forwardArgs.join('\x1f')
        }
      }
    )
    return true
  } catch {
    return false
  }
}

export function ensureWindowsElevatedStartup(
  corePermissionMode: string | undefined,
  exitApp: () => void
): void {
  if (
    process.platform !== 'win32' ||
    is.dev ||
    process.argv.includes('noadmin') ||
    corePermissionMode === 'service'
  ) {
    return
  }

  try {
    createElevateTaskSync()
    return
  } catch {
    // Not currently elevated; first try the existing sparkle-pro-run task if it matches THIS binary.
  }

  try {
    const taskXml = execSync('%SystemRoot%\\System32\\schtasks.exe /query /tn "sparkle-pro-run" /xml', {
      stdio: 'pipe',
      encoding: 'utf8'
    })
    const argsMatch = taskXml.match(/<Arguments>([\s\S]*?)<\/Arguments>/i)
    const registeredTarget = argsMatch?.[1]?.trim().replace(/^"+|"+$/g, '')
    if (
      registeredTarget &&
      path.resolve(registeredTarget).toLowerCase() === path.resolve(exePath()).toLowerCase() &&
      existsSync(path.join(taskDir(), 'sparkle-run.exe'))
    ) {
      const forwarded = process.argv.slice(1).filter((arg) => arg !== ELEVATED_LAUNCH_FLAG)
      writeFileSync(
        path.join(taskDir(), 'param.txt'),
        forwarded.length > 0 ? forwarded.join(' ') : 'empty'
      )
      execSync('%SystemRoot%\\System32\\schtasks.exe /run /tn "sparkle-pro-run"')
      exitApp()
      return
    }
  } catch {
    // Task not registered yet or unreadable; fall through to one-time UAC elevation below.
  }

  // First launch after install/move: elevate once via UAC so the elevated instance registers
  // sparkle-pro-run and all subsequent launches run as Administrator silently without UAC.
  if (requestFirstRunElevation()) {
    exitApp()
  }
}

export function useLinuxCustomRelaunch(): void {
  if (process.platform !== 'linux') return

  app.relaunch = (): void => {
    const script = `while kill -0 ${process.pid} 2>/dev/null; do
  sleep 0.1
done
${process.argv.join(' ')} & disown
exit
`
    spawn('sh', ['-c', `"${script}"`], {
      shell: true,
      detached: true,
      stdio: 'ignore'
    })
  }
}

export function applyWindowsGpuWorkaround(): void {
  const electronMajor = parseInt(process.versions.electron.split('.')[0], 10) || 0
  if (process.platform === 'win32' && !exePath().startsWith('C') && electronMajor < 38) {
    // https://github.com/electron/electron/issues/43278
    // https://github.com/electron/electron/issues/36698
    app.commandLine.appendSwitch('in-process-gpu')
  }
}
