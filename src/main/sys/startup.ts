import { is } from '@electron-toolkit/utils'
import { app } from 'electron'
import { execSync, spawn } from 'child_process'
import { existsSync, writeFileSync } from 'fs'
import path from 'path'
import { exePath, taskDir } from '../utils/dirs'
import { createElevateTaskSync } from './misc'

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
  } catch {
    try {
      // Only hand off to our own SparklePro scheduled task if it exists AND points to THIS executable.
      // Otherwise installing/moving SparklePro to a new path would silently relaunch the stale old binary.
      const taskXml = execSync('%SystemRoot%\\System32\\schtasks.exe /query /tn "sparkle-pro-run" /xml', {
        stdio: 'pipe',
        encoding: 'utf8'
      })
      const argsMatch = taskXml.match(/<Arguments>([\s\S]*?)<\/Arguments>/i)
      const registeredTarget = argsMatch?.[1]?.trim().replace(/^"+|"+$/g, '')
      if (
        !registeredTarget ||
        path.resolve(registeredTarget).toLowerCase() !== path.resolve(exePath()).toLowerCase()
      ) {
        return
      }
      writeFileSync(
        path.join(taskDir(), 'param.txt'),
        process.argv.slice(1).length > 0 ? process.argv.slice(1).join(' ') : 'empty'
      )
      if (!existsSync(path.join(taskDir(), 'sparkle-run.exe'))) {
        return
      }
      execSync('%SystemRoot%\\System32\\schtasks.exe /run /tn "sparkle-pro-run"')
      exitApp()
    } catch {
      // Task not yet installed (first non-admin launch): continue starting SparklePro normally.
      // App Proxy will request UAC on demand when enabled, or running as admin once registers sparkle-pro-run.
    }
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
