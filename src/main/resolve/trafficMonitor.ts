import { ChildProcess, spawn } from 'child_process'
import { getAppConfig } from '../config'
import { dataDir, resourcesFilesDir } from '../utils/dirs'
import path from 'path'
import { existsSync } from 'fs'
import { readFile, rm, writeFile } from 'fs/promises'
import { appendAppLog } from '../utils/log'

let child: ChildProcess | undefined

export async function startMonitor(detached = false): Promise<void> {
  if (process.platform !== 'win32') return
  if (existsSync(path.join(dataDir(), 'monitor.pid'))) {
    const pid = parseInt(await readFile(path.join(dataDir(), 'monitor.pid'), 'utf-8'))
    try {
      process.kill(pid, 'SIGINT')
    } catch {
      // ignore
    } finally {
      await rm(path.join(dataDir(), 'monitor.pid'))
    }
  }
  await stopMonitor()
  const { showTraffic = false } = await getAppConfig()
  if (!showTraffic) return
  const proc = spawn(path.join(resourcesFilesDir(), 'TrafficMonitor/TrafficMonitor.exe'), [], {
    cwd: path.join(resourcesFilesDir(), 'TrafficMonitor'),
    detached: detached,
    stdio: detached ? 'ignore' : undefined
  })
  proc.on('error', (err) => {
    if (child === proc) {
      child = undefined
    }
    void appendAppLog(`[TrafficMonitor]: start failed (requires admin if EACCES): ${err}\n`).catch(
      () => {}
    )
  })
  child = proc
  if (detached) {
    if (proc && proc.pid) {
      await writeFile(path.join(dataDir(), 'monitor.pid'), proc.pid.toString())
    }
    proc.unref()
  }
}

export async function stopMonitor(): Promise<void> {
  if (child) {
    try {
      child.kill('SIGINT')
    } catch {
      // ignore
    }
    child = undefined
  }
}
