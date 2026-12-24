/** 宿主机 TLS 会话密钥定位插件的宿主端：上传样本并调用宿主机执行模块。 */
import { spawn } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { mkdir, open, readFile, rename, rm, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

export const name = 'tls-key-hunter'
export const inject = ['connection']

const ROOT = fileURLToPath(new URL('../../', import.meta.url))
const PYTHON = join(ROOT, 'tools', 'python', 'python.exe')
const ENTRY = join(ROOT, 'agent', 'main_host_tls.py')
const OUTPUT_ROOT = join(ROOT, 'agent', 'data', 'host_tls')
const UPLOAD_ROOT = join(OUTPUT_ROOT, 'uploads')
const MAX_BYTES = 256 * 1024 * 1024
const REPORT_FILES = new Set(['report.md', 'result.json'])

function validName(name: string) {
  return Boolean(name) && name.length <= 255 && !/[<>:"/\\|?*\x00-\x1f]/.test(name) && !/[. ]$/.test(name)
}

function validId(id: string) {
  return /^[A-Za-z0-9-]+$/.test(id)
}

function runPythonArgs(args: string[], timeoutMs: number): Promise<any> {
  return new Promise((resolve, reject) => {
    const child = spawn(PYTHON, args, {
      cwd: ROOT,
      windowsHide: true,
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    let stdout = ''
    let stderr = ''
    child.stdout.on('data', chunk => { stdout += chunk })
    child.stderr.on('data', chunk => { stderr += chunk })
    const timer = setTimeout(() => {
      child.kill()
      reject(new Error('宿主机分析超过等待时限。'))
    }, timeoutMs)
    child.on('error', error => {
      clearTimeout(timer)
      reject(new Error('无法启动 Python：' + error.message))
    })
    child.on('close', () => {
      clearTimeout(timer)
      const text = stdout.trim()
      if (!text) {
        reject(new Error('Python 未输出结果。' + (stderr ? ' stderr: ' + stderr.slice(0, 400) : '')))
        return
      }
      try {
        resolve(JSON.parse(text))
      } catch (error) {
        reject(new Error('Python 结果无法解析：' + text.slice(0, 200) + (stderr ? ' stderr: ' + stderr.slice(0, 200) : '')))
      }
    })
  })
}

function runPython(samplePath: string, seconds: number): Promise<any> {
  return runPythonArgs([ENTRY, samplePath, '--seconds', String(seconds)], (seconds + 90) * 1000)
}

export async function apply(ctx: any) {
  await mkdir(UPLOAD_ROOT, { recursive: true })
  ctx.effect(() => ctx.connection.fetch.register({
    path: '/api/tlsKeyHunter/upload',
    methods: ['POST', 'DELETE'],
    requestBody: 'streaming',
    async fetch(request: Request) {
      const url = new URL(request.url)
      try {
        if (request.method === 'DELETE') {
          const id = url.searchParams.get('id') || ''
          if (!validId(id)) throw new Error('上传编号无效。')
          await rm(join(UPLOAD_ROOT, id), { recursive: true, force: true })
          return Response.json({ ok: true })
        }
        const fileName = url.searchParams.get('name') || ''
        if (!validName(fileName) || !fileName.toLowerCase().endsWith('.exe')) throw new Error('只支持上传 .exe 文件，且文件名必须有效。')
        const id = randomUUID()
        const directory = join(UPLOAD_ROOT, id)
        await mkdir(directory, { recursive: true })
        const target = join(directory, fileName)
        const pending = target + '.pending'
        const handle = await open(pending, 'wx')
        let bytes = 0
        try {
          const reader = request.body?.getReader()
          if (!reader) throw new Error('上传内容为空。')
          while (true) {
            const next = await reader.read()
            if (next.done) break
            bytes += next.value.byteLength
            if (bytes > MAX_BYTES) throw new Error('上传文件超过大小上限。')
            await handle.writeFile(next.value)
          }
          await handle.sync()
        } catch (error) {
          await handle.close()
          await rm(directory, { recursive: true, force: true })
          throw error
        }
        await handle.close()
        await rename(pending, target)
        await writeFile(join(directory, 'receipt.json'), JSON.stringify({ id, name: fileName, bytes }), 'utf8')
        return Response.json({ ok: true, value: { id, name: fileName, bytes } })
      } catch (error) {
        return Response.json({ ok: false, error: { message: String(error) } }, { status: 400 })
      }
    },
  }))
  ctx.effect(() => ctx.connection.fetch.register({
    path: '/api/tlsKeyHunter/run',
    methods: ['POST'],
    requestBody: 'buffered',
    async fetch(request: Request) {
      try {
        const body = await request.json()
        const uploadId = String(body?.upload_id || '')
        const seconds = Number(body?.seconds ?? 30)
        if (!validId(uploadId)) throw new Error('上传编号无效。')
        if (!Number.isFinite(seconds) || seconds <= 0 || seconds > 60) throw new Error('观察秒数必须在 0 到 60 之间。')
        const directory = join(UPLOAD_ROOT, uploadId)
        let receipt: any
        try {
          receipt = JSON.parse(await readFile(join(directory, 'receipt.json'), 'utf8'))
        } catch (error) {
          throw new Error('上传文件不存在或已过期。')
        }
        if (!receipt || typeof receipt.name !== 'string' || !validName(receipt.name)) throw new Error('上传记录无效。')
        const samplePath = join(directory, receipt.name)
        const result = await runPython(samplePath, seconds)
        await rm(directory, { recursive: true, force: true })
        return Response.json({ ok: true, value: { run_id: result.run_id, status: result.status, result } })
      } catch (error) {
        return Response.json({ ok: false, error: { message: String(error) } }, { status: 400 })
      }
    },
  }))
  ctx.effect(() => ctx.connection.fetch.register({
    path: '/api/tlsKeyHunter/verify',
    methods: ['POST'],
    requestBody: 'buffered',
    async fetch(request: Request) {
      try {
        const body = await request.json()
        const runId = String(body?.run_id || '')
        const keyIndex = Number(body?.key_index ?? 0)
        if (!/^[A-Za-z0-9_.-]+$/.test(runId)) throw new Error('运行编号无效。')
        if (!Number.isInteger(keyIndex) || keyIndex < 1) throw new Error('密钥序号无效。')
        const outcome = await runPythonArgs([ENTRY, '--verify', runId, '--key-index', String(keyIndex)], 60000)
        return Response.json({ ok: true, value: outcome })
      } catch (error) {
        return Response.json({ ok: false, error: { message: String(error) } }, { status: 400 })
      }
    },
  }))
  ctx.effect(() => ctx.connection.fetch.register({
    path: '/api/tlsKeyHunter/report',
    methods: ['GET'],
    requestBody: 'buffered',
    async fetch(request: Request) {
      const url = new URL(request.url)
      const runId = url.searchParams.get('run_id') || ''
      const file = url.searchParams.get('file') || 'report.md'
      if (!/^[A-Za-z0-9_.-]+$/.test(runId) || !REPORT_FILES.has(file)) {
        return Response.json({ ok: false, error: { message: '参数无效。' } }, { status: 400 })
      }
      try {
        const text = await readFile(join(OUTPUT_ROOT, runId, file), 'utf8')
        return new Response(text, {
          headers: { 'content-type': file.endsWith('.md') ? 'text/markdown; charset=utf-8' : 'application/json; charset=utf-8' },
        })
      } catch (error) {
        return Response.json({ ok: false, error: { message: '结果文件不存在。' } }, { status: 404 })
      }
    },
  }))
}
