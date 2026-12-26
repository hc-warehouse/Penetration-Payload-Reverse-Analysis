/** 密钥解析测试插件的宿主端：上传规则包并调用只读内存解析器。 */
import { spawn } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { mkdir, readFile, rm, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

export const name = 'key-parser-test'
export const inject = ['connection']

const ROOT = fileURLToPath(new URL('../../', import.meta.url))
const PYTHON = join(ROOT, 'tools', 'python', 'python.exe')
const ENTRY = join(ROOT, 'agent', 'main_key_parser.py')
const RULE_ROOT = join(ROOT, 'agent', 'data', 'key_parser_test', 'rules')
const MAX_RULE_BYTES = 1024 * 1024
const TOOLS = new Set(['havoc', 'sliver', 'asyncrat'])

function validName(value: string) {
  return Boolean(value) && value.length <= 255
    && !/[<>:"/\\|?*\x00-\x1f]/.test(value) && !/[. ]$/.test(value)
}

function validId(value: string) {
  return /^[A-Za-z0-9-]+$/.test(value)
}

function failureMessage(error: unknown) {
  if (error instanceof Error && error.message) return error.message
  return String(error)
}

function summarizeRule(rule: any) {
  if (!rule || typeof rule !== 'object' || Array.isArray(rule)) {
    throw new Error('规则包必须是 JSON 对象。')
  }
  if (!TOOLS.has(rule.tool)) {
    throw new Error('规则包 tool 必须是 havoc、sliver 或 asyncrat。')
  }
  if (!Array.isArray(rule.extractors) || rule.extractors.length === 0) {
    throw new Error('规则包缺少 extractors。')
  }
  if (!rule.fixed_build || typeof rule.fixed_build !== 'object') {
    throw new Error('规则包缺少 fixed_build。')
  }
  if (!rule.fixed_build.file_name || !rule.fixed_build.sha256) {
    throw new Error('规则包缺少 fixed_build.file_name 或 fixed_build.sha256。')
  }
  const extractors = []
  for (const extractor of rule.extractors) {
    if (!extractor || typeof extractor !== 'object') {
      throw new Error('规则包 extractors 中存在无效条目。')
    }
    extractors.push({
      id: extractor.id || null,
      type: extractor.type || null,
      status: extractor.status || null,
    })
  }
  return {
    rule_id: rule.rule_id || null,
    tool: rule.tool,
    file_name: rule.fixed_build.file_name,
    sha256: rule.fixed_build.sha256,
    size: rule.fixed_build.size ?? null,
    extractors,
  }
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
      reject(new Error('只读内存解析超过等待时限。'))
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
        reject(new Error('Python 结果无法解析：' + text.slice(0, 200)
          + (stderr ? ' stderr: ' + stderr.slice(0, 200) : '')))
      }
    })
  })
}

export async function apply(ctx: any) {
  await mkdir(RULE_ROOT, { recursive: true })

  ctx.effect(() => ctx.connection.fetch.register({
    path: '/api/keyParserTest/rule',
    methods: ['POST', 'DELETE'],
    requestBody: 'buffered',
    async fetch(request: Request) {
      const url = new URL(request.url)
      try {
        if (request.method === 'DELETE') {
          const id = url.searchParams.get('id') || ''
          if (!validId(id)) throw new Error('规则包编号无效。')
          await rm(join(RULE_ROOT, id), { recursive: true, force: true })
          return Response.json({ ok: true })
        }
        const fileName = url.searchParams.get('name') || ''
        if (!validName(fileName) || !fileName.toLowerCase().endsWith('.json')) {
          throw new Error('只支持上传 .json 规则包，且文件名必须有效。')
        }
        const buffer = Buffer.from(await request.arrayBuffer())
        if (buffer.byteLength === 0) throw new Error('规则包内容为空。')
        if (buffer.byteLength > MAX_RULE_BYTES) throw new Error('规则包超过大小上限。')
        const text = buffer.toString('utf8').replace(/^\uFEFF/, '')
        let rule: any
        try {
          rule = JSON.parse(text)
        } catch (error) {
          throw new Error('规则包不是有效 JSON：' + String(error))
        }
        const summary = summarizeRule(rule)
        const id = randomUUID()
        const directory = join(RULE_ROOT, id)
        await mkdir(directory, { recursive: true })
        const rulePath = join(directory, 'rule.json')
        await writeFile(rulePath, text, 'utf8')
        await writeFile(join(directory, 'receipt.json'), JSON.stringify({
          id, name: fileName, bytes: buffer.byteLength, summary,
        }), 'utf8')
        return Response.json({ ok: true, value: { id, name: fileName, bytes: buffer.byteLength, summary } })
      } catch (error) {
        return Response.json({ ok: false, error: { message: failureMessage(error) } }, { status: 400 })
      }
    },
  }))

  ctx.effect(() => ctx.connection.fetch.register({
    path: '/api/keyParserTest/scan',
    methods: ['POST'],
    requestBody: 'buffered',
    async fetch(request: Request) {
      try {
        const body = await request.json()
        const uploadId = String(body?.upload_id || '')
        if (!validId(uploadId)) throw new Error('规则包编号无效。')
        const rulePath = join(RULE_ROOT, uploadId, 'rule.json')
        try {
          await readFile(join(RULE_ROOT, uploadId, 'receipt.json'), 'utf8')
          await readFile(rulePath, 'utf8')
        } catch (error) {
          throw new Error('规则包不存在，可能已被删除。')
        }
        const rawPid = body?.target_pid
        const args = [ENTRY, '--rule', rulePath]
        if (rawPid !== null && rawPid !== undefined && String(rawPid).trim() !== '') {
          const pid = Number(rawPid)
          if (!Number.isInteger(pid) || pid <= 0) throw new Error('目标 PID 必须是正整数。')
          args.push('--pid', String(pid))
        }
        const result = await runPythonArgs(args, 180000)
        return Response.json({ ok: true, value: result })
      } catch (error) {
        return Response.json({ ok: false, error: { message: failureMessage(error) } }, { status: 400 })
      }
    },
  }))
}
