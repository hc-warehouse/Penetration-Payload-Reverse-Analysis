/** 载荷逆向规则页面插件：只读提供已整理的规则数据。 */
import { readFile } from 'node:fs/promises'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

export const name = 'payload-rules'
export const inject = ['connection']

const ROOT = fileURLToPath(new URL('../../', import.meta.url))
const RULES_FILE = join(ROOT, 'agent', 'payload_rules', 'rules.json')

export async function apply(ctx: any) {
  ctx.effect(() => ctx.connection.fetch.register({
    path: '/api/payloadRules/list',
    methods: ['GET'],
    requestBody: 'buffered',
    async fetch() {
      try {
        const text = await readFile(RULES_FILE, 'utf8')
        const rules = JSON.parse(text)
        return Response.json({ ok: true, value: rules })
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error)
        return Response.json({ ok: false, error: { message: '规则数据读取失败：' + message } }, { status: 500 })
      }
    },
  }))
}
