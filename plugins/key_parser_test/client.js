/** 密钥解析测试页面：上传现有 static_rules.json，按规则只读查询密钥与位置。 */
window.__ModuleLoader__.load({
  id: '@auto-reverse/key-parser-test',
  factory(require) {
    const React = require('react')
    const h = React.createElement

    const style = `
      .kp-page { height: 100%; min-height: 0; box-sizing: border-box; overflow-y: auto; overflow-x: hidden; max-width: 1080px; margin: 0 auto; padding: 28px 24px 48px; font-family: inherit; color: inherit; }
      .kp-head h1 { margin: 0 0 8px; font-size: 22px; }
      .kp-sub { margin: 0 0 20px; opacity: .78; line-height: 1.65; font-size: 13px; }
      .kp-card { margin-top: 18px; padding: 16px; border: 1px solid var(--dsw-alias-border-l2, rgba(128,128,128,.35)); border-radius: 10px; }
      .kp-form { display: flex; flex-wrap: wrap; gap: 14px; align-items: flex-end; }
      .kp-field { display: flex; flex-direction: column; gap: 6px; font-size: 13px; }
      .kp-field input[type=file] { max-width: 360px; }
      .kp-pid { width: 160px; padding: 6px 8px; border: 1px solid var(--dsw-alias-border-l3, rgba(128,128,128,.45)); border-radius: 6px; background: transparent; color: inherit; font-size: 13px; }
      .kp-button { padding: 8px 16px; border-radius: 8px; border: 1px solid var(--dsw-alias-border-l3, rgba(128,128,128,.45)); background: var(--dsw-alias-interactive-bg-hover, rgba(128,128,128,.12)); color: inherit; cursor: pointer; font-size: 13px; }
      .kp-button:disabled { opacity: .5; cursor: default; }
      .kp-hint { margin: 12px 0 0; font-size: 12px; opacity: .75; line-height: 1.6; overflow-wrap: anywhere; }
      .kp-status { margin: 14px 0 0; font-size: 13px; opacity: .85; overflow-wrap: anywhere; }
      .kp-error { margin: 14px 0 0; padding: 10px 12px; border-radius: 8px; border: 1px solid var(--dsw-alias-state-error-primary, rgba(200,80,80,.6)); background: rgba(200,80,80,.12); color: var(--dsw-alias-state-error-primary, inherit); font-size: 13px; white-space: pre-wrap; overflow-wrap: anywhere; }
      .kp-success { margin: 14px 0 0; padding: 10px 12px; border-radius: 8px; border: 1px solid var(--dsw-alias-state-success-primary, rgba(80,160,110,.6)); background: rgba(80,160,110,.12); color: var(--dsw-alias-state-success-primary, inherit); font-size: 13px; }
      .kp-report { margin-top: 22px; border-top: 1px solid var(--dsw-alias-border-l3, rgba(128,128,128,.3)); padding-top: 18px; }
      .kp-section-title { margin: 20px 0 10px; font-size: 16px; }
      .kp-meta { display: flex; flex-direction: column; gap: 5px; margin: 8px 0; font-size: 13px; line-height: 1.55; overflow-wrap: anywhere; }
      .kp-meta-row { display: flex; flex-wrap: wrap; gap: 8px 18px; font-size: 12px; opacity: .9; overflow-wrap: anywhere; }
      .kp-meta-label { opacity: .72; margin-right: 4px; }
      .kp-mono { font-family: ui-monospace, Consolas, 'Courier New', monospace; word-break: break-all; }
      .kp-badge { display: inline-block; padding: 1px 7px; border-radius: 999px; border: 1px solid var(--dsw-alias-border-l3, rgba(128,128,128,.4)); font-size: 11px; opacity: .9; margin-right: 6px; }
      .kp-key-card { margin: 12px 0; padding: 12px; border: 1px solid var(--dsw-alias-border-l3, rgba(128,128,128,.3)); border-radius: 8px; }
      .kp-key-head { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px; margin-bottom: 8px; }
      .kp-key-title { font-size: 14px; overflow-wrap: anywhere; }
      .kp-key-hex { margin: 8px 0; padding: 9px 10px; border-radius: 6px; background: var(--dsw-alias-markdown-code-block, rgba(128,128,128,.12)); font-size: 12px; line-height: 1.6; }
      .kp-copy { padding: 3px 9px; border-radius: 6px; border: 1px solid var(--dsw-alias-border-l3, rgba(128,128,128,.45)); background: transparent; color: inherit; cursor: pointer; font-size: 12px; }
      .kp-copy:disabled { opacity: .5; cursor: default; }
      .kp-details { margin-top: 8px; font-size: 12px; }
      .kp-details pre { margin: 8px 0 0; padding: 8px; border-radius: 6px; background: var(--dsw-alias-markdown-code-block, rgba(128,128,128,.1)); overflow: auto; white-space: pre-wrap; word-break: break-all; }
      .kp-list { margin: 8px 0; padding-left: 20px; font-size: 12px; line-height: 1.65; opacity: .88; overflow-wrap: anywhere; }
      .kp-small { font-size: 12px; opacity: .78; line-height: 1.6; overflow-wrap: anywhere; }
      @media (max-width: 720px) { .kp-page { padding: 20px 14px 40px; } }
    `
    const icon = () => h('svg', {
      width: 20, height: 20, viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor', strokeWidth: 1.7,
      strokeLinecap: 'round', strokeLinejoin: 'round', 'aria-hidden': true,
    }, h('path', { d: 'M7 11V8a5 5 0 0 1 10 0v3' }), h('rect', { x: 5, y: 11, width: 14, height: 10, rx: 2 }),
      h('path', { d: 'M12 15v2' }))

    function shortHash(value) {
      if (!value) return ''
      return String(value).slice(0, 16) + '…'
    }

    function roleLabel(role) {
      const labels = {
        aes_key: 'AES Key',
        aes_iv: 'AES IV',
        tls13_traffic_secret: 'TLS 1.3 traffic secret',
        tls10_master_secret: 'TLS 1.0 master secret',
        client_to_server: 'client → server',
        server_to_client: 'server → client',
      }
      return labels[role] || String(role || 'unknown')
    }

    function statusLabel(status) {
      const labels = {
        succeeded: '成功',
        empty: '无候选',
        failed: '失败',
      }
      return labels[status] || String(status || '')
    }

    async function readJsonResponse(response) {
      const text = await response.text()
      let payload = null
      if (text) {
        try {
          payload = JSON.parse(text)
        } catch (error) {
          payload = null
        }
      }
      if (response.status === 401) {
        throw new Error('认证失败（HTTP 401）。请刷新页面或重新登录 DSH 后再试。')
      }
      if (!payload) {
        if (response.status === 404) {
          throw new Error('接口不存在（HTTP 404）。请确认项目 DSH 已重启，并已加载「密钥解析测试」插件。')
        }
        throw new Error('接口返回的不是 JSON（HTTP ' + String(response.status) + '）：' + text.slice(0, 200))
      }
      return payload
    }

    function failureText(failure) {
      if (failure && failure.message) {
        let message = String(failure.message)
        if (message.startsWith('Error: ')) message = message.slice(7)
        return message
      }
      return String(failure)
    }

    function ProcessMeta({ process }) {
      if (!process) return null
      return h('div', { className: 'kp-meta' },
        h('div', { className: 'kp-meta-row' },
          h('span', null, h('span', { className: 'kp-meta-label' }, '进程'), String(process.name || '')),
          h('span', null, 'PID ' + String(process.pid || '')),
          h('span', { className: 'kp-mono', title: String(process.image || '') }, String(process.image || ''))),
        process.sha256 && h('div', { className: 'kp-small' },
          'SHA-256：', h('span', { className: 'kp-mono', title: String(process.sha256) }, shortHash(process.sha256))))
    }

    function KeyCard({ record, target }) {
      const [copied, setCopied] = React.useState(false)
      const [copyError, setCopyError] = React.useState('')
      const copy = async () => {
        try {
          await navigator.clipboard.writeText(String(record.key_hex || ''))
          setCopied(true)
          setCopyError('')
        } catch (failure) {
          setCopied(false)
          setCopyError('复制失败，请确认当前是本地 HTTP 地址并允许剪贴板权限：'
            + String(failure && failure.message ? failure.message : failure))
        }
      }
      const details = record.details || {}
      let targetText = ''
      if (target) {
        const targetPid = target.process && target.process.pid
        targetText = String(target.role || '') + ' PID ' + String(targetPid || '')
      }
      const subtitle = h('div', { className: 'kp-small' },
        h('span', { className: 'kp-badge', title: String(record.role || '') }, roleLabel(record.role)),
        h('span', null, '长度 ' + String(record.length || 0) + ' 字节'),
        h('span', { className: 'kp-mono' }, '  ' + String(record.address || '')),
        targetText ? h('span', null, '  ' + targetText) : null)
      const sourceLine = h('div', { className: 'kp-small' },
        '提取器 ' + String(record.extractor_id || '') + ' · 引擎 ' + String(record.engine || ''))
      const head = h('div', { className: 'kp-key-head' },
        h('div', null,
          h('div', { className: 'kp-key-title' }, String(record.material || roleLabel(record.role) || '密钥材料')),
          subtitle,
          sourceLine),
        h('button', { className: 'kp-copy', type: 'button', onClick: copy }, copied ? '已复制' : '复制 Hex'))
      const detailsNode = Object.keys(details).length > 0
        ? h('details', { className: 'kp-details' },
          h('summary', null, '结构信息与地址'),
          h('pre', { className: 'kp-mono' }, JSON.stringify(details, null, 2)))
        : null
      return h('div', { className: 'kp-key-card' },
        head,
        h('div', { className: 'kp-key-hex kp-mono' }, String(record.key_hex || '')),
        copyError ? h('div', { className: 'kp-error', role: 'alert' }, copyError) : null,
        detailsNode)
    }

    function RuleInfo({ info, onDelete, busy }) {
      if (!info) return null
      const rule = info.summary || info
      const extractors = Array.isArray(rule.extractors) ? rule.extractors : []
      return h('div', { className: 'kp-card' },
        h('div', { className: 'kp-key-head' },
          h('div', { className: 'kp-section-title', style: { margin: '0' } }, '已上传规则包'),
          h('button', { className: 'kp-copy', type: 'button', onClick: onDelete, disabled: Boolean(busy) }, '删除规则包')),
        h('div', { className: 'kp-meta' },
          h('div', null, h('span', { className: 'kp-meta-label' }, '上传文件'), String(info.name || '')),
          h('div', null, h('span', { className: 'kp-meta-label' }, '上传编号'), h('span', { className: 'kp-mono' }, String(info.id || ''))),
          h('div', null, h('span', { className: 'kp-meta-label' }, '规则 ID'), String(rule.rule_id || '')),
          h('div', null, h('span', { className: 'kp-meta-label' }, '工具'), String(rule.tool || '')),
          h('div', null, h('span', { className: 'kp-meta-label' }, '固定样本'), String(rule.file_name || '')),
          h('div', null, h('span', { className: 'kp-meta-label' }, 'SHA-256'), h('span', { className: 'kp-mono' }, String(rule.sha256 || ''))),
          extractors.length > 0 && h('div', null, h('span', { className: 'kp-meta-label' }, '提取器'),
            h('span', null, extractors.map(item => String(item.id || '') + ' (' + String(item.type || '') + ')').join('；')))))
    }

    function Report({ report, onDownload }) {
      const targets = Array.isArray(report.targets) ? report.targets : []
      let keyCount = 0
      for (const target of targets) {
        const keys = Array.isArray(target.keys) ? target.keys : []
        for (const key of keys) {
          if (key) keyCount += 1
        }
      }
      const warnings = Array.isArray(report.warnings) ? report.warnings : []
      const limitations = Array.isArray(report.limitations) ? report.limitations : []
      const statusNode = report.status === 'succeeded'
        ? h('div', { className: 'kp-success', role: 'status' }, '解析成功，共取得 ' + keyCount + ' 条密钥记录。')
        : h('div', { className: 'kp-error', role: 'alert' }, String(report.error || '未提取到密钥记录。'))
      return h('section', { className: 'kp-report' },
        h('div', { className: 'kp-key-head' },
          h('h2', { className: 'kp-section-title', style: { margin: '0' } }, '解析报告'),
          h('button', { className: 'kp-button', type: 'button', onClick: onDownload }, '下载 JSON 报告')),
        statusNode,
        h('div', { className: 'kp-small' }, '生成时间：' + String(report.generated_at || '')),
        report.rule && h('div', { className: 'kp-card' },
          h('div', { className: 'kp-section-title' }, '规则'),
          h('div', { className: 'kp-meta' },
            h('div', null, h('span', { className: 'kp-meta-label' }, '规则 ID'), String(report.rule.rule_id || '')),
            h('div', null, h('span', { className: 'kp-meta-label' }, '工具'), String(report.rule.tool || '')),
            h('div', null, h('span', { className: 'kp-meta-label' }, '固定样本'), String(report.rule.file_name || '')),
            h('div', null, h('span', { className: 'kp-meta-label' }, 'SHA-256'), h('span', { className: 'kp-mono' }, String(report.rule.sha256 || ''))))),
        report.payload && h('div', { className: 'kp-card' },
          h('div', { className: 'kp-section-title' }, '载荷进程校验'),
          h(ProcessMeta, { process: report.payload })),
        targets.length > 0 && targets.map((target, targetIndex) => {
          const keys = Array.isArray(target.keys) ? target.keys : []
          const extractorResults = Array.isArray(target.extractor_results) ? target.extractor_results : []
          return h('div', { className: 'kp-card', key: targetIndex },
            h('div', { className: 'kp-section-title' }, '扫描目标：' + String(target.role || '')),
            h(ProcessMeta, { process: target.process }),
            extractorResults.length > 0 && h('div', { className: 'kp-small' },
              h('span', { className: 'kp-meta-label' }, '提取器'),
              h('span', null, extractorResults.map(item => String(item.extractor_id || '') + '：'
                + statusLabel(item.status) + '，' + String(item.key_count || 0) + ' 条'
                + (item.error ? '（' + String(item.error) + '）' : '')).join('；'))),
            keys.length === 0
              ? h('p', { className: 'kp-small' }, '该目标中没有解析出密钥。')
              : h('div', null, keys.map((key, keyIndex) => h(KeyCard, {
                key: keyIndex, record: key, target,
              }))))
        }),
        warnings.length > 0 && h('div', { className: 'kp-card' },
          h('div', { className: 'kp-section-title' }, '警告'),
          h('ul', { className: 'kp-list' }, warnings.map((warning, index) => h('li', { key: index }, String(warning))))),
        limitations.length > 0 && h('div', { className: 'kp-card' },
          h('div', { className: 'kp-section-title' }, '限制'),
          h('ul', { className: 'kp-list' }, limitations.map((limit, index) => h('li', { key: index }, String(limit)))))
      )
    }

    function KeyParserPage() {
      const [ruleFile, setRuleFile] = React.useState(null)
      const [uploadId, setUploadId] = React.useState('')
      const [uploadInfo, setUploadInfo] = React.useState(null)
      const [targetPid, setTargetPid] = React.useState('')
      const [busy, setBusy] = React.useState('')
      const [error, setError] = React.useState('')
      const [report, setReport] = React.useState(null)

      const pick = event => {
        const next = event.target.files && event.target.files[0] ? event.target.files[0] : null
        setRuleFile(next)
        setUploadId('')
        setUploadInfo(null)
        setReport(null)
        setError('')
      }

      const uploadRule = async event => {
        event.preventDefault()
        if (!ruleFile) { setError('请选择规则包 .json 文件。'); return }
        if (ruleFile.size > 1024 * 1024) { setError('规则包不能超过 1 MiB。'); return }
        setBusy('正在上传规则包…')
        setError('')
        setReport(null)
        try {
          const response = await fetch('/api/keyParserTest/rule?name=' + encodeURIComponent(ruleFile.name), {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: ruleFile,
            credentials: 'same-origin',
          })
          const payload = await readJsonResponse(response)
          if (!payload.ok) throw new Error(payload.error && payload.error.message ? payload.error.message : '上传失败。')
          setUploadId(payload.value.id)
          setUploadInfo(payload.value)
        } catch (failure) {
          setError(failureText(failure))
        } finally {
          setBusy('')
        }
      }

      const query = async event => {
        event.preventDefault()
        if (!uploadId) { setError('请先上传规则包。'); return }
        let pidValue = null
        if (targetPid.trim() !== '') {
          pidValue = Number(targetPid)
          if (!Number.isInteger(pidValue) || pidValue <= 0) { setError('目标 PID 必须是正整数，或留空自动查找。'); return }
        }
        setBusy('正在按规则读取目标进程内存并进行解析…')
        setError('')
        setReport(null)
        try {
          const response = await fetch('/api/keyParserTest/scan', {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            credentials: 'same-origin',
            body: JSON.stringify({ upload_id: uploadId, target_pid: pidValue }),
          })
          const payload = await readJsonResponse(response)
          if (!payload.ok) throw new Error(payload.error && payload.error.message ? payload.error.message : '解析失败。')
          setReport(payload.value)
        } catch (failure) {
          setError(failureText(failure))
        } finally {
          setBusy('')
        }
      }

      const deleteRule = async () => {
        if (!uploadId) return
        setBusy('正在删除规则包…')
        setError('')
        setReport(null)
        try {
          const response = await fetch('/api/keyParserTest/rule?id=' + encodeURIComponent(uploadId), {
            method: 'DELETE',
            credentials: 'same-origin',
          })
          const payload = await readJsonResponse(response)
          if (!payload.ok) throw new Error(payload.error && payload.error.message ? payload.error.message : '删除失败。')
          setUploadId('')
          setUploadInfo(null)
        } catch (failure) {
          setError(failureText(failure))
        } finally {
          setBusy('')
        }
      }

      const submitForm = event => {
        event.preventDefault()
        if (busy) return
        if (uploadId) {
          query(event)
          return
        }
        uploadRule(event)
      }

      const downloadReport = () => {
        if (!report) return
        const content = JSON.stringify(report, null, 2)
        const blob = new Blob([content], { type: 'application/json;charset=utf-8' })
        const url = URL.createObjectURL(blob)
        const anchor = document.createElement('a')
        anchor.href = url
        anchor.download = 'key-parser-test-report.json'
        document.body.appendChild(anchor)
        anchor.click()
        anchor.remove()
        URL.revokeObjectURL(url)
      }

      return h('div', { className: 'kp-page' },
        h('header', { className: 'kp-head' },
          h('h1', null, '密钥解析测试'),
          h('p', { className: 'kp-sub' },
            '上传现有 static_rules.json 规则包，按规则固定样本 SHA-256 查找已运行的目标进程，宿主机只读解析内存中的密钥材料和位置。不使用 Frida、Hook、注入，也不会启动样本。')),
        h('form', { className: 'kp-card', onSubmit: submitForm },
          h('div', { className: 'kp-form' },
            h('label', { className: 'kp-field' }, '规则包（.json，≤ 1 MiB）',
              h('input', { type: 'file', accept: '.json,application/json', onChange: pick, disabled: Boolean(busy) })),
            h('label', { className: 'kp-field' }, '载荷进程 PID（可选）',
              h('input', {
                className: 'kp-pid', type: 'number', min: 1, value: targetPid,
                placeholder: '留空自动查找',
                onChange: event => setTargetPid(event.target.value), disabled: Boolean(busy),
              })),
            h('button', {
              className: 'kp-button', type: 'button', onClick: uploadRule,
              disabled: Boolean(busy) || !ruleFile,
            }, busy === '正在上传规则包…' ? '上传中…' : '上传规则包'),
            h('button', {
              className: 'kp-button', type: 'button', onClick: query,
              disabled: Boolean(busy) || !uploadId,
            }, busy === '正在按规则读取目标进程内存并进行解析…' ? '查询中…' : '查询密钥')),
          h('p', { className: 'kp-hint' },
            '先启动固定样本再查询。AsyncRAT 的 PID 填载荷进程，不要填 lsass；读取载入进程内存本身也需要页面后端具备相应权限，若提示错误码 5，请确认目标仍在运行且以管理员身份运行 DSH。AsyncRAT 读取同机 lsass.exe 还需要管理员或 SYSTEM 权限，LSA Protection 需允许读取。'
            + '当前验证范围：Havoc 应用层 Key/IV 已用固定样本实测；Havoc TLS KDBM、Sliver、AsyncRAT 真实会话仍待进一步验证。本测试版只输出内存密钥和位置，尚未接入流量解密。')),
        busy && h('p', { className: 'kp-status', role: 'status' }, busy),
        error && h('p', { className: 'kp-error', role: 'alert' }, error),
        uploadInfo && h(RuleInfo, { info: uploadInfo, onDelete: deleteRule, busy }),
        report && h(Report, { report, onDownload: downloadReport }))
    }

    return {
      inject: ['slots'],
      apply(ctx) {
        ctx.effect(() => {
          if (typeof document === 'undefined') return () => {}
          let element = document.getElementById('kp-style')
          const created = !element
          if (!element) {
            element = document.createElement('style')
            element.id = 'kp-style'
            element.textContent = style
            document.head.appendChild(element)
          }
          return () => {
            if (created && element && element.parentNode) element.parentNode.removeChild(element)
          }
        })
        ctx.slots.inject('sidebar.panellist', () => ctx.slots.register({
          name: 'sidebar.panellist', id: 'key-parser-test', order: -7, label: () => '密钥解析测试',
        }, icon))
        ctx.slots.inject('main', () => ctx.slots.register({ name: 'main', key: 'key-parser-test' }, KeyParserPage))
      },
    }
  },
})
