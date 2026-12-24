/** TLS 会话密钥定位页面：上传 exe，宿主机运行，展示密钥位置报告。 */
window.__ModuleLoader__.load({
  id: '@auto-reverse/tls-key',
  factory(require) {
    const React = require('react')
    const h = React.createElement

    const style = `
      .tk-page { max-width: 1080px; margin: 0 auto; padding: 28px 24px 48px; font-family: inherit; color: inherit; }
      .tk-head h1 { margin: 0 0 8px; font-size: 22px; }
      .tk-sub { margin: 0 0 20px; opacity: .78; line-height: 1.6; font-size: 13px; }
      .tk-form { display: flex; flex-wrap: wrap; gap: 14px; align-items: flex-end; padding: 16px; border: 1px solid rgba(128,128,128,.35); border-radius: 10px; }
      .tk-field { display: flex; flex-direction: column; gap: 6px; font-size: 13px; }
      .tk-field input[type=file] { max-width: 360px; }
      .tk-seconds { width: 90px; padding: 5px 8px; border: 1px solid rgba(128,128,128,.45); border-radius: 6px; background: transparent; color: inherit; }
      .tk-button { padding: 8px 18px; border-radius: 8px; border: 1px solid rgba(128,128,128,.45); background: rgba(128,128,128,.12); color: inherit; cursor: pointer; font-size: 13px; }
      .tk-button:disabled { opacity: .5; cursor: default; }
      .tk-status { margin: 14px 0 0; font-size: 13px; opacity: .85; }
      .tk-error { margin: 14px 0 0; padding: 10px 12px; border-radius: 8px; border: 1px solid rgba(200,80,80,.6); background: rgba(200,80,80,.12); color: inherit; font-size: 13px; white-space: pre-wrap; }
      .tk-report { margin-top: 22px; border-top: 1px solid rgba(128,128,128,.3); padding-top: 18px; }
      .tk-key-item { margin: 10px 0; }
      .tk-key-row { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
      .tk-key-address { font-family: ui-monospace, Consolas, 'Courier New', monospace; font-size: 14px; word-break: break-all; }
      .tk-key-label { font-family: ui-monospace, Consolas, 'Courier New', monospace; font-size: 12px; opacity: .8; word-break: break-all; }
      .tk-meta { display: flex; flex-wrap: wrap; gap: 6px 16px; margin: 0 0 10px; font-size: 12px; opacity: .88; }
      .tk-verify { padding: 3px 10px; border-radius: 6px; border: 1px solid rgba(128,128,128,.45); background: transparent; color: inherit; cursor: pointer; font-size: 12px; }
      .tk-verify:disabled { opacity: .5; cursor: default; }
      .tk-verify-detail { margin-top: 4px; font-size: 12px; opacity: .85; line-height: 1.6; word-break: break-all; white-space: pre-wrap; }
      .tk-muted { opacity: .75; font-size: 13px; }
    `
    if (typeof document !== 'undefined' && !document.getElementById('tk-style')) {
      const element = document.createElement('style')
      element.id = 'tk-style'
      element.textContent = style
      document.head.appendChild(element)
    }

    const icon = () => h('svg', {
      width: 20, height: 20, viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor', strokeWidth: 1.7,
      strokeLinecap: 'round', strokeLinejoin: 'round', 'aria-hidden': true,
    }, h('path', { d: 'M12 3 4 6v6c0 5 3.4 8.3 8 9 4.6-.7 8-4 8-9V6z' }), h('path', { d: 'M9 12h6 M12 9v6' }))

    function Report({ result }) {
      const [checks, setChecks] = React.useState({})
      const keys = Array.isArray(result.keys) ? result.keys : []
      const ports = Array.isArray(result.c2_ports) ? result.c2_ports : []
      const urls = Array.isArray(result.c2_urls) ? result.c2_urls : []
      let engineText = 'Windows Schannel'
      if (result.engine === 'go_tls') engineText = 'Sliver / Go TLS'
      const meta = [h('span', { className: 'tk-meta-item', key: 'engine' }, '引擎：' + engineText)]
      if (ports.length > 0) meta.push(h('span', { className: 'tk-meta-item', key: 'ports' }, 'C2 端口：' + ports.join('、')))
      if (urls.length > 0) meta.push(h('span', { className: 'tk-meta-item', key: 'urls' }, 'C2 地址：' + urls.join('，')))
      const metaRow = h('div', { className: 'tk-meta' }, ...meta)
      if (keys.length === 0) {
        return h('section', { className: 'tk-report' }, metaRow, h('p', { className: 'tk-muted' }, '未获取到 TLS 会话密钥地址。'))
      }
      const verify = async index => {
        setChecks(previous => ({ ...previous, [index]: { loading: true } }))
        try {
          const response = await fetch('/api/tlsKeyHunter/verify', {
            method: 'POST', headers: { 'content-type': 'application/json' }, credentials: 'same-origin',
            body: JSON.stringify({ run_id: result.run_id, key_index: index }),
          })
          const payload = await response.json()
          if (!payload.ok) throw new Error(payload.error && payload.error.message ? payload.error.message : '验证失败。')
          setChecks(previous => ({ ...previous, [index]: payload.value }))
        } catch (failure) {
          setChecks(previous => ({ ...previous, [index]: { status: 'error', message: String(failure && failure.message ? failure.message : failure) } }))
        }
      }
      return h('section', { className: 'tk-report' },
        metaRow,
        h('p', { className: 'tk-muted' }, '点击“验证”会用本次运行保存的 TLS 记录复核解密。地址已在样本退出后失效，验证使用运行时从该地址读出的密钥材料。'),
        h('div', null, ...keys.map((key, index) => {
          const state = checks[index + 1]
          const loading = Boolean(state && state.loading)
          let detail = ''
          if (state && !loading) {
            if (state.status === 'passed') {
              detail = String(state.message || '验证通过。')
              if (state.plaintext_preview) detail += ' 解密片段：' + state.plaintext_preview
            } else {
              detail = String(state.message || '验证失败。')
            }
          }
          let labelText = ''
          if (key.label) {
            labelText = String(key.label)
            if (key.client_random_hex) labelText += ' · ' + String(key.client_random_hex).slice(0, 8) + '…'
          }
          let labelNode = null
          if (labelText) {
            labelNode = h('span', { className: 'tk-key-label', title: key.client_random_hex || '' }, labelText)
          }
          return h('div', { key: index, className: 'tk-key-item' },
            h('div', { className: 'tk-key-row' },
              h('span', { className: 'tk-key-address' }, String(key.address || '')),
              labelNode,
              h('button', { className: 'tk-verify', type: 'button', disabled: loading, onClick: () => verify(index + 1) }, loading ? '验证中…' : '验证')),
            detail && h('div', { className: 'tk-verify-detail' }, detail))
        })))
    }

    function TlsKeyPage() {
      const [file, setFile] = React.useState(null)
      const [seconds, setSeconds] = React.useState('30')
      const [busy, setBusy] = React.useState('')
      const [error, setError] = React.useState('')
      const [result, setResult] = React.useState(null)

      const pick = event => {
        const next = event.target.files && event.target.files[0] ? event.target.files[0] : null
        setFile(next)
        setError('')
        setResult(null)
      }

      const start = async event => {
        event.preventDefault()
        if (!file) { setError('请选择 .exe 文件。'); return }
        const value = Number(seconds)
        if (!Number.isFinite(value) || value <= 0 || value > 60) { setError('观察秒数必须在 1 到 60 之间。'); return }
        let uploadId = null
        setBusy('正在上传样本…')
        setError('')
        setResult(null)
        try {
          const uploaded = await fetch('/api/tlsKeyHunter/upload?name=' + encodeURIComponent(file.name), {
            method: 'POST', headers: { 'content-type': 'application/octet-stream' }, body: file, credentials: 'same-origin',
          })
          const uploadValue = await uploaded.json()
          if (!uploadValue.ok) throw new Error(uploadValue.error && uploadValue.error.message ? uploadValue.error.message : '上传失败。')
          uploadId = uploadValue.value.id
          setBusy('正在启动样本并采集 TLS 密钥地址（观察 ' + value + ' 秒）…')
          const response = await fetch('/api/tlsKeyHunter/run', {
            method: 'POST', headers: { 'content-type': 'application/json' }, credentials: 'same-origin',
            body: JSON.stringify({ upload_id: uploadId, seconds: value }),
          })
          const valueJson = await response.json()
          if (!valueJson.ok) throw new Error(valueJson.error && valueJson.error.message ? valueJson.error.message : '分析失败。')
          setResult(valueJson.value.result)
          if (valueJson.value.result.status !== 'succeeded' && valueJson.value.result.error) setError(valueJson.value.result.error)
        } catch (failure) {
          setError(String(failure && failure.message ? failure.message : failure))
          if (uploadId) {
            try { await fetch('/api/tlsKeyHunter/upload?id=' + encodeURIComponent(uploadId), { method: 'DELETE', credentials: 'same-origin' }) } catch (ignored) {}
          }
        } finally {
          setBusy('')
        }
      }

      return h('div', { className: 'tk-page' },
        h('header', { className: 'tk-head' },
          h('h1', null, 'TLS 会话密钥定位'),
          h('p', { className: 'tk-sub' }, '上传 64 位 Windows PE EXE，自动识别 Havoc（Schannel/BCrypt）或 Sliver（Go crypto/tls）载荷，在 Win11 宿主机上由 Frida 启动样本，报告 TLS 会话密钥地址与 C2 端口；分析后可点击每个地址的“验证”，用本次捕获的 TLS 记录复核解密。')),
        h('form', { className: 'tk-form', onSubmit: start },
          h('label', { className: 'tk-field' }, '样本文件（.exe）',
            h('input', { type: 'file', accept: '.exe', onChange: pick, disabled: Boolean(busy) })),
          h('label', { className: 'tk-field' }, '观察秒数',
            h('input', { className: 'tk-seconds', type: 'number', min: 1, max: 60, value: seconds, onChange: event => setSeconds(event.target.value), disabled: Boolean(busy) })),
          h('button', { className: 'tk-button', type: 'submit', disabled: Boolean(busy) || !file }, busy || '开始分析')),
        busy && h('p', { className: 'tk-status' }, busy),
        error && h('p', { className: 'tk-error', role: 'alert' }, error),
        result && h(Report, { key: result.run_id, result }),
      )
    }

    return {
      inject: ['slots'],
      apply(ctx) {
        ctx.slots.inject('sidebar.panellist', () => ctx.slots.register({
          name: 'sidebar.panellist', id: 'tls-key-hunter', order: -9, label: () => 'TLS 密钥定位',
        }, icon))
        ctx.slots.inject('main', () => ctx.slots.register({ name: 'main', key: 'tls-key-hunter' }, TlsKeyPage))
      },
    }
  },
})
