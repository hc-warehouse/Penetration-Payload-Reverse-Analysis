/** 载荷逆向规则页面：只读展示 agent/payload_rules/rules.json。 */
window.__ModuleLoader__.load({
  id: '@auto-reverse/payload-rules',
  factory(require) {
    const React = require('react')
    const h = React.createElement

    const style = `
      .pr-page { height: 100%; min-height: 0; box-sizing: border-box; overflow-y: auto; overflow-x: hidden; max-width: 1180px; margin: 0 auto; padding: 28px 24px 56px; font-family: inherit; color: inherit; }
      .pr-head h1 { margin: 0 0 8px; font-size: 22px; }
      .pr-sub { margin: 0; opacity: .78; line-height: 1.6; font-size: 13px; }
      .pr-note { margin: 16px 0 0; padding: 12px 14px; border: 1px solid rgba(128,128,128,.35); border-radius: 10px; line-height: 1.7; font-size: 13px; opacity: .9; }
      .pr-tabs { display: flex; flex-wrap: wrap; gap: 8px; margin: 18px 0 0; }
      .pr-tab { padding: 7px 16px; border: 1px solid rgba(128,128,128,.4); border-radius: 999px; background: transparent; color: inherit; cursor: pointer; font-size: 13px; }
      .pr-tab.is-active { background: rgba(128,128,128,.18); font-weight: 600; }
      .pr-tool { margin-top: 22px; }
      .pr-tool-head { border-bottom: 1px solid rgba(128,128,128,.3); padding-bottom: 12px; }
      .pr-tool-head h2 { margin: 0; font-size: 19px; }
      .pr-tool-sub { margin: 6px 0 0; font-size: 12px; opacity: .7; }
      .pr-tool-status { margin: 8px 0 0; font-size: 13px; opacity: .85; line-height: 1.6; }
      .pr-group { margin-top: 22px; }
      .pr-group h3 { margin: 0 0 10px; font-size: 15px; }
      .pr-item { border: 1px solid rgba(128,128,128,.3); border-radius: 10px; padding: 14px 16px; margin: 10px 0 0; }
      .pr-item-head { display: flex; align-items: flex-start; gap: 10px; flex-wrap: wrap; }
      .pr-item-title { font-size: 14px; font-weight: 600; flex: 1 1 auto; min-width: 200px; }
      .pr-chip { flex: 0 0 auto; border: 1px solid rgba(128,128,128,.4); border-radius: 999px; padding: 2px 9px; font-size: 11px; line-height: 1.5; background: rgba(128,128,128,.1); }
      .pr-chip-verified { border-color: rgba(46,160,90,.65); background: rgba(46,160,90,.14); }
      .pr-chip-implemented { border-color: rgba(64,128,200,.65); background: rgba(64,128,200,.14); }
      .pr-chip-candidate { border-color: rgba(200,150,40,.7); background: rgba(200,150,40,.14); }
      .pr-chip-source { border-color: rgba(130,100,190,.65); background: rgba(130,100,190,.14); }
      .pr-chip-missing { border-color: rgba(200,90,90,.6); background: rgba(200,90,90,.12); }
      .pr-desc { margin: 10px 0 0; font-size: 13px; line-height: 1.7; opacity: .9; }
      .pr-fields { display: flex; flex-direction: column; gap: 6px; margin: 12px 0 0; }
      .pr-field { display: grid; grid-template-columns: minmax(120px, 170px) 1fr; gap: 6px 12px; font-size: 13px; line-height: 1.65; }
      .pr-field-name { opacity: .65; }
      .pr-field-value { white-space: pre-wrap; overflow-wrap: anywhere; }
      .pr-snippet { margin-top: 12px; }
      .pr-snippet-title { margin-bottom: 6px; font-size: 12px; opacity: .7; }
      .pr-code { margin: 0; padding: 12px; border: 1px solid rgba(128,128,128,.3); border-radius: 8px; background: rgba(128,128,128,.07); overflow: auto; max-height: 420px; font-family: ui-monospace, Consolas, 'Courier New', monospace; font-size: 12px; line-height: 1.55; white-space: pre; }
      .pr-source, .pr-limits { margin: 10px 0 0; font-size: 12px; line-height: 1.6; opacity: .7; }
      .pr-limits { opacity: .78; }
      .pr-status, .pr-error { margin: 18px 0 0; font-size: 13px; }
      .pr-error { padding: 10px 12px; border-radius: 8px; border: 1px solid rgba(200,80,80,.6); background: rgba(200,80,80,.12); white-space: pre-wrap; }
      .pr-button { margin-top: 12px; padding: 6px 14px; border: 1px solid rgba(128,128,128,.45); border-radius: 8px; background: rgba(128,128,128,.12); color: inherit; cursor: pointer; font-size: 13px; }
      @media (max-width: 720px) {
        .pr-page { padding: 20px 14px 40px; }
        .pr-field { grid-template-columns: 1fr; }
        .pr-field-name { margin-top: 4px; }
      }
    `

    if (typeof document !== 'undefined' && !document.getElementById('pr-style')) {
      const element = document.createElement('style')
      element.id = 'pr-style'
      element.textContent = style
      document.head.appendChild(element)
    }

    const icon = () => h('svg', {
      width: 20, height: 20, viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor', strokeWidth: 1.7,
      strokeLinecap: 'round', strokeLinejoin: 'round', 'aria-hidden': true,
    }, h('path', { d: 'M7 3h10l3 3v15H7z' }), h('path', { d: 'M14 3v4h4' }),
      h('path', { d: 'M10 12h7 M10 16h7 M10 8h3' }))

    function RuleItem({ item }) {
      const fields = Array.isArray(item.fields) ? item.fields : []
      const snippet = item.snippet && item.snippet.text ? item.snippet : null
      const tone = String(item.tone || '')
      const chipClass = 'pr-chip' + (tone ? ' pr-chip-' + tone : '')
      return h('article', { className: 'pr-item' },
        h('div', { className: 'pr-item-head' },
          h('div', { className: 'pr-item-title' }, String(item.title || '')),
          h('span', { className: chipClass }, String(item.status || ''))),
        item.description && h('p', { className: 'pr-desc' }, String(item.description)),
        fields.length > 0 && h('div', { className: 'pr-fields' }, ...fields.map((field, index) => h('div', { className: 'pr-field', key: index },
          h('div', { className: 'pr-field-name' }, String(field.name || '')),
          h('div', { className: 'pr-field-value' }, String(field.value || ''))))),
        snippet && h('div', { className: 'pr-snippet' },
          h('div', { className: 'pr-snippet-title' }, String(snippet.title || '规则正文')),
          h('pre', { className: 'pr-code' }, String(snippet.text))),
        item.source && h('p', { className: 'pr-source' }, '来源：' + String(item.source)),
        item.limits && h('p', { className: 'pr-limits' }, '说明：' + String(item.limits)))
    }

    function RulesPage() {
      const [rules, setRules] = React.useState(null)
      const [loading, setLoading] = React.useState(true)
      const [error, setError] = React.useState('')
      const [attempt, setAttempt] = React.useState(0)
      const [activeToolId, setActiveToolId] = React.useState('')

      React.useEffect(() => {
        let cancelled = false
        setLoading(true)
        setError('')
        const load = async () => {
          try {
            const response = await fetch('/api/payloadRules/list', { credentials: 'same-origin' })
            const payload = await response.json()
            if (!payload.ok) throw new Error(payload.error && payload.error.message ? payload.error.message : '读取规则失败。')
            if (!cancelled) setRules(payload.value)
          } catch (failure) {
            if (!cancelled) setError(String(failure && failure.message ? failure.message : failure))
          } finally {
            if (!cancelled) setLoading(false)
          }
        }
        load()
        return () => { cancelled = true }
      }, [attempt])

      const tools = rules && Array.isArray(rules.tools) ? rules.tools : []
      let activeTool = null
      if (activeToolId) activeTool = tools.find(tool => tool.id === activeToolId) || null
      if (!activeTool && tools.length > 0) activeTool = tools[0]

      const header = h('header', { className: 'pr-head' },
        h('h1', null, '渗透载荷逆向解析规则'),
        h('p', { className: 'pr-sub' }, '只展示已整理的规则与依据，不执行识别、提取或解密。'),
        rules && rules.updated && h('p', { className: 'pr-tool-sub' }, '整理时间：' + String(rules.updated)))

      let body = null
      if (loading) {
        body = h('p', { className: 'pr-status' }, '正在读取规则…')
      } else if (error) {
        body = h('div', null,
          h('p', { className: 'pr-error', role: 'alert' }, error),
          h('button', { className: 'pr-button', type: 'button', onClick: () => setAttempt(previous => previous + 1) }, '重新读取'))
      } else if (!rules || tools.length === 0) {
        body = h('p', { className: 'pr-status' }, '规则数据中没有可展示的工具。')
      } else {
        const tabs = h('div', { className: 'pr-tabs', role: 'tablist' },
          ...tools.map(tool => h('button', {
            key: tool.id,
            type: 'button',
            role: 'tab',
            'aria-selected': activeTool && activeTool.id === tool.id,
            className: 'pr-tab' + (activeTool && activeTool.id === tool.id ? ' is-active' : ''),
            onClick: () => setActiveToolId(tool.id),
          }, String(tool.name || tool.id || ''))))

        const groups = Array.isArray(activeTool.groups) ? activeTool.groups : []
        const toolView = h('section', { className: 'pr-tool', key: activeTool.id },
          h('div', { className: 'pr-tool-head' },
            h('h2', null, String(activeTool.name || '')),
            activeTool.subtitle && h('p', { className: 'pr-tool-sub' }, String(activeTool.subtitle)),
            activeTool.status && h('p', { className: 'pr-tool-status' }, String(activeTool.status))),
          ...groups.map(group => h('section', { className: 'pr-group', key: group.id }, [
            h('h3', { key: 'title' }, String(group.title || '')),
            ...(Array.isArray(group.items) ? group.items : []).map(item => h(RuleItem, { key: item.id, item })),
          ])))

        body = h('div', null,
          rules.notice && h('p', { className: 'pr-note' }, String(rules.notice)),
          tabs,
          toolView)
      }

      return h('div', { className: 'pr-page' }, header, body)
    }

    return {
      inject: ['slots'],
      apply(ctx) {
        ctx.slots.inject('sidebar.panellist', () => ctx.slots.register({
          name: 'sidebar.panellist', id: 'payload-rules', order: -8, label: () => '载荷逆向规则',
        }, icon))
        ctx.slots.inject('main', () => ctx.slots.register({ name: 'main', key: 'payload-rules' }, RulesPage))
      },
    }
  },
})
