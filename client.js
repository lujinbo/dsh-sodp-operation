window.__ModuleLoader__.load({
  id: '@local/sodp-operation',
  factory(require) {
    const React = require('react');
    const h = React.createElement;
    const { useState, useEffect } = React;

    const BUNDLE_KEY = '@local/sodp-operation';
    const NS = 'SODP-config';

    // Host-backed configuration form of this bundle's entry (volatile fields only).
    function makeFormController(ctx) {
      const form = ctx.configForms.get(NS);
      const state = { current: form.getSnapshot() };
      const listeners = new Set();
      const publish = () => { state.current = form.getSnapshot(); listeners.forEach((l) => l()); };
      form.subscribe(publish);
      return {
        useSnapshot() {
          const [, force] = useState(0);
          useEffect(() => { const l = () => force((n) => n + 1); listeners.add(l); return () => listeners.delete(l); }, []);
          return state.current;
        },
        mutate: (ops, revision) => form.mutate(ops, revision),
      };
    }

    function ConfigFields(props) {
      const { snapshot, mutate } = props;
      const [host, setHost] = useState('');
      const [apiKey, setApiKey] = useState('');
      const [reset, setReset] = useState(false);
      const [enableCreate, setEnableCreate] = useState(false);
      const [staged, setStaged] = useState(false);
      const [saving, setSaving] = useState(false);
      const [notice, setNotice] = useState(null);
      const ready = snapshot && snapshot.status === 'ready';

      useEffect(() => {
        if (staged || !ready) return;
        setHost(typeof snapshot.value?.host === 'string' ? snapshot.value.host : '');
        setEnableCreate(snapshot.value?.enableIncidentCreate === true);
        setReset(snapshot.value?.resetCredentials === true);
      }, [ready, snapshot?.revision, staged]);

      if (!ready) return h('p', { style: { color: 'var(--dsw-alias-label-tertiary)', fontSize: 13 } }, '正在加载配置…');

      const disabled = !snapshot.writable || saving;

      const save = async () => {
        setSaving(true); setNotice(null);
        try {
          const ops = [];
          if (host !== (snapshot.value?.host ?? '')) ops.push({ op: 'set', path: ['host'], value: host });
          if (apiKey.trim() !== '') ops.push({ op: 'set', path: ['apiKey'], value: apiKey.trim() });
          if (enableCreate !== (snapshot.value?.enableIncidentCreate === true)) ops.push({ op: 'set', path: ['enableIncidentCreate'], value: enableCreate });
          if (reset !== (snapshot.value?.resetCredentials === true)) ops.push({ op: 'set', path: ['resetCredentials'], value: reset });
          if (ops.length === 0) { setNotice('没有需要保存的修改。'); return; }
          const ok = await mutate(ops, snapshot.revision);
          if (ok === false) { setNotice('保存被拒绝，请重试。'); return; }
          // Host 端同步逻辑会把 apiKey 写入凭据库并清空本字段（settings/document-updated 驱动）
          setApiKey('');
          setStaged(false);
          setNotice(reset ? '已保存：凭据已清除。' : '已保存。API Key 已写入凭据库（配置文件不落明文）。');
        } catch (error) {
          setNotice('保存失败：' + (error && error.message ? error.message : String(error)));
        } finally {
          setSaving(false);
        }
      };
      const discard = () => {
        setStaged(false); setNotice(null);
        setHost(typeof snapshot.value?.host === 'string' ? snapshot.value.host : '');
        setApiKey('');
        setEnableCreate(snapshot.value?.enableIncidentCreate === true);
        setReset(snapshot.value?.resetCredentials === true);
      };

      const fieldStyle = {
        width: '100%', boxSizing: 'border-box', padding: '8px 10px', fontSize: 13,
        borderRadius: 6, border: '0.5px solid var(--dsw-alias-border-l2)',
        background: 'transparent', color: 'var(--dsw-alias-label-primary)',
      };
      const labelStyle = { display: 'block', fontSize: 13, fontWeight: 600, marginBottom: 4, color: 'var(--dsw-alias-label-primary)' };
      const hintStyle = { fontSize: 12, color: 'var(--dsw-alias-label-tertiary)', margin: '2px 0 14px' };
      const buttonStyle = {
        padding: '6px 18px', fontSize: 13, borderRadius: 6, border: 'none', cursor: disabled || !staged ? 'default' : 'pointer',
        background: disabled || !staged ? 'var(--dsw-alias-border-l2)' : 'var(--dsw-alias-state-business-primary)',
        color: disabled || !staged ? 'var(--dsw-alias-label-tertiary)' : 'var(--dsw-alias-label-primary)',
        marginRight: 8,
      };
      const rowStyle = { display: 'flex', alignItems: 'center', gap: 8, marginBottom: 14 };

      return h('div', { style: { display: 'flex', flexDirection: 'column', gap: 4, maxWidth: 560 } },
        h('div', null,
          h('label', { style: labelStyle, htmlFor: 'SODP-host' }, '平台域名'),
          h('input', {
            id: 'SODP-host', style: fieldStyle, value: host, disabled,
            placeholder: 'https://console.bigtong.cn',
            onChange: (e) => { setHost(e.target.value); setStaged(true); setNotice(null); },
          }),
          h('p', { style: hintStyle }, 'SODP 平台地址，结尾不带斜杠'),
        ),
        h('div', null,
          h('label', { style: labelStyle, htmlFor: 'SODP-key' }, 'API Key'),
          h('input', {
            id: 'SODP-key', type: 'password', style: fieldStyle, value: apiKey, disabled: disabled || saving,
            placeholder: '个人中心获取的 API Key',
            onChange: (e) => { setApiKey(e.target.value); setStaged(true); setNotice(null); },
          }),
          h('p', { style: hintStyle }, '保存后写入凭据库（SODP_API_KEY），配置文件不落明文；留空表示保留已存密钥'),
        ),
        h('div', { style: rowStyle },
          h('input', {
            id: 'SODP-enable-create', type: 'checkbox', checked: enableCreate, disabled,
            onChange: (e) => { setEnableCreate(e.target.checked); setStaged(true); setNotice(null); },
          }),
          h('label', { htmlFor: 'SODP-enable-create', style: { fontSize: 13, color: 'var(--dsw-alias-label-primary)' } },
            '开启「创建事件」工具（sodp_incident_create，默认关闭；变更后 MCP 连接自动刷新）'),
        ),
        h('div', { style: rowStyle },
          h('input', {
            id: 'SODP-reset', type: 'checkbox', checked: reset, disabled,
            onChange: (e) => { setReset(e.target.checked); setStaged(true); setNotice(null); },
          }),
          h('label', { htmlFor: 'SODP-reset', style: { fontSize: 13, color: 'var(--dsw-alias-label-primary)' } }, '清除凭据库中已存的域名与 API Key'),
        ),
        h('div', { style: { display: 'flex', alignItems: 'center', gap: 8 } },
          h('button', { style: buttonStyle, disabled: disabled || !staged, onClick: save }, saving ? '保存中…' : '保存'),
          h('button', {
            style: { ...buttonStyle, marginRight: 0, background: 'transparent', border: '0.5px solid var(--dsw-alias-border-l2)', color: 'var(--dsw-alias-label-primary)' },
            disabled: disabled || !staged, onClick: discard,
          }, '放弃修改'),
          notice ? h('span', { style: { fontSize: 12, color: 'var(--dsw-alias-label-tertiary)' } }, notice) : null,
        ),
      );
    }

    // Bundle page: the page passes only { view:'page' }; we read the config form ourselves.
    function BundleConfig(props) {
      const config = props.config;
      const snapshot = config.useSnapshot();
      if (props.view === 'summary') return h('span', null, '在此配置 SODP 平台域名与 API Key。');
      return h(ConfigFields, { snapshot, mutate: config.mutate });
    }

    return {
      inject: ['slots', 'configForms'],
      apply(ctx) {
        const config = makeFormController(ctx);
        ctx.effect(() => () => { /* form subscription lives with the page */ }, 'sodp-operation: form subscription');
        ctx.slots.inject('plugins.bundle.config', () => ctx.slots.register({
          name: 'plugins.bundle.config', key: BUNDLE_KEY, inject: () => ({ config }),
        }, BundleConfig));
      },
    };
  },
});
