window.__ModuleLoader__.load({
  id: '@local/sodp-operation',
  factory(require) {
    const React = require('react');
    const h = React.createElement;
    const { useState, useEffect, useCallback } = React;

    const BUNDLE_KEY = '@local/sodp-operation';
    const NS = 'SODP-config';
    const CREDENTIAL_REFS = ['SODP_BASE_URL', 'SODP_API_KEY'];

    const WRITE_MODES = [
      { value: 'readonly', label: '只读研判（写工具不暴露）' },
      { value: 'confirm', label: '允许写操作（写工具仍需逐次确认）' },
    ];
    const DOMAIN_PRESETS = [
      { value: 'core', label: '核心研判（告警 / 事件 / FQL / 情报）' },
      { value: 'full', label: '全部工具' },
    ];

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

    /** 凭据掩码状态 hook：ctx.remote.credentials.describe 永不回传明文。 */
    function useCredentialStatus(ctx) {
      const [status, setStatus] = useState(null);
      const refresh = useCallback(() => {
        try {
          const remote = ctx.remote;
          if (!remote || !remote.credentials || typeof remote.credentials.describe !== 'function') {
            setStatus({ available: false });
            return;
          }
          Promise.resolve(remote.credentials.describe(CREDENTIAL_REFS)).then((descriptions) => {
            const list = Array.isArray(descriptions) ? descriptions : [];
            const find = (ref) => list.find((d) => d && (d.ref === ref || d.name === ref));
            const host = find('SODP_BASE_URL');
            const key = find('SODP_API_KEY');
            const configured = (d) => d?.configured === true || d?.present === true || d?.exists === true;
            setStatus({
              available: true,
              hostConfigured: configured(host),
              keyConfigured: configured(key),
            });
          }).catch(() => setStatus({ available: false }));
        } catch {
          setStatus({ available: false });
        }
      }, [ctx]);
      useEffect(() => { refresh(); }, [refresh]);
      return { status, refresh };
    }

    /** 测试连接 hook：优先 ctx.remote.sodp.testConnection（卡 4.1 remote-service）；不可用返回 null。 */
    function useTestConnection(ctx) {
      const [state, setState] = useState({ running: false, result: null });
      const runner = useCallback(async () => {
        const remoteMethod = ctx.remote?.sodp?.testConnection;
        if (typeof remoteMethod !== 'function') return null; // 降级：按钮隐藏
        setState({ running: true, result: null });
        try {
          const result = await remoteMethod();
          setState({ running: false, result });
          return result;
        } catch (error) {
          setState({ running: false, result: { ok: false, errorHint: error && error.message ? error.message : String(error) } });
          return null;
        }
      }, [ctx]);
      const available = typeof ctx?.remote?.sodp?.testConnection === 'function';
      return { state, runner, available };
    }

    function ConfigFields(props) {
      const { snapshot, mutate } = props;
      const [host, setHost] = useState('');
      const [apiKey, setApiKey] = useState('');
      const [reset, setReset] = useState(false);
      const [enableCreate, setEnableCreate] = useState(false);
      const [writeMode, setWriteMode] = useState('readonly');
      const [toolDomains, setToolDomains] = useState('core');
      const [staged, setStaged] = useState(false);
      const [saving, setSaving] = useState(false);
      const [notice, setNotice] = useState(null);
      const ready = snapshot && snapshot.status === 'ready';
      const { status: credStatus, refresh: refreshCred } = useCredentialStatus(props.ctx);
      const test = useTestConnection(props.ctx);

      useEffect(() => {
        if (staged || !ready) return;
        setHost(typeof snapshot.value?.host === 'string' ? snapshot.value.host : '');
        setEnableCreate(snapshot.value?.enableIncidentCreate === true);
        setReset(snapshot.value?.resetCredentials === true);
        setWriteMode(typeof snapshot.value?.writeMode === 'string' ? snapshot.value.writeMode : 'readonly');
        setToolDomains(typeof snapshot.value?.toolDomains === 'string' ? snapshot.value.toolDomains : 'core');
      }, [ready, snapshot?.revision, staged]);

      if (!ready) return h('p', { style: { color: 'var(--dsw-alias-label-tertiary)', fontSize: 13 } }, '正在加载配置…');

      const disabled = !snapshot.writable || saving;
      const confirmMode = writeMode === 'confirm';

      const save = async () => {
        setSaving(true); setNotice(null);
        try {
          const ops = [];
          const cur = snapshot.value ?? {};
          if (host !== (cur.host ?? '')) ops.push({ op: 'set', path: ['host'], value: host });
          if (apiKey.trim() !== '') ops.push({ op: 'set', path: ['apiKey'], value: apiKey.trim() });
          if (enableCreate !== (cur.enableIncidentCreate === true)) ops.push({ op: 'set', path: ['enableIncidentCreate'], value: enableCreate });
          if (reset !== (cur.resetCredentials === true)) ops.push({ op: 'set', path: ['resetCredentials'], value: reset });
          if (writeMode !== (cur.writeMode ?? 'readonly')) ops.push({ op: 'set', path: ['writeMode'], value: writeMode });
          if (toolDomains !== (cur.toolDomains ?? 'core')) ops.push({ op: 'set', path: ['toolDomains'], value: toolDomains });
          if (ops.length === 0) { setNotice('没有需要保存的修改。'); return; }
          const ok = await mutate(ops, snapshot.revision);
          if (ok === false) { setNotice('保存被拒绝，请重试。'); return; }
          // Host 端同步逻辑会把 apiKey 写入凭据库并清空本字段（settings/document-updated 驱动）
          setApiKey('');
          setStaged(false);
          setNotice(reset ? '已保存：凭据已清除。' : '已保存。API Key 已写入凭据库（配置文件不落明文）。');
          refreshCred();
        } catch (error) {
          setNotice('保存失败：' + (error && error.message ? error.message : String(error)));
        } finally {
          setSaving(false);
        }
      };
      const discard = () => {
        setStaged(false); setNotice(null);
        const cur = snapshot.value ?? {};
        setHost(typeof cur.host === 'string' ? cur.host : '');
        setApiKey('');
        setEnableCreate(cur.enableIncidentCreate === true);
        setReset(cur.resetCredentials === true);
        setWriteMode(typeof cur.writeMode === 'string' ? cur.writeMode : 'readonly');
        setToolDomains(typeof cur.toolDomains === 'string' ? cur.toolDomains : 'core');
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
      const maskBadge = (configured, label) => h('span', {
        style: {
          fontSize: 12, marginLeft: 8,
          color: configured ? 'var(--dsw-alias-state-success-primary, #2ba471)' : 'var(--dsw-alias-label-tertiary)',
        },
      }, credStatus?.available ? (configured ? `已设置（${label}）` : '未设置') : '');

      return h('div', { style: { display: 'flex', flexDirection: 'column', gap: 4, maxWidth: 560 } },
        h('div', null,
          h('label', { style: labelStyle, htmlFor: 'SODP-host' }, '平台域名',
            maskBadge(credStatus?.hostConfigured, '凭据库')),
          h('input', {
            id: 'SODP-host', style: fieldStyle, value: host, disabled,
            placeholder: 'https://console.bigtong.cn',
            onChange: (e) => { setHost(e.target.value); setStaged(true); setNotice(null); },
          }),
          h('p', { style: hintStyle }, 'SODP 平台地址，结尾不带斜杠'),
        ),
        h('div', null,
          h('label', { style: labelStyle, htmlFor: 'SODP-key' }, 'API Key',
            maskBadge(credStatus?.keyConfigured, '掩码')),
          h('input', {
            id: 'SODP-key', type: 'password', style: fieldStyle, value: apiKey, disabled: disabled || saving,
            placeholder: '个人中心获取的 API Key',
            onChange: (e) => { setApiKey(e.target.value); setStaged(true); setNotice(null); },
          }),
          h('p', { style: hintStyle }, '保存后写入凭据库（SODP_API_KEY），配置文件不落明文；留空表示保留已存密钥'),
        ),
        h('div', null,
          h('label', { style: labelStyle, htmlFor: 'SODP-write-mode' }, '写模式（writeMode）'),
          h('select', {
            id: 'SODP-write-mode', style: fieldStyle, value: writeMode, disabled,
            onChange: (e) => { setWriteMode(e.target.value); if (e.target.value !== 'confirm') setEnableCreate(false); setStaged(true); setNotice(null); },
          },
            WRITE_MODES.map((m) => h('option', { key: m.value, value: m.value }, m.label)),
          ),
          h('p', { style: hintStyle }, confirmMode
            ? 'confirm：写工具（改等级/状态/叙事等）会暴露，调用前仍需你逐次确认'
            : 'readonly：只读研判，所有写工具不暴露（默认）'),
        ),
        h('div', null,
          h('label', { style: labelStyle, htmlFor: 'SODP-tool-domains' }, '工具域（toolDomains）'),
          h('select', {
            id: 'SODP-tool-domains', style: { ...fieldStyle, marginBottom: 6 }, value: DOMAIN_PRESETS.some((p) => p.value === toolDomains) ? toolDomains : 'custom', disabled,
            onChange: (e) => {
              const v = e.target.value;
              if (v !== 'custom') { setToolDomains(v); setStaged(true); setNotice(null); }
            },
          },
            DOMAIN_PRESETS.map((p) => h('option', { key: p.value, value: p.value }, p.label)),
            h('option', { value: 'custom', disabled: true }, '自定义…'),
          ),
          h('input', {
            style: fieldStyle, value: toolDomains, disabled,
            placeholder: '或自定义逗号分隔域：core,asset_log,ids_rule,bi_report_ops',
            onChange: (e) => { setToolDomains(e.target.value); setStaged(true); setNotice(null); },
          }),
          h('p', { style: hintStyle }, 'core=研判核心；full=全部；也可组合域（逗号分隔）。策略变更即时生效，无需重启'),
        ),
        h('div', { style: { ...rowStyle, opacity: confirmMode ? 1 : 0.45 } },
          h('input', {
            id: 'SODP-enable-create', type: 'checkbox', checked: enableCreate, disabled: disabled || !confirmMode,
            onChange: (e) => { setEnableCreate(e.target.checked); setStaged(true); setNotice(null); },
          }),
          h('label', { htmlFor: 'SODP-enable-create', style: { fontSize: 13, color: 'var(--dsw-alias-label-primary)' } },
            '开启「创建事件」工具（sodp_incident_create，仅 writeMode=confirm 时可用；变更后 MCP 连接自动刷新）'),
        ),
        h('div', { style: rowStyle },
          h('input', {
            id: 'SODP-reset', type: 'checkbox', checked: reset, disabled,
            onChange: (e) => { setReset(e.target.checked); setStaged(true); setNotice(null); },
          }),
          h('label', { htmlFor: 'SODP-reset', style: { fontSize: 13, color: 'var(--dsw-alias-label-primary)' } }, '清除凭据库中已存的域名与 API Key'),
        ),
        h('div', { style: { display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' } },
          h('button', { style: buttonStyle, disabled: disabled || !staged, onClick: save }, saving ? '保存中…' : '保存'),
          h('button', {
            style: { ...buttonStyle, background: 'transparent', border: '0.5px solid var(--dsw-alias-border-l2)', color: 'var(--dsw-alias-label-primary)' },
            disabled: disabled || !staged, onClick: discard,
          }, '放弃修改'),
          test.available ? h('button', {
            style: { ...buttonStyle, background: 'transparent', border: '0.5px solid var(--dsw-alias-border-l2)', color: 'var(--dsw-alias-label-primary)', marginRight: 0 },
            disabled: test.state.running, onClick: () => { void test.runner(); },
          }, test.state.running ? '测试中…' : '测试连接') : null,
          notice ? h('span', { style: { fontSize: 12, color: 'var(--dsw-alias-label-tertiary)' } }, notice) : null,
        ),
        test.state.result ? h('div', { style: { fontSize: 12, marginTop: 8, color: test.state.result.ok ? 'var(--dsw-alias-state-success-primary, #2ba471)' : 'var(--dsw-alias-state-error-primary, #d54941)' } },
          test.state.result.ok
            ? `连接正常：远端 ${test.state.result.remoteToolCount ?? '?'} 个工具，当前策略暴露 ${test.state.result.exposedToolCount ?? '?'} 个（${test.state.result.latencyMs}ms）`
            : `连接失败：${test.state.result.errorHint ?? '未知错误'}`,
        ) : null,
      );
    }

    // Bundle page: the page passes only { view:'page' }; we read the config form ourselves.
    function BundleConfig(props) {
      const config = props.config;
      const snapshot = config.useSnapshot();
      if (props.view === 'summary') return h('span', null, '在此配置 SODP 平台域名与 API Key、写模式与工具域策略。');
      return h(ConfigFields, { snapshot, mutate: config.mutate, ctx: props.ctx ?? config.ctx });
    }

    return {
      // remote：ctx.remote.credentials（掩码状态）与 ctx.remote.sodp（测试连接，卡 4.1）；
      // 无 remote 能力时相关控件自动降级（掩码不显示、按钮隐藏）。
      inject: ['slots', 'configForms', 'remote'],
      apply(ctx) {
        const config = makeFormController(ctx);
        config.ctx = ctx;
        ctx.effect(() => () => { /* form subscription lives with the page */ }, 'sodp-operation: form subscription');
        ctx.slots.inject('plugins.bundle.config', () => ctx.slots.register({
          name: 'plugins.bundle.config', key: BUNDLE_KEY, inject: () => ({ config, ctx }),
        }, (slotProps) => BundleConfig({ ...slotProps, ctx })));
        // 卡 4.2：插件管理页行级配置槽位与 bundle.config 共用同一 ConfigFields。
        ctx.slots.inject('plugins.row.config', () => ctx.slots.register({
          name: 'plugins.row.config', key: BUNDLE_KEY, inject: () => ({ config, ctx }),
        }, (slotProps) => BundleConfig({ ...slotProps, ctx })));
      },
    };
  },
});
