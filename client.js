window.__ModuleLoader__.load({
  id: '@local/sodp-operation',
  factory(require) {
    const React = require('react');
    const h = React.createElement;
    const { useState, useEffect, useCallback, useMemo, useRef } = React;

    const BUNDLE_KEY = '@local/sodp-operation';
    const NS = 'SODP-config';
    const CREDENTIAL_REFS = ['SODP_BASE_URL', 'SODP_API_KEY'];
    // 卡 U0.2：全局控制台面板 id（sidebar.panellist 与 main keyed 槽共用同一 id 寻址）。
    const CONSOLE_ID = 'sodp-console';

    // ===== 通用控制台样式变量（复刻 docs/ui-mockup.html，映射到 DSH 别名变量） =====
    const T = {
      accent: 'var(--dsw-alias-state-business-primary, #4da3ff)',
      accentSoft: 'var(--dsw-alias-state-business-tertiary, rgba(77,163,255,0.13))',
      ok: 'var(--dsw-alias-state-success-primary, #3ecf8e)',
      crit: 'var(--dsw-alias-state-error-primary, #ff5d5d)',
      high: 'var(--dsw-alias-state-warning-primary, #ff9a3d)',
      med: '#ffd24d',
      low: '#59b3d9',
      purple: '#a78bfa',
      ink1: 'var(--dsw-alias-label-primary)',
      ink2: 'var(--dsw-alias-label-secondary)',
      ink3: 'var(--dsw-alias-label-tertiary)',
      border: 'var(--dsw-alias-border-l2)',
      borderSubtle: 'var(--dsw-alias-border-l3, rgba(128,140,160,0.25))',
      card: 'var(--dsw-alias-bg-card, var(--dsw-alias-bg-base, #141924))',
      cardAlt: 'var(--dsw-alias-bg-card-alt, rgba(128,140,160,0.10))',
      hover: 'var(--dsw-alias-interactive-bg-hover, rgba(128,140,160,0.14))',
      elevated: 'var(--dsw-alias-bg-floating, var(--dsw-alias-bg-card, var(--dsw-alias-bg-base, #1a2231)))',
      soft: {
        crit: 'rgba(255,93,93,0.12)',
        high: 'rgba(255,154,61,0.12)',
        med: 'rgba(255,210,77,0.12)',
        low: 'rgba(89,179,217,0.12)',
        ok: 'rgba(62,207,142,0.12)',
        info: 'rgba(77,163,255,0.13)',
      },
    };

    // 威胁等级元数据（1=严重 2=高危 3=中危 4=低危，与 sodp_alarm_search 对齐）。
    const SEV_META = {
      1: { key: 'crit', label: '严重', color: T.crit, soft: T.soft.crit },
      2: { key: 'high', label: '高危', color: T.high, soft: T.soft.high },
      3: { key: 'med', label: '中危', color: T.med, soft: T.soft.med },
      4: { key: 'low', label: '低危', color: T.low, soft: T.soft.low },
    };
    const SEV_BY_KEY = { crit: SEV_META[1], high: SEV_META[2], med: SEV_META[3], low: SEV_META[4] };
    const TAG_TONES = {
      crit: { color: T.crit, soft: T.soft.crit, border: 'rgba(255,93,93,0.32)' },
      high: { color: T.high, soft: T.soft.high, border: 'rgba(255,154,61,0.32)' },
      med: { color: T.med, soft: T.soft.med, border: 'rgba(255,210,77,0.32)' },
      low: { color: T.low, soft: T.soft.low, border: 'rgba(89,179,217,0.32)' },
      ok: { color: T.ok, soft: T.soft.ok, border: 'rgba(62,207,142,0.32)' },
      info: { color: T.accent, soft: T.soft.info, border: 'var(--dsw-alias-state-business-border, rgba(77,163,255,0.42))' },
      dim: { color: T.ink2, soft: T.cardAlt, border: T.border },
    };

    // ======================================================================
    // 卡 U2.1：MOCK 数据区（§4.2 铁律：mock 集中于此，接真实数据后整体删除）。
    // 结构对齐 docs/ui-mockup.html 的 *_DATA 与 sodp_* 工具真实返回 schema。
    // ======================================================================

    // 7 天堆叠趋势（近 7 天告警等级聚合 + AI 研判场次），柱：四等级，线：AI 研判量。

    // 研判定性分布（环形）：真实威胁 / 已拦截观测级 / 误报。



    // 待研判聚合告警队列（对齐 sodp_alarm_search 前端聚合结构）。

    // 分析历史档案（本地单源：history-store）。

    // 纳管设备列表（对齐 sodp_device_list 结构；U2.2 接真实数据后删除）。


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

    /** 凭据掩码状态 hook：ctx.remote.credentials.describe 永不回传明文。
     *  依赖注入清单里的 'remote.credentials'（dsh-api-remotes 挂载的命名空间，按点路径声明）；
     *  RPC 返回包装 { ok:true, value } | { ok:false, error }，此处做容忍解包。 */
    function useCredentialStatus(ctx) {
      const [status, setStatus] = useState(null);
      const refresh = useCallback(() => {
        try {
          const remote = ctx.remote;
          if (!remote || !remote.credentials || typeof remote.credentials.describe !== 'function') {
            setStatus({ available: false });
            return;
          }
          Promise.resolve(remote.credentials.describe(CREDENTIAL_REFS)).then((wrapped) => {
            const unwrapped = unwrapRpc(wrapped, null);
            const list = Array.isArray(unwrapped) ? unwrapped : (Array.isArray(wrapped) ? wrapped : []);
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

    /** 测试连接 hook：经网关 RPC sodp/testConnection（宿主 remote-service 注册，卡 U1.1）。
     *  不走 ctx.remote.sodp：自挂载命名空间无法声明进同插件 inject（cordis 必需注入未满足会阻止激活→死锁），
     *  与 callSodp/appendHistory 一样直连 conn.rpc.call。 */
    function useTestConnection(ctx) {
      const [state, setState] = useState({ running: false, result: null });
      const available = (() => {
        try { return typeof ctx?.connection?.rpc?.call === 'function'; } catch { return false; }
      })();
      const runner = useCallback(async () => {
        let conn;
        try { conn = ctx?.connection; } catch { conn = undefined; }
        if (!conn || typeof conn.rpc?.call !== 'function') return null; // 降级：按钮隐藏
        setState({ running: true, result: null });
        try {
          // RPC 返回包装 { ok:true, value } | { ok:false, error }（U1.1 契约）；unwrap 兼容裸对象。
          const wrapped = await conn.rpc.call('/api', 'sodp/testConnection', { args: { hostOverride: null } }, AbortSignal.timeout(15000));
          const result = unwrapRpc(wrapped, { ok: false, errorHint: '远端返回为空' });
          setState({ running: false, result });
          return result;
        } catch (error) {
          setState({ running: false, result: { ok: false, errorHint: error && error.message ? error.message : String(error) } });
          return null;
        }
      }, [ctx]);
      return { state, runner, available };
    }

    /** 解包 RPC 包装（{ok,value}|{ok,error}）；裸对象原样返回（向后兼容）。 */
    function unwrapRpc(wrapped, fallback) {
      if (wrapped === undefined || wrapped === null) return fallback;
      if (typeof wrapped !== 'object' || !('ok' in wrapped)) return wrapped;
      if (wrapped.ok === true) return wrapped.value !== undefined ? wrapped.value : wrapped;
      return { ok: false, errorHint: wrapped.error?.message ?? (typeof wrapped.error === 'string' ? wrapped.error : '远端调用失败') };
    }

    /** 安全读取 ctx 上的服务 face；未注入时代理 get 会抛，统一捕获为 undefined。 */
    function getFace(ctx, name) {
      try {
        const face = ctx?.[name];
        return face ?? undefined;
      } catch {
        return undefined;
      }
    }

    /**
     * 本地研判历史归档（U1.2 RPC）：成功返回 { ok:true, data:完整记录 }。
     * 失败返回 { ok:false, errorHint }；调用方自行 toast，不阻断 UI 流程。
     */
    async function appendHistory(ctx, record) {
      const conn = getFace(ctx, 'connection');
      if (!conn || typeof conn.rpc?.call !== 'function') return { ok: false, errorHint: 'connection 不可用' };
      try {
        const raw = await conn.rpc.call('/api', 'sodp/historyAppend', { args: { record } }, AbortSignal.timeout(10000));
        if (raw && typeof raw === 'object' && raw.ok === false) return { ok: false, errorHint: raw.error?.message ?? '网关调用失败' };
        const v = raw?.value;
        if (v && typeof v === 'object' && v.ok === false) return { ok: false, errorHint: v.errorHint ?? '归档失败' };
        return { ok: true, data: v?.data !== undefined ? v.data : v };
      } catch (error) { return { ok: false, errorHint: error instanceof Error ? error.message : String(error) } }
    }

    /** 查询本地研判历史（读取即 prune，7 天窗口）：成功返回 { ok:true, data:records[] }。 */
    async function listHistory(ctx, filters) {
      const conn = getFace(ctx, 'connection');
      if (!conn || typeof conn.rpc?.call !== 'function') return { ok: false, errorHint: 'connection 不可用' };
      try {
        const raw = await conn.rpc.call('/api', 'sodp/historyList', { args: { filters: filters ?? {} } }, AbortSignal.timeout(15000));
        if (raw && typeof raw === 'object' && raw.ok === false) return { ok: false, errorHint: raw.error?.message ?? '网关调用失败' };
        const v = raw?.value;
        if (v && typeof v === 'object' && v.ok === false) return { ok: false, errorHint: v.errorHint ?? '读取失败' };
        return { ok: true, data: Array.isArray(v?.data) ? v.data : [], errorHint: undefined };
      } catch (error) { return { ok: false, errorHint: error instanceof Error ? error.message : String(error) } }
    }

    /** 按 id 局部更新历史记录（卡 U3.4：对话溯源回写 sessionId）：返回 { ok, data?, errorHint? }。 */
    async function updateHistory(ctx, id, patch) {
      const conn = getFace(ctx, 'connection');
      if (!conn || typeof conn.rpc?.call !== 'function') return { ok: false, errorHint: 'connection 不可用' };
      try {
        const raw = await conn.rpc.call('/api', 'sodp/historyUpdate', { args: { id, patch } }, AbortSignal.timeout(10000));
        if (raw && typeof raw === 'object' && raw.ok === false) return { ok: false, errorHint: raw.error?.message ?? '网关调用失败' };
        const v = raw?.value;
        if (v && typeof v === 'object' && v.ok === false) return { ok: false, errorHint: v.errorHint ?? '更新失败' };
        return { ok: true, data: v?.data !== undefined ? v.data : v };
      } catch (error) { return { ok: false, errorHint: error instanceof Error ? error.message : String(error) } }
    }

    /**
     * 卡 U3.4：读取会话工作区 face（「对话溯源」/「跳转原会话」依赖）。
     * cordis 代理直读未 inject 的 face 会抛 "cannot get property ... without inject"（getFace 捕获后恒 undefined），
     * 这是 U2.3 接线后仍不可用的根因。官方逃生舱是 ctx.get(name)——reflect 服务的 mixin 访问器，
     * 无需 inject 声明、face 未提供时返回 undefined（root 共享 store，跨 fiber 可见），
     * 与 §0.2「扩展点不可用仅隐藏入口、绝不阻断 apply()」的降级铁律一致（硬 inject 在缺包运行时
     * 会让整个插件 INACTIVE，故不采用 §5.1 原结论的硬注入方案）。
     * @returns {object|null} UiWorkspaceService 实例（含 startSession/openSession/mainReference）；不可用时 null
     */
    function getWorkspace(ctx) {
      let ws;
      try { ws = typeof ctx?.get === 'function' ? ctx.get('uiWorkspace') : undefined; } catch { ws = undefined; }
      if (!ws || typeof ws.startSession !== 'function') ws = getFace(ctx, 'uiWorkspace');
      return ws && typeof ws.startSession === 'function' ? ws : null;
    }

    /**
     * 卡 U2.3/U3.4：「对话溯源」工厂。拉起新会话并注入告警上下文 prompt；
     * startSession 返回 void（不回传会话 id），轮询 mainReference.sessionId 变化确认新会话，
     * 拿到后把 sessionId 回写关联的归档记录（recordId → RPC sodp/historyUpdate），历史页即可「跳转原会话」。
     * face 不可用时点击给出明确提示（按钮保留，行为符合「缺失即提示、不静默」）。
     * @param {object} ctx
     * @param {{ pollIntervalMs?: number, pollMaxTicks?: number }} [opts] 轮询参数（测试可注入短周期）
     */
    function createAskSession(ctx, { pollIntervalMs = 200, pollMaxTicks = 20 } = {}) {
      return async function askSession({ title, prompt, recordId } = {}) {
        const workspace = getWorkspace(ctx);
        if (!workspace) {
          showToast('当前运行环境未提供会话扩展点（uiWorkspace），「对话溯源」不可用');
          return;
        }
        const before = workspace.mainReference?.sessionId ?? null;
        try {
          workspace.startSession(undefined, { prompt, whenDraftExists: 'append' });
        } catch (error) {
          showToast(`新会话失败：${error instanceof Error ? error.message : String(error)}`);
          return;
        }
        let sessionId = null;
        for (let i = 0; i < pollMaxTicks; i++) {
          await new Promise((resolve) => setTimeout(resolve, pollIntervalMs));
          const cur = workspace.mainReference?.sessionId;
          if (typeof cur === 'string' && cur && cur !== before) { sessionId = cur; break; }
        }
        if (sessionId && recordId) {
          const linked = await updateHistory(ctx, recordId, { sessionId });
          showToast(linked.ok
            ? `已拉起新会话并注入研判上下文：${title}（归档记录已关联，可从历史页跳转）`
            : `已拉起新会话：${title}（会话 ID 回写归档失败：${linked.errorHint}）`);
          return;
        }
        showToast(sessionId
          ? `已拉起新会话并注入研判上下文：${title}`
          : `已发起新会话：${title}（未能确认会话 ID，归档记录未关联）`);
      };
    }

    /**
     * 卡 U2.5/U3.4：「跳转原会话」工厂。有 sessionId 且 face 可用时 openSession 定位；
     * 无关联时给出自助修复路径提示（值班台「对话溯源」会自动关联），不再出现「卡 U2.5 归档后携带」的过期文案。
     */
    function createOpenCase(ctx) {
      return function openCase(item) {
        const workspace = getWorkspace(ctx);
        if (item?.sessionId && workspace && typeof workspace.openSession === 'function') {
          try {
            workspace.openSession(item.sessionId);
            showToast(`已定位会话 ${item.sessionId}`);
            return;
          } catch { /* fallthrough → 下方提示 */ }
        }
        showToast(item?.sessionId
          ? `会话 ${item.sessionId} 不可达（可能已归档：可在侧栏「全部对话（显示已归档）」恢复后重试）`
          : '该记录未关联会话：可在值班台点「对话溯源」拉起会话（归档记录会自动关联），之后即可跳转');
      };
    }

    /**
     * 「二次复查」工厂：对告警类归档记录按同源口径重跑 sodp_triage_alarm
     * （编排工具重新拉取最新告警详情/关联原始事件/平台 AI 报告/IDS 规则/IOC 情报，
     * 即"最新时间窗"的同源复查）。复查结论作为新记录追加归档（recheckOf 溯源原
     * 记录、独立 id 避免 history-store update 首匹配误写），并沿用原聚合
     * groupKey 使研判飞轮复判/改判率统计生效；归档成功后 onArchived 回调刷新视图。
     * @param {object} ctx
     * @param {{ onArchived?: (record:object)=>void }} [opts]
     */
    function createRecheck(ctx, { onArchived } = {}) {
      return async function recheck(item) {
        const alarmCtx = item?.alarmCtx && typeof item.alarmCtx === 'object' ? item.alarmCtx : {};
        const targetId = item?.targetType === 'alarm' && item?.targetId
          ? item.targetId
          : (Array.isArray(alarmCtx.alarmIds) ? alarmCtx.alarmIds[0] : undefined);
        if (!targetId) {
          showToast('该归档记录缺少可复查的告警目标，仅告警研判记录支持二次复查');
          return;
        }
        const shortId = String(targetId).slice(0, 8);
        showToast(`正在对 ${shortId} 发起同源复查（重新拉取最新告警详情、原始事件与威胁情报）…`);
        const startedAt = Date.now();
        const res = await callSodp(ctx, 'sodp_triage_alarm', { alarm_id: String(targetId), max_raw_events: 3, enrich_iocs: true }, { timeoutMs: U23_TRIAGE_TIMEOUT });
        if (!res.ok) {
          showToast(`二次复查失败（${shortId}）：${res.errorHint ?? '远端执行失败'}`);
          return;
        }
        const triage = extractTriageVerdict(res.data);
        const titleText = String(item?.title ?? '');
        const titleSep = titleText.indexOf(' · ');
        const group = {
          alarmId: String(targetId),
          alarmIds: Array.isArray(alarmCtx.alarmIds) && alarmCtx.alarmIds.length ? alarmCtx.alarmIds : [String(targetId)],
          key: typeof item?.groupKey === 'string' && item.groupKey ? item.groupKey : undefined,
          threatName: alarmCtx.threatName ?? (titleSep >= 0 ? titleText.slice(titleSep + 3).trim() : titleText),
          srcIp: alarmCtx.srcIp ?? (item?.attacker && item.attacker !== '-' ? item.attacker : undefined),
          dstIp: alarmCtx.dstIp ?? (item?.victim && item.victim !== '-' ? item.victim : undefined),
          threatLevel: alarmCtx.threatLevel,
          sevKey: item?.sev,
          sevLabel: item?.sevLabel,
          customerName: alarmCtx.customerName ?? (item?.tenant && item.tenant !== '-' ? item.tenant : undefined),
          deviceName: alarmCtx.deviceName,
          alarmTime: alarmCtx.alarmTime,
          tenantId: alarmCtx.tenantId,
          mergedCount: alarmCtx.alarmCount,
        };
        const record = triageResultToRecord(group, triage, item?.intelTag ?? '');
        record.id = `${targetId}-rc${Date.now().toString(36)}`;
        record.sourceLabel = '历史档案二次复查';
        record.time = '刚刚 (历史档案二次复查)';
        record.recheckOf = item?.id;
        record.durationMs = Date.now() - startedAt;
        const archived = await appendHistory(ctx, record);
        onArchived?.(record);
        const prev = item?.verdictLabel && triage.verdictLabel !== item.verdictLabel ? `（原结论：${item.verdictLabel}）` : '';
        showToast(`二次复查完成 ${shortId}：${triage.verdictLabel}${prev}（${(record.durationMs / 1000).toFixed(1)}s，已归档至分析历史${archived.ok ? '' : ' · 本地归档失败'}）`);
      };
    }

    /**
     * 「标记误报 / 标记忽略」工厂：对告警类归档记录直改平台告警处置状态
     * （sodp_alarm_update_status，POST /alarms/status：ignored=运营侧忽略、
     * false_positive=误报/规则问题；后端仅允许对未处置告警直设这两态，
     * WRITE_TOOLS + writeMode=confirm 门禁）。成功后追加一条操作归档——
     * 沿用原聚合 groupKey 使研判飞轮把人工标记计入误报率/改判率序列，
     * onArchived 回调（refreshKey bump）刷新列表与飞轮。
     * @param {object} ctx
     * @param {{ onArchived?: (record:object)=>void }} [opts]
     * @returns {(item:object, markKey:'fp'|'ignored') => Promise<{ok:boolean}>}
     */
    function createMarkAlarmStatus(ctx, { onArchived } = {}) {
      const MARKS = {
        fp: { status: 'false_positive', verdict: 'fp', verdictLabel: '确认误报', label: '标记误报', action: '标记为「确认误报」' },
        ignored: { status: 'ignored', verdict: 'ignored', verdictLabel: '已忽略', label: '标记忽略', action: '标记为「已忽略」' },
        unmark_fp: { status: 'pending', verdict: 'unknown', verdictLabel: '待定性', label: '取消误报', action: '撤销误报标记，恢复为「未处置」' },
        unmark_ignored: { status: 'pending', verdict: 'unknown', verdictLabel: '待定性', label: '取消忽略', action: '撤销忽略标记，恢复为「未处置」' },
      };
      return async function markAlarmStatus(item, markKey) {
        const mark = MARKS[markKey];
        if (!mark) return { ok: false };
        const alarmCtx = item?.alarmCtx && typeof item.alarmCtx === 'object' ? item.alarmCtx : {};
        const ids = [...new Set([
          ...(item?.targetType === 'alarm' && item?.targetId ? [String(item.targetId)] : []),
          ...(Array.isArray(alarmCtx.alarmIds) ? alarmCtx.alarmIds.map((a) => String(a)) : []),
        ])].filter(Boolean);
        if (ids.length === 0) {
          showToast('该归档记录缺少告警 ID，无法标记处置状态');
          return { ok: false };
        }
        const shortId = ids[0].slice(0, 8);
        const res = await callSodp(ctx, 'sodp_alarm_update_status', { alarm_ids: ids, status: mark.status }, { timeoutMs: 30000 });
        if (!res.ok) {
          showToast(`${mark.label}失败（${shortId}）：${res.errorHint ?? '远端执行失败'}`);
          return { ok: false };
        }
        const biz = platformBizError(res.data);
        if (biz) {
          showToast(`${mark.label}被平台拒绝（${shortId}，status=${biz.status}）：${biz.message}`);
          return { ok: false };
        }
        const titleText = String(item?.title ?? '');
        const titleSep = titleText.indexOf(' · ');
        const threatName = alarmCtx.threatName ?? (titleSep >= 0 ? titleText.slice(titleSep + 3).trim() : titleText);
        const attacker = item?.attacker && item.attacker !== '-' ? item.attacker : '';
        const victim = item?.victim && item.victim !== '-' ? item.victim : '';
        const opRecord = {
          id: `${ids[0]}-mk${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}`,
          ts: Date.now(),
          time: `刚刚 (${mark.label})`,
          title: `${shortId} · ${threatName || mark.label}`,
          severity: item?.sev ? String(HISTORY_SEV_KEY_TO_NUM[item.sev] ?? 4) : undefined,
          sevKey: item?.sev,
          verdict: mark.verdict,
          verdictLabel: mark.verdictLabel,
          source: 'agent',
          sourceLabel: `人工标记 · ${mark.label}`,
          targetType: 'alarm',
          targetId: ids[0],
          groupKey: typeof item?.groupKey === 'string' && item.groupKey ? item.groupKey : (attacker || victim || threatName ? `${attacker}|${victim}|${threatName}` : undefined),
          summary: `人工将 ${ids.length} 条告警（${ids.slice(0, 6).join('、')}${ids.length > 6 ? ` 等 ${ids.length} 条` : ''}）${mark.action}（sodp_alarm_update_status → ${mark.status}）`,
          evidence: JSON.stringify({ alarm_ids: ids, status: mark.status, markedOf: item?.id }),
          toolCalls: ['sodp_alarm_update_status'],
          attacker: attacker || undefined,
          victim: victim || undefined,
          tenant: item?.tenant && item.tenant !== '-' ? item.tenant : undefined,
          writtenBackAt: Date.now(),
          markedOf: item?.id,
          // 平台告警处置状态快照：组内最新一条带 markStatus 的记录决定当前处置态
          //（false_positive/ignored=已标记，pending=已撤销；processing=处置中由建单/
          // 追加绑定 patch 写入），详情据此锁定创建事件/追加到事件/标记入口
          markStatus: mark.status,
        };
        const archived = await appendHistory(ctx, opRecord);
        onArchived?.(opRecord);
        showToast(`${mark.label}成功 ${shortId}：平台告警状态已改为 ${mark.status}（已归档至分析历史${archived.ok ? '' : ' · 本地归档失败'}）`);
        return { ok: true };
      };
    }

    /**
     * 卡 U2.1 数据通道封口：经 Host RPC 执行 sodp_* 工具（前端永不接触 API Key）。
     * 契约（§5.1）：经网关 RPC sodp/execTool（{ toolName, toolArgs }），
     * RPC 包装 { ok:true, value } | { ok:false, error }；归一化为 { ok, data, errorHint }。
     */
    async function callSodp(ctx, toolName, toolArgs, { timeoutMs = 20000 } = {}) {
      const conn = getFace(ctx, 'connection');
      if (!conn || typeof conn.rpc?.call !== 'function') {
        return { ok: false, data: undefined, errorHint: 'connection 不可用' };
      }
      try {
        const raw = await conn.rpc.call('/api', 'sodp/execTool', { args: { toolName, toolArgs: toolArgs ?? {} } }, AbortSignal.timeout(timeoutMs));
        if (raw && typeof raw === 'object' && raw.ok === false) {
          return { ok: false, data: undefined, errorHint: raw.error?.message ?? '网关调用失败' };
        }
        const v = raw?.value;
        if (v && typeof v === 'object' && v.ok === false) {
          return { ok: false, data: undefined, errorHint: v.errorHint ?? v.error ?? '远端执行失败' };
        }
        return { ok: true, data: v?.data !== undefined ? v.data : v, errorHint: undefined };
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        return { ok: false, data: undefined, errorHint: /abort/i.test(message) ? `请求超时（${timeoutMs}ms）或已取消` : message };
      }
    }

    /**
     * 控制台连接健康 hook：优先 RPC health()（解 .value 包装）；
     * RPC 不可用时降级为凭据配置状态（host/key 是否已配置）。
     * @returns {{ phase: 'loading'|'connected'|'unconfigured'|'error'|'unknown', detail: object|null }}
     */
    function useConsoleHealth(ctx) {
      const [snapshot, setSnapshot] = useState(() => {
        const hit = wbGet('wb:health', 30 * 1000);
        return hit ? { phase: hit.data.phase, detail: hit.data.detail } : { phase: 'loading', detail: null };
      });
      const refresh = useCallback(() => {
        let cancelled = false;
        const wbSnap = (snap) => { wbSet('wb:health', { phase: snap.phase, detail: snap.detail }); setSnapshot(snap); };
        (async () => {
          // 优先网关 RPC health()（解 .value 包装）；与 callSodp 同款直连，不经 ctx.remote.sodp 点路径。
          let conn;
          try { conn = ctx?.connection; } catch { conn = undefined; }
          if (conn && typeof conn.rpc?.call === 'function') {
            try {
              const health = unwrapRpc(await conn.rpc.call('/api', 'sodp/health', { args: {} }, AbortSignal.timeout(15000)), null);
              if (cancelled) return;
              if (health && health.ok === true) {
                wbSnap({ phase: 'connected', detail: health });
                return;
              }
              if (health && health.ok === false && (health.errorHint || health.error)) {
                wbSnap({ phase: 'error', detail: health });
                return;
              }
              const configured = Boolean(health?.domainConfigured && health?.apiKeyConfigured);
              wbSnap({ phase: configured ? 'error' : 'unconfigured', detail: health });
              return;
            } catch (error) {
              if (!cancelled) wbSnap({ phase: 'error', detail: { errorHint: error instanceof Error ? error.message : String(error) } });
              return;
            }
          }
          // 降级：凭据掩码状态（ctx.remote.credentials.describe）
          try {
            const remote = getFace(ctx, 'remote');
            if (remote?.credentials && typeof remote.credentials.describe === 'function') {
              const wrapped = await remote.credentials.describe(CREDENTIAL_REFS);
              const unwrapped = unwrapRpc(wrapped, null);
              const list = Array.isArray(unwrapped) ? unwrapped : (Array.isArray(wrapped) ? wrapped : []);
              const find = (ref) => list.find((d) => d && (d.ref === ref || d.name === ref));
              const configured = (d) => d?.configured === true || d?.present === true || d?.exists === true;
              const ok = configured(find('SODP_BASE_URL')) && configured(find('SODP_API_KEY'));
              if (!cancelled) wbSnap({ phase: ok ? 'connected' : 'unconfigured', detail: { degraded: 'credentials' } });
              return;
            }
          } catch { /* 继续走 unknown */ }
          if (!cancelled) wbSnap({ phase: 'unknown', detail: null });
        })();
        return () => { cancelled = true; };
      }, [ctx]);
      useEffect(() => {
        const hit = wbGet('wb:health', 30 * 1000);
        if (hit && hit.fresh) { setSnapshot({ phase: hit.data.phase, detail: hit.data.detail }); return undefined; }
        if (hit) setSnapshot({ phase: hit.data.phase, detail: hit.data.detail }); // 过期：先回放旧态
        return refresh();
      }, [refresh]);
      return { ...snapshot, refresh };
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

    // ===== 卡 U0.2：左侧栏入口图标 + 控制台占位面板 =====

    /** 侧栏行内图标：接受 { size } props（sidebar.panel.icon factory 契约）。 */
    function ConsolePanelIcon(props) {
      const size = (props && props.size) || 18;
      return h('svg', {
        width: size, height: size, viewBox: '0 0 24 24', fill: 'none', 'aria-hidden': true,
        style: { flex: 'none' },
      },
        h('path', {
          d: 'M12 2.6 4.4 5.4v6.1c0 4.6 3.2 8.5 7.6 9.9 4.4-1.4 7.6-5.3 7.6-9.9V5.4L12 2.6Z',
          stroke: 'currentColor', 'stroke-width': 1.6, 'stroke-linejoin': 'round',
        }),
        h('path', { d: 'M8.6 11.9l2.3 2.3 4.5-4.6', stroke: 'currentColor', 'stroke-width': 1.6, 'stroke-linecap': 'round', 'stroke-linejoin': 'round' }),
      );
    }

    // ======================================================================
    // 卡 U2.1：控制台工作台骨架 + 通用组件（复刻 docs/ui-mockup.html，深浅色自适应）。
    // ======================================================================

    // ---- Toast（模块级事件总线；面板根挂 ToastHost）----
    const toastBus = { listeners: new Set(), seq: 0 };
    function showToast(message) {
      const item = { id: ++toastBus.seq, message };
      toastBus.listeners.forEach((listener) => listener(item));
    }
    function ToastHost() {
      const [items, setItems] = useState([]);
      useEffect(() => {
        const listener = (item) => {
          setItems((current) => [...current, item]);
          setTimeout(() => setItems((current) => current.filter((x) => x.id !== item.id)), 2600);
        };
        toastBus.listeners.add(listener);
        return () => toastBus.listeners.delete(listener);
      }, []);
      if (items.length === 0) return null;
      return h('div', { style: { position: 'fixed', bottom: 22, right: 24, zIndex: 300, display: 'flex', flexDirection: 'column', gap: 8, alignItems: 'flex-end' } },
        items.map((item) => h('div', {
          key: item.id,
          style: {
            background: T.elevated, border: `1px solid var(--dsw-alias-state-business-border, ${T.accent})`,
            color: T.ink1, padding: '9px 15px', borderRadius: 8, fontSize: 12.5,
            boxShadow: '0 12px 32px rgba(0,0,0,0.28)', maxWidth: 420,
          },
        }, item.message)),
      );
    }

    // ---- 基础控件 ----
    const BTN_BASE = {
      padding: '5px 12px', borderRadius: 6, border: `1px solid ${T.border}`, background: T.card,
      color: T.ink1, fontSize: 12.5, cursor: 'pointer', display: 'inline-flex',
      alignItems: 'center', gap: 5, transition: 'background 0.12s, border-color 0.12s',
    };
    function Btn(props) {
      const { tone = 'default', sm, disabled, title, onClick, children } = props;
      const style = { ...BTN_BASE, ...(sm ? { padding: '3px 9px', fontSize: 12 } : null) };
      if (tone === 'primary') Object.assign(style, { background: T.accent, borderColor: T.accent, color: '#fff', fontWeight: 600 });
      if (tone === 'ghost') style.background = 'transparent';
      if (disabled) Object.assign(style, { cursor: 'default', opacity: 0.55 });
      return h('button', { type: 'button', style, disabled: disabled === true, title, onClick: disabled ? undefined : onClick }, children);
    }
    function Tag(props) {
      const tone = TAG_TONES[props.tone] ?? TAG_TONES.dim;
      return h('span', {
        title: props.title,
        style: {
          display: 'inline-flex', alignItems: 'center', gap: 4, fontSize: 11.5, padding: '1px 8px',
          borderRadius: 999, whiteSpace: 'nowrap', fontWeight: 500,
          color: props.color ?? tone.color, background: props.soft ?? tone.soft,
          border: `1px solid ${props.borderColor ?? tone.border}`,
          ...(props.style ?? {}),
        },
      }, props.children);
    }
    function SevTag({ sev }) {
      return h(Tag, { tone: SEV_BY_KEY[sev]?.key ?? 'low' }, SEV_BY_KEY[sev]?.label ?? '低危');
    }
    function Chip(props) {
      return h('button', {
        type: 'button',
        style: {
          border: `1px solid ${props.active ? `var(--dsw-alias-state-business-border, ${T.accent})` : T.border}`,
          background: props.active ? T.accentSoft : T.cardAlt, color: props.active ? T.accent : T.ink2,
          padding: '4px 11px', borderRadius: 999, fontSize: 12, cursor: 'pointer',
          fontWeight: props.active ? 600 : 400,
        },
        onClick: props.onClick,
      }, props.children);
    }
    function Card(props) {
      return h('div', {
        style: {
          background: T.card, border: `1px solid ${props.borderColor ?? T.border}`, borderRadius: 10,
          padding: '15px 17px', ...(props.style ?? {}),
        },
      },
        props.title !== undefined ? h('div', { style: { display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: 12, gap: 8 } },
          h('div', null,
            h('div', { style: { fontSize: 14, fontWeight: 600, color: T.ink1 } }, props.title),
            props.hint ? h('div', { style: { fontSize: 11.5, color: T.ink3, marginTop: 1 } }, props.hint) : null,
          ),
          props.right ?? null,
        ) : null,
        props.children,
      );
    }
    function KpiCard(props) {
      return h('div', { style: { background: T.card, border: `1px solid ${props.borderColor ?? T.border}`, borderRadius: 9, padding: '12px 14px' } },
        h('div', { style: { fontSize: 12, color: T.ink2, display: 'flex', justifyContent: 'space-between', gap: 6 } },
          h('span', null, props.label), props.right ?? null),
        h('div', { style: { fontSize: 22, fontWeight: 700, margin: '4px 0 2px', color: props.valueColor ?? T.ink1, fontVariantNumeric: 'tabular-nums' } }, props.value),
        props.sub ? h('div', { style: { fontSize: 11.5, color: T.ink3 } }, props.sub) : null,
      );
    }
    function FilterBar(props) {
      return h('div', {
        style: {
          display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap',
          background: T.card, border: `1px solid ${T.border}`, borderRadius: 9, padding: '10px 12px', marginBottom: 14,
        },
      }, props.children);
    }
    function TextInput(props) {
      return h('input', {
        value: props.value ?? '', placeholder: props.placeholder, type: props.type,
        onChange: (e) => props.onChange?.(e.target.value),
        onKeyDown: props.onKeyDown,
        style: {
          background: T.cardAlt, border: `1px solid ${T.border}`, borderRadius: 6, padding: '5px 10px',
          fontSize: 12.5, minWidth: props.minWidth ?? 230, width: props.width, color: T.ink1, boxSizing: 'border-box',
          fontFamily: props.mono ? 'ui-monospace, SFMono-Regular, Menlo, monospace' : undefined,
        },
      });
    }
    function SelectBox(props) {
      return h('select', {
        value: props.value, onChange: (e) => props.onChange?.(e.target.value), title: props.title,
        style: { background: T.cardAlt, border: `1px solid ${T.border}`, borderRadius: 6, padding: '4px 9px', fontSize: 12, color: T.ink1 },
      }, (props.options ?? []).map((opt) => h('option', { key: opt.value, value: opt.value }, opt.label)));
    }
    function ProgressBar(props) {
      return h('div', { style: { height: 7, borderRadius: 999, background: T.cardAlt, overflow: 'hidden', marginTop: 5 } },
        h('span', { style: { display: 'block', height: '100%', borderRadius: 999, width: `${props.percent}%`, background: props.gradient ?? T.accent } }));
    }
    function EvidenceBox(props) {
      return h('div', { style: { background: T.cardAlt, border: `1px solid ${T.borderSubtle}`, borderRadius: 8, padding: '11px 13px', fontSize: 12.5, ...(props.style ?? {}) } },
        props.title ? h('h4', { style: { fontSize: 11.5, color: T.ink3, margin: '0 0 6px', textTransform: 'uppercase', letterSpacing: '0.03em' } }, props.title) : null,
        props.children,
      );
    }
    function Modal(props) {
      if (!props.open) return null;
      return h('div', {
        onClick: (e) => { if (e.target === e.currentTarget) props.onClose?.(); },
        style: { position: 'fixed', inset: 0, background: 'rgba(5,9,15,0.68)', backdropFilter: 'blur(3px)', display: 'grid', placeItems: 'center', zIndex: 200 },
      },
        h('div', { style: { width: `min(${props.width ?? 580}px, 94vw)`, maxHeight: '88vh', overflowY: 'auto', background: T.elevated, border: `1px solid ${T.border}`, borderRadius: 12, boxShadow: '0 12px 32px rgba(0,0,0,0.42)', padding: '18px 20px' } },
          h('div', { style: { display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8 } },
            h('h3', { style: { fontSize: 15.5, margin: 0, color: T.ink1 } }, props.title),
            props.badge ? h(Tag, { tone: props.badgeTone ?? 'high' }, props.badge) : null,
          ),
          props.children,
          h('div', { style: { display: 'flex', justifyContent: 'flex-end', gap: 8, marginTop: 12 } },
            h(Btn, { onClick: props.onClose }, '取消'),
            props.onConfirm ? h(Btn, { tone: 'primary', onClick: props.onConfirm, disabled: props.confirmDisabled }, props.confirmLabel ?? '确认执行') : null,
          ),
        ),
      );
    }

    // ---- 图表（纯 SVG，数据驱动）----
    /** 堆叠柱 + AI 折线（days: [{date, sev:[严重,高危,中危,低危], ai}]；量程随峰值自适应）。 */
    function TrendChart({ days }) {
      const y0 = 158; const yTop = 22;
      const barW = 36; const step = 76; const xStart = 64;
      // 量程自适应：峰值留 ~15% 头空间，按 1/2/5 步长取 3 格刻度，个位数桶也能看清
      const peak = Math.max(1, ...days.map((day) => Math.max(
        Number(day.ai) || 0, (day.sev || []).reduce((sum, v) => sum + (Number(v) || 0), 0))));
      const rawStep = (peak * 1.15) / 3;
      const mag = 10 ** Math.floor(Math.log10(rawStep));
      const tickStep = Math.max(1, [1, 2, 5, 10].map((m) => m * mag).find((s) => s >= rawStep) ?? 10 * mag);
      const maxV = tickStep * 3;
      const pxPerUnit = (y0 - yTop) / maxV;
      // 画布随桶数自适应：12×2h 需要 ~940 宽，固定 600 会把最新约 4 个桶裁出视野
      const width = xStart + step * Math.max(0, days.length - 1) + barW + 18;
      const sevColors = [T.crit, T.high, T.med, T.low];
      const bars = [];
      days.forEach((day, index) => {
        let cumulative = 0;
        const x = xStart + step * index;
        day.sev.forEach((count, level) => {
          const height = count > 0 ? Math.max(1, count * pxPerUnit) : 0;
          const y = y0 - cumulative - height;
          cumulative += count * pxPerUnit;
          bars.push(h('rect', {
            key: `${index}-${level}`, x, y, width: barW, height,
            fill: sevColors[level], rx: level === 0 ? 2 : 0,
          }));
        });
      });
      const aiY = (v) => y0 - Math.min(Number(v) || 0, maxV) * pxPerUnit;
      const aiLine = days.map((day, index) => `${xStart + step * index + barW / 2},${aiY(day.ai)}`).join(' ');
      // ai=0 不画圆点：基线圆点会盖住矮柱中段，折线本身已表达 0
      const aiDots = days.map((day, index) => (Number(day.ai) > 0 ? h('circle', {
        key: `dot-${index}`, cx: xStart + step * index + barW / 2, cy: aiY(day.ai), r: 4,
        fill: T.card, stroke: T.accent, 'stroke-width': 2.2,
      }) : null));
      const labels = days.map((day, index) => h('text', {
        key: `lb-${index}`, x: xStart + step * index + barW / 2, y: 178, fill: T.ink3, fontSize: 11, textAnchor: 'middle',
        fontWeight: index === days.length - 1 ? 600 : 400,
      }, index === days.length - 1 ? '今天' : day.date));
      const ticks = [0, 1, 2, 3].map((k) => ({ value: tickStep * k, y: y0 - tickStep * k * pxPerUnit }));
      return h('svg', { viewBox: `0 0 ${width} 205`, width: '100%', role: 'img', 'aria-label': '告警等级堆叠趋势与 AI 研判量' },
        ticks.map((t) => h('line', { key: `gl-${t.value}`, x1: 40, y1: t.y, x2: width - 18, y2: t.y, stroke: T.borderSubtle, 'stroke-width': 1 })),
        ticks.map((t) => h('text', { key: `ax-${t.value}`, x: 8, y: t.y + 4, fill: T.ink3, fontSize: 10.5 }, String(t.value))),
        h('g', null, bars),
        h('polyline', { fill: 'none', stroke: T.accent, 'stroke-width': 2.5, points: aiLine }),
        h('g', null, aiDots),
        h('g', null, labels),
      );
    }
    /** 环形定性分布（segments: [{value, tone}], 中心显示总数）。 */
    function Donut({ segments, centerTop, centerSub }) {
      const radius = 52; const circumference = 2 * Math.PI * radius;
      const total = segments.reduce((sum, seg) => sum + seg.value, 0) || 1;
      let offset = 0;
      const arcs = segments.map((seg, index) => {
        const fraction = seg.value / total;
        const arc = h('circle', {
          key: index, cx: 75, cy: 75, r: radius, fill: 'none',
          stroke: (TAG_TONES[seg.tone] ?? TAG_TONES.dim).color, 'stroke-width': 20,
          strokeDasharray: `${(fraction * circumference).toFixed(1)} ${circumference.toFixed(1)}`,
          strokeDashoffset: (-offset * circumference).toFixed(1),
        });
        offset += fraction;
        return arc;
      });
      return h('svg', { viewBox: '0 0 150 150', width: 122, style: { flexShrink: 0 } },
        h('g', { transform: 'rotate(-90 75 75)' },
          h('circle', { cx: 75, cy: 75, r: radius, fill: 'none', stroke: T.cardAlt, 'stroke-width': 20 }),
          arcs,
        ),
        h('text', { x: 75, y: 72, textAnchor: 'middle', fill: T.ink1, fontSize: 19, fontWeight: 700 }, String(centerTop)),
        h('text', { x: 75, y: 89, textAnchor: 'middle', fill: T.ink3, fontSize: 10 }, centerSub),
      );
    }
    function RankRow({ label, percent, count, color, mono }) {
      return h('div', { style: { display: 'grid', gridTemplateColumns: '128px 1fr 48px', alignItems: 'center', gap: 10, margin: '8px 0', fontSize: 12.5, color: T.ink1 } },
        h('span', { title: label, style: { whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis', fontFamily: mono ? 'ui-monospace, Menlo, monospace' : undefined } }, label),
        h('div', { style: { height: 14, background: T.cardAlt, borderRadius: 4, overflow: 'hidden' } },
          h('div', { style: { height: '100%', borderRadius: 4, width: `${percent}%`, background: color, transition: 'width 0.25s ease' } })),
        h('span', { style: { textAlign: 'right', fontVariantNumeric: 'tabular-nums' } }, String(count)),
      );
    }

    function tdStyle() {
      return { padding: 8, borderBottom: `1px solid ${T.borderSubtle}`, verticalAlign: 'middle', color: T.ink2 };
    }

    // ---- 骨架屏 / 加载动画 ----
    // 内联样式无法声明 @keyframes，向 document.head 幂等注入一次样式表，
    // 之后 keyframe 名可在任意 inline style.animation 中引用。
    let animInjected = false;
    function ensureAnimStyles() {
      if (animInjected || typeof document === 'undefined' || !document.head) return;
      if (document.getElementById('sodp-runtime-anim')) { animInjected = true; return; }
      animInjected = true;
      const el = document.createElement('style');
      el.id = 'sodp-runtime-anim';
      el.textContent = '@keyframes sodp-shimmer{0%{background-position:200% 0}100%{background-position:-200% 0}}'
        + '@keyframes sodp-spin{to{transform:rotate(360deg)}}';
      document.head.appendChild(el);
    }
    /** 骨架占位条：流光扫过动画，delay 用于行间错相位。 */
    function Sk({ w = '100%', h: ht = 12, r = 4, delay = 0, style }) {
      ensureAnimStyles();
      return h('div', {
        style: {
          width: typeof w === 'number' ? `${w}px` : w, height: ht, borderRadius: r, flexShrink: 0,
          background: 'linear-gradient(100deg, rgba(128,140,160,0.10) 30%, rgba(128,140,160,0.22) 50%, rgba(128,140,160,0.10) 70%)',
          backgroundSize: '200% 100%',
          animation: `sodp-shimmer 1.4s ease-in-out ${delay}s infinite`,
          ...(style ?? {}),
        },
      });
    }
    /** CSS 环形 spinner。 */
    function Spinner({ size = 13, color = T.accent }) {
      ensureAnimStyles();
      return h('span', {
        style: {
          display: 'inline-block', width: size, height: size, borderRadius: '50%', flexShrink: 0,
          border: `2px solid ${T.cardAlt}`, borderTopColor: color,
          animation: 'sodp-spin 0.8s linear infinite',
        },
      });
    }

    // ==================================================================
    // 卡 U2.2-U2.7：真实数据片段（由 dev/u2*.js 拼接；mock 已按 §4.2 删除）
    // ==================================================================

    // dev/u22-devices.js — 卡 U2.2 client 侧代码片段（LOOP_UI_CONSOLE.md · Tab5 设备健康与配置）。
    //
    // 用法（拼接说明，非独立模块）：
    // - 本文件无 import/export，整段拼进 client.js 的 ModuleLoader factory 闭包内；
    //   直接使用闭包可见的 h/useState/useEffect/useCallback/useMemo、callSodp、
    //   ConfigFields、T、Tag/KpiCard/Card/Chip/TextInput/Btn、tdStyle。
    // - 用本文件中的 ConfigTab 整函数替换 client.js 现版 ConfigTab（约 1259-1340 行）。
    // - 替换后删除 MOCK_DEVICES 常量（client.js 约 236-247 行，U2.2 接真实数据后不再引用）。
    // - 数据源（2026-12-08 实测 schema）：callSodp(ctx,'sodp_device_list',{page,page_size:100})
    //   → data.data 为行数组，data.pagination={total,page_size,current}；
    //   行字段 {id,name,vendor,model,category,tenant_id,customer_id,enabled,heartbeat_at,
    //   device:{version,need_upgrade,need_sync_rules},network:[{ip_address,...}],
    //   tracing:{cpu_load,used_memory,total_memory,...},description,ingest_mode}。
    //   tracing 缺字段时宽容读取；客户名经 sodp_customer_list 映射，失败降级「客户{id}」。

    // ======================================================================
    // 卡 U2.2：设备健康与连接设置（真实数据页：sodp_device_list + ConfigFields）。
    // ======================================================================

    /** 心跳相对时间：x 分钟前 / x 小时前 / x 天前，超 30 天回退日期；无法解析返回 '-'。 */
    function formatRelativeHeartbeat(iso) {
      const ts = Date.parse(iso ?? '');
      if (!Number.isFinite(ts)) return '-';
      const diffMs = Date.now() - ts;
      if (diffMs < 0) return '刚刚'; // 心跳时间领先本机时钟（时钟偏差），视为刚刚上报
      const minutes = Math.floor(diffMs / 60000);
      if (minutes < 1) return '刚刚';
      if (minutes < 60) return `${minutes} 分钟前`;
      const hours = Math.floor(minutes / 60);
      if (hours < 24) return `${hours} 小时前`;
      const days = Math.floor(hours / 24);
      if (days < 30) return `${days} 天前`;
      const at = new Date(ts);
      const pad = (n) => String(n).padStart(2, '0');
      return `${at.getFullYear()}-${pad(at.getMonth() + 1)}-${pad(at.getDate())}`;
    }

    /**
     * 客户 id→name 映射（拉取 sodp_customer_list 全部页，失败保持空 Map，不重试轰炸）。
     * 失败/为空时调用方按 `客户${customer_id}` 宽容降级展示。
     * @returns {Map<number, string>}
     */
    function useCustomerMap(ctx) {
      const [customerMap, setCustomerMap] = useState(() => {
        const hit = wbGet('wb:custMap', 5 * 60 * 1000);
        return hit ? hit.data : new Map();
      });
      useEffect(() => {
        let cancelled = false;
        const hit = wbGet('wb:custMap', 5 * 60 * 1000);
        if (hit && hit.fresh) return () => { cancelled = true; };
        if (hit && !cancelled) setCustomerMap(hit.data); // 过期：先回放旧映射
        (async () => {
          const first = await callSodp(ctx, 'sodp_customer_list', { page: 1, page_size: 200 }, { timeoutMs: 15000 });
          if (cancelled) return;
          if (!first.ok) return; // 宽容降级：保持空 Map，前端回退「客户{id}」
          const page1 = Array.isArray(first.data?.data) ? first.data.data : [];
          const total = Number(first.data?.pagination?.total ?? page1.length) || page1.length;
          let rows = page1;
          // 续拉分页（与 useDeviceList 同口径）：默认 page_size=20 只回首页，客户总数超页大小必须续拉，上限 5 页。
          for (let page = 2; rows.length < total && page <= 5; page += 1) {
            const next = await callSodp(ctx, 'sodp_customer_list', { page, page_size: 200 }, { timeoutMs: 15000 });
            if (cancelled || !next.ok) break;
            const more = Array.isArray(next.data?.data) ? next.data.data : [];
            if (more.length === 0) break;
            rows = [...rows, ...more];
          }
          const map = new Map();
          for (const row of rows) {
            if (row && row.id !== undefined && row.id !== null) {
              map.set(Number(row.id), String(row.name ?? `客户${row.id}`));
            }
          }
          if (!cancelled && map.size > 0) { wbSet('wb:custMap', map, String(map.size)); setCustomerMap(map); }
        })();
        return () => { cancelled = true; };
      }, [ctx]);
      return customerMap;
    }

    /**
     * sodp_device_list 原始行 → 表格视图模型。
     * 状态口径：!enabled → offline('已禁用')；heartbeat_at 距今 <15min → online，
     * 在线且 cpu_load>85 → warn('高负载')；否则 offline('离线')（warn 仅在在线前提下）。
     * tracing 缺 CPU/内存字段时 metrics 宽容回退 '-'。
     */
    function normalizeDeviceRow(row, customerMap) {
      const tracing = row?.tracing ?? {};
      const cpuLoad = Number(tracing.cpu_load);
      const usedMemory = Number(tracing.used_memory);
      const totalMemory = Number(tracing.total_memory);
      const heartbeatMs = Date.parse(row?.heartbeat_at ?? '');

      let status = 'offline';
      let statusLabel = '离线';
      if (row?.enabled === false) { // 字段缺失视为启用（宽容读取），显式 false 才算已禁用
        statusLabel = '已禁用';
      } else if (Number.isFinite(heartbeatMs) && Date.now() - heartbeatMs < 15 * 60 * 1000) {
        if (Number.isFinite(cpuLoad) && cpuLoad > 85) {
          status = 'warn';
          statusLabel = '高负载';
        } else {
          status = 'online';
          statusLabel = '在线';
        }
      }

      const network = Array.isArray(row?.network) ? row.network : [];
      const customerId = row?.customer_id;
      const tenant = (customerId !== undefined && customerId !== null && customerMap?.get(Number(customerId)))
        || `客户${customerId ?? '?'}`;
      const metricParts = [];
      if (Number.isFinite(cpuLoad)) metricParts.push(`CPU ${Math.round(cpuLoad)}%`);
      if (Number.isFinite(usedMemory) && Number.isFinite(totalMemory) && totalMemory > 0) {
        metricParts.push(`内存 ${(usedMemory / 1024 ** 3).toFixed(1)}/${(totalMemory / 1024 ** 3).toFixed(1)}G`);
      }
      return {
        id: row?.id,
        name: row?.name || `设备 ${row?.id ?? '?'}`,
        type: `${row?.category || '未知类别'} · ${row?.model || '未知型号'}（v${row?.device?.version || '-'}）`,
        ip: network[0]?.ip_address || '-',
        tenant,
        status,
        statusLabel,
        lastHeartbeat: formatRelativeHeartbeat(row?.heartbeat_at),
        metrics: metricParts.length > 0 ? metricParts.join(' · ') : '-',
      };
    }

    /**
     * 纳管设备列表 hook：mount 拉取 sodp_device_list（timeout 25s）；
     * pagination.total 超过第 1 页时补拉第 2 页（最多 2 页 × 100 台，第 2 页失败不整体报错）。
     * @returns {{ phase: 'loading'|'ok'|'error', devices: Array<object>, errorHint: string|undefined, total: number, refresh: Function }}
     *   devices 为原始 API 行（未视图化），渲染前经 normalizeDeviceRow(row, customerMap) 转换。
     */
    function useDeviceList(ctx) {
      const [state, setState] = useState(() => {
        const hit = wbGet('wb:devices');
        return hit ? { phase: 'ok', devices: hit.data.devices, errorHint: undefined, total: hit.data.total } : { phase: 'loading', devices: [], errorHint: undefined, total: 0 };
      });
      const refresh = useCallback(() => {
        let cancelled = false;
        (async () => {
          setState((cur) => ({ ...cur, phase: 'loading', errorHint: undefined }));
          const first = await callSodp(ctx, 'sodp_device_list', { page: 1, page_size: 100 }, { timeoutMs: 25000 });
          if (cancelled) return;
          if (!first.ok) {
            setState((cur) => ({ ...cur, phase: 'error', errorHint: first.errorHint }));
            return;
          }
          const page1 = Array.isArray(first.data?.data) ? first.data.data : [];
          const total = Number(first.data?.pagination?.total ?? page1.length) || page1.length;
          let rows = page1;
          if (total > page1.length && page1.length > 0) {
            const second = await callSodp(ctx, 'sodp_device_list', { page: 2, page_size: 100 }, { timeoutMs: 25000 });
            if (cancelled) return;
            if (second.ok) {
              const page2 = Array.isArray(second.data?.data) ? second.data.data : [];
              rows = [...page1, ...page2];
            } // 第 2 页失败宽容降级：仅展示已获取的第 1 页
          }
          if (cancelled) return;
          wbSet('wb:devices', { devices: rows, total });
          setState({ phase: 'ok', devices: rows, errorHint: undefined, total });
        })();
        return () => { cancelled = true; };
      }, [ctx]);
      useEffect(() => {
        const hit = wbGet('wb:devices');
        if (hit && hit.fresh) return undefined;
        refresh();
        return undefined;
      }, [refresh]);
      return { ...state, refresh };
    }

    /** 设备状态徽标：online→ok「● 在线」；offline→crit「● 离线」；warn→med「▲ 高负载」。 */
    function DeviceStatusBadge({ status, statusLabel }) {
      if (status === 'online') return h(Tag, { tone: 'ok', title: statusLabel }, '● 在线');
      if (status === 'warn') return h(Tag, { tone: 'med', title: statusLabel }, `▲ ${statusLabel || '高负载'}`);
      return h(Tag, { tone: 'crit', title: statusLabel }, '● 离线');
    }

    /** 顶部设备态势 4 KPI：总数 / 在线 / 离线 / 高负载（数值由 devices 实时聚合）。 */
    function DeviceKpis({ devices }) {
      const total = devices.length;
      const online = devices.filter((d) => d.status === 'online').length;
      const offline = devices.filter((d) => d.status === 'offline').length;
      const warn = devices.filter((d) => d.status === 'warn').length;
      const tenants = new Set(devices.map((d) => d.tenant)).size;
      const onlinePct = total > 0 ? `${Math.round((online / total) * 100)}%` : '0%';
      return h('div', { style: { display: 'grid', gridTemplateColumns: 'repeat(4, minmax(0, 1fr))', gap: 10, marginBottom: 14 } },
        h(KpiCard, {
          label: '纳管设备总数', value: String(total), sub: `覆盖 ${tenants} 个托管客户租户`,
        }),
        h(KpiCard, {
          label: '在线正常设备', value: String(online), valueColor: T.ok, sub: '心跳 15 分钟内正常上报',
          right: h('span', { style: { color: T.ok } }, onlinePct),
        }),
        h(KpiCard, {
          label: '最近离线设备', value: String(offline), valueColor: T.crit, sub: '心跳超时或已禁用设备',
          borderColor: 'rgba(255,93,93,0.45)', right: h(Tag, { tone: 'crit' }, '需排查'),
        }),
        h(KpiCard, {
          label: '高负载 / 采集延迟', value: String(warn), valueColor: T.med, sub: '在线且 CPU > 85%',
          right: h(Tag, { tone: 'med' }, '关注'),
        }),
      );
    }

    // ---- Tab 5：设备健康与配置（真实设备列表；插件详情配置已上移至工作台顶部「⚙ 插件配置」按钮）----
    function ConfigTab({ ctx }) {
      const [keyword, setKeyword] = useState('');
      const [statusFilter, setStatusFilter] = useState('all');
      const list = useDeviceList(ctx);
      const customerMap = useCustomerMap(ctx);
      const devices = useMemo(
        () => list.devices.map((row) => normalizeDeviceRow(row, customerMap)),
        [list.devices, customerMap],
      );
      const counts = {
        all: devices.length,
        online: devices.filter((d) => d.status === 'online').length,
        offline: devices.filter((d) => d.status === 'offline').length,
        warn: devices.filter((d) => d.status === 'warn').length,
      };
      const filtered = devices.filter((d) => {
        if (statusFilter !== 'all' && d.status !== statusFilter) return false;
        const hay = `${d.name}${d.id}${d.type}${d.ip}${d.tenant}`.toLowerCase();
        return !(keyword && !hay.includes(keyword.toLowerCase()));
      });
      const loadedAll = list.phase === 'ok' && list.total > devices.length;

      const deviceFilterRow = h('div', { style: { display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap', marginBottom: 10 } },
        h(TextInput, { value: keyword, onChange: setKeyword, minWidth: 200, placeholder: '搜索设备名、管理 IP、客户、型号…' }),
        [
          ['all', `全部 (${counts.all})`],
          ['online', `在线 (${counts.online})`],
          ['offline', `离线 (${counts.offline})`],
          ['warn', `高负载 (${counts.warn})`],
        ].map(([key, label]) => h(Chip, {
          key: key, active: statusFilter === key, onClick: () => setStatusFilter(key),
        }, label)),
      );

      const deviceTable = h('table', { style: { width: '100%', borderCollapse: 'collapse', fontSize: 12.5 } },
        h('thead', null, h('tr', null, ['状态', '设备名称 / ID', '类型 / 版本', '管理 IP', '所属客户', '负载 / 吞吐', '最后心跳'].map((label) => h('th', {
          key: label, style: { textAlign: 'left', color: T.ink3, fontWeight: 500, padding: '7px 8px', borderBottom: `1px solid ${T.border}`, whiteSpace: 'nowrap' },
        }, label)))),
        h('tbody', null, filtered.map((d) => h('tr', { key: d.id },
          h('td', { style: tdStyle() }, h(DeviceStatusBadge, { status: d.status, statusLabel: d.statusLabel })),
          h('td', { style: tdStyle() }, h('b', null, d.name), h('span', { style: { fontFamily: 'ui-monospace, Menlo, monospace', fontSize: 11, color: T.ink3 } }, ` (${d.id})`)),
          h('td', { style: { ...tdStyle(), fontSize: 12 } }, d.type),
          h('td', { style: { ...tdStyle(), fontFamily: 'ui-monospace, Menlo, monospace' } }, d.ip),
          h('td', { style: tdStyle() }, d.tenant),
          h('td', { style: { ...tdStyle(), fontVariantNumeric: 'tabular-nums', fontSize: 12 } }, d.metrics),
          h('td', { style: { ...tdStyle(), fontVariantNumeric: 'tabular-nums', color: d.status === 'offline' ? T.crit : T.ink2 } }, d.lastHeartbeat),
        ))),
      );

      let deviceCardBody;
      if (list.phase === 'error' && list.devices.length === 0) {
        deviceCardBody = h('div', { style: { padding: '30px 0', textAlign: 'center' } },
          h('div', { style: { fontSize: 13, color: T.crit, marginBottom: 5 } }, '设备列表拉取失败'),
          h('div', { style: { fontSize: 12, color: T.ink3, marginBottom: 12 } }, list.errorHint || '远端执行失败'),
          h(Btn, { onClick: () => list.refresh() }, '↻ 重试'),
        );
      } else if (list.phase === 'loading' && list.devices.length === 0) {
        deviceCardBody = h('div', { style: { padding: '30px 0', textAlign: 'center', fontSize: 12.5, color: T.ink3 } },
          '正在拉取纳管设备列表…');
      } else {
        deviceCardBody = [
          deviceFilterRow,
          filtered.length === 0
            ? h('div', { style: { padding: '26px 0', textAlign: 'center', fontSize: 12.5, color: T.ink3 } }, '当前筛选条件下暂无匹配设备')
            : deviceTable,
        ];
      }

      // 工作台页不再内嵌「插件连接与安全护栏配置」卡片：配置入口上移至工作台顶部
      // 「⚙ 插件配置」按钮（ConsoleWorkbench 内点击展开），本 Tab 专注设备健康全宽展示。
      return h('section', null,
        h(DeviceKpis, { devices }),
        h(Card, {
          title: '纳管设备资产列表',
          hint: '展示探针、采集器、防火墙与服务器资产的在线状态、资源水位与实时吞吐',
          right: list.phase === 'ok'
            ? h(Tag, { tone: 'dim' }, loadedAll ? `已加载 ${devices.length} / ${list.total}（最多 2 页）` : `共 ${list.total} 台`)
            : null,
        }, deviceCardBody),
      );
    }
// ============================================================================
// dev/u23-queue.js — 卡 U2.3 + U2.4：Tab2「待研判值班台」client 侧片段
//
// 粘贴位置：client.js 的 module factory 闭包内（MOCK_PENDING 区块之后、QueueTab 原位置），
// 整体替换现版 mock 版 QueueTab。片段仅依赖闭包既有符号：
//   h, useState, useEffect, useCallback, useMemo, useRef,
//   T, SEV_META, SEV_BY_KEY, TAG_TONES（Tag/SevTag 内部使用）,
//   组件 Card/Btn/Tag/SevTag/Chip/FilterBar/TextInput/tdStyle,
//   callSodp(ctx,tool,args,{timeoutMs}), appendHistory(ctx,record), getFace, showToast
//
// 数据口径（2026-12-08 真机实测 schema）：
//   - sodp_alarm_search pending：data.data=行数组，data.pagination={total,page_size,current}；
//     pending total ≈ 36 万，每次只拉 1 页（20 行），滚动近底时逐页续载并做前端聚合。
//   - sodp_intelligence_query：data.status===200 命中（data.data 含情报字段），
//     status===1002 无情报；私网源 IP 直接跳过。
//   - sodp_triage_alarm：返回 lib/tools/triage-alarm.js 的脱水 JSON
//     （alarm / ai_existing_report / raw_events_sample / rule_context / ioc_enrichment / partial_errors / hint），
//     无显式 verdict 字段 → extractTriageVerdict 做宽容提取，失败回退 unknown + 原始 JSON。
//   - sodp_triage_pending_alarms：仅作为「对话式批量巡检」的 prompt 语义（会话侧执行）。
//
// ConsoleWorkbench 接线（由 lead 落地，本文件不改动 client.js）：
//   1. 删除 MOCK_PENDING 常量与 triageToHistoryRecord 函数；
//   2. <QueueTab onArchive={archive}> 改为 <QueueTab ctx={ctx} onArchiveRecord={...}>，
//      onArchiveRecord 收到的已是 history-store 记录：setRecords(cur => cur.some(r => r.id === record.id) ? cur : [record, ...cur])；
//   3. Tab 栏徽标 String(MOCK_PENDING.length) 需删除或改由 ConsoleWorkbench 顶层 usePendingQueue 提供；
//   4. 其余 props（onQuickHunt / onAskSession / writeAllowed / onAppendIncident）签名不变。
// ============================================================================

// ---- 卡 U2.3/U2.4 常量 ----
const U23_PAGE_SIZE = 20;         // sodp_alarm_search 每页行数：每次只读最新 20 条，滚动近底逐页续载（pending total 可达数十万，不做全量采样）
const U23_LOAD_AHEAD_PX = 400;    // 滚动加载预取阈值：距列表底部约 400px（≈10 行）即触发下一批
const U23_INTEL_MAX_IPS = 20;     // 情报富化最多查询的公网源 IP 数
const U23_INTEL_CONCURRENCY = 4;  // 手写并发池宽度
const U23_INTEL_TIMEOUT = 15000;  // 单个情报查询超时
const U23_DISPLAY_GROUPS = 30;    // 参与情报富化的展示组上限
const U23_BATCH_SIZE = 10;        // 「一键研判当前列表」最多组数
const U23_TRIAGE_TIMEOUT = 250000; // 单告警溯源编排超时：取证(~25s)+七段式生成(≤180s)+降级补判(≤25s)≈230s；并发排队由闸门 150s 上限提前失败转兜底；须 < NATIVE_EXEC(260s)
const U23_LLM_RETRY_TIMEOUT = 230000; // 「重试 LLM 定性」预算：evidence 直传无取证阶段，仅生成(≤180s)+补判(≤25s)≈205s
const U23_DETAIL_TTL = 5 * 60 * 1000; // 行内告警详情缓存 5min：payload/规则近静态，重复展开/工作台重挂不重拉
const U23_POLL_MS = 5 * 60 * 1000;    // 值班台轮询周期：每 5 分钟后台异步重拉一次（挂载/刷新页面直接更新）
const U23_RANGE_MS = { '24h': 24 * 3600 * 1000, '7d': 7 * 24 * 3600 * 1000 }; // 值班台时间窗：跟随顶栏「近 24 小时 / 近 7 天」选择器（滚动窗口）
const u23RangeLabel = (range) => (range === '24h' ? '近 24 小时' : '近 7 天');
const u23StartTime = (range) => new Date(Date.now() - (U23_RANGE_MS[range] ?? U23_RANGE_MS['7d'])).toISOString();
const U23_SEARCH_DEBOUNCE_MS = 400; // 搜索框防抖：停顿 400ms 后才把 keyword 下发重拉队列
const U23_SEV_TO_LEVELS = { crit: ['1'], high: ['2'], med: ['3'], low: ['4'] }; // 等级 chip → sodp_alarm_search threat_levels（'all' 不下发该参数）

// 定性 code → 展示文案 / Tag tone（与 HistoryTab 的 verdict 筛选枚举对齐）。
const U23_VERDICT_LABELS = { threat: '真实威胁', blocked: '已拦截 · 观测级', fp: '误报', unknown: '待人工研判', ignored: '已忽略' };
const U23_VERDICT_TONES = { threat: 'crit', blocked: 'info', fp: 'ok', unknown: 'dim', ignored: 'dim' };

/** 私网 IPv4 判定：RFC1918 / 127/8 / 0/8 / 169.254/16 / 100.64/8(CGNAT) / 组播保留段。 */
function isPrivateIpv4(text) {
  const m = String(text).trim().match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return true; // 非 IPv4 字面量按内网处理（跳过情报查询）
  const parts = m.slice(1).map(Number);
  if (parts.some((p) => p > 255)) return true;
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;                // this-network / RFC1918 / loopback
  if (a === 172 && b >= 16 && b <= 31) return true;                 // RFC1918
  if (a === 192 && b === 168) return true;                          // RFC1918
  if (a === 169 && b === 254) return true;                          // link-local
  if (a === 100 && b >= 64 && b <= 127) return true;                // CGNAT 100.64/8
  if (a >= 224) return true;                                        // 组播/保留/广播
  return false;
}

/** 私网判定（IPv4 + IPv6 常量）：命中则跳过情报富化。 */
function isPrivateIp(ip) {
  if (typeof ip !== 'string') return true;
  const value = ip.trim();
  if (!value) return true;
  if (!value.includes(':')) return isPrivateIpv4(value);
  const v = value.toLowerCase();
  if (v === '::' || v === '::1' || v === '::ffff:127.0.0.1') return true; // unspecified / loopback
  if (v.startsWith('fe80:')) return true;                                  // link-local
  if (/^f[cd][0-9a-f]{2}:/.test(v)) return true;                           // ULA fc00::/7
  if (v.startsWith('ff')) return true;                                     // multicast
  const mapped = v.match(/^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/);            // v4-mapped
  if (mapped) return isPrivateIpv4(mapped[1]);
  return false;
}

/** 从 callSodp 返回的 sodp_alarm_search 结果中宽容提取行数组与分页。 */
function extractAlarmRows(payload) {
  const body = payload && typeof payload === 'object' && !Array.isArray(payload) ? payload : {};
  const pagination = body.pagination ?? body.page_info ?? null;
  if (Array.isArray(body.data)) return { rows: body.data, pagination };
  if (Array.isArray(body.items)) return { rows: body.items, pagination };
  if (Array.isArray(body.list)) return { rows: body.list, pagination };
  if (Array.isArray(payload)) return { rows: payload, pagination };
  return { rows: [], pagination };
}

/**
 * 卡 U2.3 前端聚合：按 `${src_ip}|${dst_ip}|${threat_name}` 分组；
 * 代表行取 alarm_time 最新，mergedCount=Σalarm_count；
 * 输出按 (最新告警时间倒序, mergedCount 降序, threat_level 升序) 排序——最新在前，
 * 同刻高频在前，仍无法区分时严重等级优先。
 */
function aggregateAlarms(rows) {
  const list = Array.isArray(rows) ? rows.filter((r) => r && typeof r === 'object') : [];
  const map = new Map();
  for (const row of list) {
    const key = `${row.src_ip ?? ''}|${row.dst_ip ?? ''}|${row.threat_name ?? row.alarm_name ?? ''}`;
    const count = Number(row.alarm_count ?? row.event_count ?? 1) || 1;
    const existing = map.get(key);
    if (existing === undefined) {
      map.set(key, { key, rep: row, mergedCount: count, groupSize: 1, alarmIds: row.alarm_id ? [row.alarm_id] : [] });
    } else {
      existing.mergedCount += count;
      existing.groupSize += 1;
      if (row.alarm_id) existing.alarmIds.push(row.alarm_id);
      if (String(row.alarm_time ?? '') > String(existing.rep.alarm_time ?? '')) existing.rep = row;
    }
  }
  const groups = [...map.values()].map((entry) => {
    const rep = entry.rep;
    const levelRaw = Number(rep.threat_level);
    const level = [1, 2, 3, 4].includes(levelRaw) ? levelRaw : 3;
    return {
      key: entry.key,
      alarmId: rep.alarm_id !== undefined && rep.alarm_id !== null ? String(rep.alarm_id) : '',
      threatLevel: level,
      sevKey: SEV_META[level]?.key ?? 'med',
      sevLabel: SEV_META[level]?.label ?? '中危',
      threatName: String(rep.threat_name ?? rep.alarm_name ?? '未知威胁'),
      rule: String(rep.rule_id ?? rep.alarm_type ?? ''), // 表格第二行 rule 上下文（优先规则 sid，无则告警类型名）
      customerName: String(rep.customer_name ?? '未知租户'),
      tenantId: rep.tenant_id,
      deviceName: rep.device_name,
      srcIp: String(rep.src_ip ?? '-'),
      dstIp: String(rep.dst_ip ?? '-'),
      attackOutcome: rep.attack_outcome,
      alarmTime: rep.alarm_time,
      mergedCount: entry.mergedCount,
      groupSize: entry.groupSize,
      alarmIds: entry.alarmIds,
      threatIntel: rep.threat_intel ?? null,
      rep,
    };
  });
  const alarmTimeMs = (iso) => {
    const ms = Date.parse(String(iso ?? ''));
    return Number.isFinite(ms) ? ms : 0; // 无法解析的时间沉底
  };
  groups.sort((a, b) => (alarmTimeMs(b.alarmTime) - alarmTimeMs(a.alarmTime))
    || (b.mergedCount - a.mergedCount)
    || (a.threatLevel - b.threatLevel));
  return groups;
}

/** ISO 时间 → 相对时间（最新告警列）。 */
function formatRelative(iso) {
  const ms = Date.parse(String(iso ?? ''));
  if (!Number.isFinite(ms)) return String(iso ?? '—');
  const diff = Date.now() - ms;
  if (diff < 60000) return '刚刚';
  if (diff < 3600000) return `${Math.floor(diff / 60000)} 分钟前`;
  if (diff < 86400000) return `${Math.floor(diff / 3600000)} 小时前`;
  if (diff < 7 * 86400000) return `${Math.floor(diff / 86400000)} 天前`;
  const d = new Date(ms);
  return `${d.getMonth() + 1}-${String(d.getDate()).padStart(2, '0')} ${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
}

/** attack_outcome → Tag 文案/tone（卡规格：allowed 观测 med；reject|drop|blocked 已阻断 ok；pass 放行 info；其他 dim）。 */
function outcomeView(outcome) {
  const value = String(outcome ?? '').trim().toLowerCase();
  if (value === 'allowed') return { label: '观测', tone: 'med' };
  if (['reject', 'drop', 'blocked'].includes(value)) return { label: '已阻断', tone: 'ok' };
  if (value === 'pass') return { label: '放行', tone: 'info' };
  return { label: value ? String(outcome) : '未知', tone: 'dim' };
}

/** uuid 告警 ID → 8 位短 ID。 */
function shortAlarmId(group) {
  return String(group?.alarmId ?? '').slice(0, 8) || '—';
}

const U23_DISPOSITION_LABELS = { pending: '未处置', processing: '处置中', ignored: '已忽略', false_positive: '误报', resolved: '已处置' };

/** 平台 payload 字段为 base64 编码：形似 base64 且解码后可读时才返回明文，否则原样返回（对齐 lib/redact-and-trim.js decodePayload）。 */
function decodePayloadText(text) {
  if (typeof text !== 'string') return text;
  const compact = text.trim().replace(/\s+/g, '');
  if (compact.length < 8 || !/^[A-Za-z0-9+/_-]+={0,2}$/.test(compact)) return text;
  const body = compact.replace(/=+$/, '').replace(/-/g, '+').replace(/_/g, '/');
  if (body.length % 4 === 1) return text;
  const padded = body + '='.repeat((4 - (body.length % 4)) % 4);
  try {
    const bin = atob(padded);
    const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
    const decoded = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    let bad = 0;
    for (const ch of decoded) {
      const code = ch.codePointAt(0);
      if (code < 0x20 && ch !== '\n' && ch !== '\r' && ch !== '\t') bad += 1;
    }
    return decoded && bad / decoded.length <= 0.05 ? decoded : text;
  } catch {
    return text;
  }
}

/** 告警详情对象 → 命中规则 sid：候选键名直取 + ≤3 层嵌套对象递归（同 triage-alarm.js findRuleId 语义）。
 *  进入 rule/signature/detection/alert 容器后，内层通用 id/sid 键也认作规则 id。 */
const RULE_CONTAINER_ID_KEYS = ['id', 'sid', 'rule_id', 'ruleid', 'signature_id'];
function findAlarmRuleSid(node, depth = 0, inRuleObject = false) {
  if (!node || typeof node !== 'object' || depth > 3) return undefined;
  const keys = inRuleObject ? RULE_CONTAINER_ID_KEYS : ALARM_RULE_SID_KEYS;
  for (const key of keys) {
    const text = String(node[key] ?? '').trim();
    if (/^\d+$/.test(text) && Number(text) > 0) return text;
  }
  for (const [key, value] of Object.entries(node)) {
    if (value && typeof value === 'object') {
      const hit = findAlarmRuleSid(value, depth + 1, inRuleObject || /rule|signature|detection|alert/i.test(key));
      if (hit !== undefined) return hit;
    }
  }
  return undefined;
}

/**
 * 行内展开「告警详情」：sodp_alarm_detail 返回脱水（字段名宽容对齐 triage-alarm.js
 * summarizeAlarm 口径），缺失字段回退聚合代表行 group.rep / 聚合上下文。
 * @returns {{fields:Array<{label:string,value:string}>, description:string|null, payload:string|null, sameIds:string}}
 */
function alarmDetailView(group, detail) {
  const d = detail && typeof detail === 'object' && !Array.isArray(detail) ? (detail.data ?? detail) : {};
  const rep = group?.rep && typeof group.rep === 'object' ? group.rep : {};
  const pick = (...vals) => vals.find((v) => v !== undefined && v !== null && String(v) !== '');
  const ipPort = (ip, p) => `${ip ?? '—'}${p !== undefined && p !== null && String(p) !== '' ? `:${p}` : ''}`;
  const levelRaw = Number(pick(d.threat_level, d.level, rep.threat_level, group?.threatLevel));
  const alarmTime = pick(d.alarm_time, d.created_at, rep.alarm_time, group?.alarmTime);
  const count = Number(pick(d.alarm_count, d.event_count, rep.alarm_count));
  const disposition = pick(d.disposition_status, rep.disposition_status);
  const outcome = outcomeView(pick(d.attack_outcome, rep.attack_outcome, group?.attackOutcome));
  const fields = [
    { label: '告警 ID', value: String(pick(d.alarm_id, d.id, group?.alarmId) ?? '—') },
    { label: '威胁名称', value: String(pick(d.threat_name, d.alarm_name, rep.threat_name, rep.alarm_name, group?.threatName) ?? '—') },
    { label: '告警时间', value: alarmTime ? `${String(alarmTime)}（${formatRelative(alarmTime)}）` : '—' },
    { label: '威胁等级', value: [1, 2, 3, 4].includes(levelRaw) ? (SEV_META[levelRaw]?.label ?? String(levelRaw)) : String(pick(d.threat_level, rep.threat_level) ?? '—') },
    { label: '攻击阶段', value: String(pick(d.attack_stage, rep.attack_stage) ?? '—') },
    { label: '攻击结果', value: outcome.label },
    { label: '处置状态', value: U23_DISPOSITION_LABELS[String(disposition ?? '')] ?? (disposition ? String(disposition) : '—') },
    { label: '聚合次数', value: Number.isFinite(count) ? `该告警聚合 ${count} 次` : `组内累计 ${group?.mergedCount ?? '—'} 次` },
    { label: '源地址', value: ipPort(pick(d.src_ip, d.source_ip, rep.src_ip, group?.srcIp), pick(d.src_port, rep.src_port)) },
    { label: '目的地址', value: ipPort(pick(d.dst_ip, d.target_ip, d.dest_ip, rep.dst_ip, group?.dstIp), pick(d.dst_port, rep.dst_port)) },
    { label: '协议', value: String(pick(d.protocol, rep.protocol) ?? '—') },
    { label: '所属客户', value: String(pick(d.customer_name, rep.customer_name, group?.customerName) ?? '—') },
    { label: '告警设备', value: String(pick(d.device_name, rep.device_name, group?.deviceName) ?? '—') },
    { label: '命中规则', value: findAlarmRuleSid(d) ?? String(pick(rep.rule_id, rep.alarm_type, group?.rule) ?? '—') },
  ];
  const sameIds = Array.isArray(group?.alarmIds) && group.alarmIds.length > 1
    ? `${group.alarmIds.slice(0, 6).map((id) => String(id).slice(0, 8)).join('、')}${group.alarmIds.length > 6 ? ` 等 ${group.groupSize ?? group.alarmIds.length} 条` : ''}`
    : '';
  const description = pick(d.description, rep.description);
  const payload = pick(d.payload, rep.payload);
  const payloadText = payload ? decodePayloadText(String(payload)) : '';
  const payloadView = payloadText.length > 50000
    ? `${payloadText.slice(0, 50000)}\n…（已截断，原文共 ${payloadText.length} 字）`
    : payloadText;
  return { fields, description: description ? String(description) : null, payload: payloadView || null, sameIds };
}

/**
 * 卡 U2.4：从 sodp_triage_alarm 返回值宽容提取结构化结论。
 * 真实返回无显式 verdict 字段（只有 alarm/ai_existing_report/raw_events_sample/rule_context/
 * ioc_enrichment/partial_errors/hint），因此按「顶层字段 + 一层明显结论容器」扫描：
 *   1. 直接字段 verdict/verdict_label/ai_verdict/classification/定性 等；
 *      值恰为 threat|blocked|fp 时直取，否则按关键词分类（误报 → 已拦截 → 真实威胁）；
 *   2. conclusion/analysis/ai_analysis 等容器对象内同名字段；
 *   3. 全部落空 → unknown + JSON.stringify(result).slice(0,600) 作为 summary（UI 折叠展示）。
 * @returns {{verdict:'threat'|'blocked'|'fp'|'unknown', verdictLabel:string, summary:string, advice:string, tone:string, raw?:boolean}}
 */
/**
 * 本地证据推演（确定性规则）：编排工具只聚合证据、无 LLM 定性字段时，
 * 从防护动作/威胁情报命中/网络属性/规则上下文推导结构化研判结论。
 * @returns {{ verdict, verdictLabel, summary, advice, tone, derived:true }}
 */
function deriveTriageFromEvidence(root) {
  const PLACEHOLDER = '平台尚未生成该告警的 AI 分析报告';
  const alarm = root?.alarm && typeof root.alarm === 'object' ? root.alarm : {};
  const events = Array.isArray(root?.raw_events_sample) ? root.raw_events_sample.filter((e) => e && typeof e === 'object') : [];
  const intel = Array.isArray(root?.ioc_enrichment) ? root.ioc_enrichment.filter((e) => e && typeof e === 'object') : [];
  const aiText = typeof root?.ai_existing_report === 'string' && root.ai_existing_report !== PLACEHOLDER && root.ai_existing_report.trim()
    ? root.ai_existing_report.trim()
    : '';
  const outcome = String(alarm.attack_outcome ?? '').toLowerCase();
  const isBlocked = ['blocked', 'drop', 'reject', 'reset'].includes(outcome);
  const isAllowed = ['allowed', 'pass', 'permit'].includes(outcome);
  const hits = intel.filter((e) => e?.intelligence && (e.intelligence.found === true || (typeof e.intelligence.threat_name === 'string' && e.intelligence.threat_name.trim())));
  const privateSrc = isPrivateIp(alarm.src_ip);
  const privateDst = isPrivateIp(alarm.dst_ip);
  const name = String(alarm.threat_name ?? alarm.alarm_name ?? '未知威胁').trim();
  const count = Number.isFinite(Number(alarm.alarm_count)) ? Number(alarm.alarm_count) : null;
  // 命中规则：优先 rule_context 各版本 sid；规则历史为空/拉取失败时回退告警脱水里的 rule_id
  const ruleSids = [...new Set([
    ...(Array.isArray(root?.rule_context) ? root.rule_context.map((r) => r?.sid) : []),
    alarm.rule_id,
  ].filter((v) => v !== undefined && v !== null && String(v).trim() !== '').map(String))];

  let verdict;
  if (isBlocked) verdict = 'blocked';
  else if (hits.length > 0 || (!privateSrc && isAllowed)) verdict = 'threat';
  else verdict = 'unknown';

  const fields = [];
  fields.push({ label: '威胁内容', value: `${name}${count ? ` × ${count} 次` : ''}` });
  if (outcome) fields.push({ label: '防护动作', value: `${outcome}${isBlocked ? '(已阻断)' : isAllowed ? '(未阻断)' : ''}` });
  if (events.length > 0) {
    const times = events.map((e) => String(e?.event_time ?? '')).filter(Boolean).sort();
    const t0 = times.length > 0 ? times[0].slice(5, 16) : '';
    const t1 = times.length > 1 ? times[times.length - 1].slice(5, 16) : t0;
    fields.push({ label: '样本事件', value: t0 && t1 && t0 !== t1 ? `${t0} ~ ${t1}（抽 ${events.length} 条）` : `${t0 || `${events.length} 条`}` });
  }
  fields.push({ label: '网络路径', value: `源 ${alarm.src_ip ?? '?'}（${privateSrc ? '内网' : '公网'}） → 目的 ${alarm.dst_ip ?? '?'}（${privateDst ? '内网' : '公网'}）` });
  if (intel.length > 0) {
    fields.push({ label: '威胁情报', value: hits.length > 0
      ? hits.map((h) => `${h.ip}：${String(h.intelligence.threat_name ?? '命中')}`).join('；')
      : `公网 IOC 未命中（查 ${intel.length} 个）` });
  } else {
    fields.push({ label: '威胁情报', value: '无公网 IOC 可富化（源/目的均为内网地址）' });
  }
  if (ruleSids.length > 0) fields.push({ label: '命中规则', value: ruleSids.slice(0, 2).join(' / ') });
  if (aiText) fields.push({ label: '平台 AI 报告', value: aiText.slice(0, 140) });
  const summary = fields.map((f) => `${f.label}：${f.value}`).join('；').slice(0, 420);

  let advice;
  if (verdict === 'threat') {
    advice = isAllowed
      ? '攻击未被阻断且命中威胁情报：建议立即封禁源 IP/下发阻断策略，并排查目的资产是否存在成功利用痕迹'
      : '命中威胁情报：建议核查目的资产与源主机，确认影响范围后处置';
  } else if (verdict === 'blocked') {
    advice = '防护设备已阻断攻击，建议保持观察；如频繁出现可评估源 IP 加黑与策略收紧';
  } else {
    advice = (isAllowed && privateSrc && privateDst)
      ? '内网主机间探测且未被阻断：先核实源主机是否为授权扫描器，非授权流量按内网横向移动处置并排查目的服务暴露面'
      : '结合 payload 与业务系统确认是否误报；确认为真实攻击请封禁源地址并加固目的资产';
  }

  return {
    verdict,
    verdictLabel: verdict === 'unknown' ? '待人工确认' : (U23_VERDICT_LABELS[verdict] ?? verdict),
    summary,
    advice,
    tone: verdict === 'unknown' ? 'med' : (U23_VERDICT_TONES[verdict] ?? 'dim'),
    derived: true,
    fields,
  };
}

/** 分析过程：从编排返回还原 5 个编排步骤的执行情况（ok: true=✓ / false=✗ / undefined=跳过）。 */
function buildTriageProcess(result) {
  const root = result && typeof result === 'object' ? result : {};
  const alarm = root.alarm && typeof root.alarm === 'object' ? root.alarm : {};
  const events = Array.isArray(root.raw_events_sample) ? root.raw_events_sample.filter((e) => e && typeof e === 'object') : [];
  const intel = Array.isArray(root.ioc_enrichment) ? root.ioc_enrichment.filter((e) => e && typeof e === 'object') : [];
  const errors = Array.isArray(root.partial_errors) ? root.partial_errors : [];
  const PLACEHOLDER = '平台尚未生成该告警的 AI 分析报告';
  const aiReport = root.ai_existing_report;
  const hasAi = typeof aiReport === 'string'
    ? aiReport.trim() !== '' && !aiReport.includes(PLACEHOLDER)
    : Boolean(aiReport && typeof aiReport === 'object');
  const times = events.map((e) => String(e?.event_time ?? '')).filter(Boolean).sort();
  const win = times.length > 0
    ? (times.length > 1 ? `${times[0].slice(5, 16)} ~ ${times[times.length - 1].slice(5, 16)}` : times[0].slice(5, 16))
    : '';
  const hits = intel.filter((e) => e?.intelligence && (e.intelligence.found === true || (typeof e.intelligence.threat_name === 'string' && e.intelligence.threat_name.trim())));
  const ruleList = Array.isArray(root.rule_context) ? root.rule_context : [];
  const errText = (stage, fallback) => {
    const hit = errors.find((e) => typeof e?.stage === 'string' && e.stage.startsWith(stage));
    return hit ? `${fallback}（${String(hit.error ?? '').slice(0, 40)}）` : fallback;
  };
  return [
    { label: '告警详情', ok: Boolean(alarm.alarm_id ?? alarm.id), value: alarm.alarm_id
      ? `${String(alarm.threat_name ?? alarm.alarm_name ?? '已获取').slice(0, 36)}${Number.isFinite(Number(alarm.alarm_count)) ? ` · 聚合 ${alarm.alarm_count} 次` : ''}`
      : errText('alarm_detail', '未返回') },
    { label: '关联事件采样', ok: events.length > 0 ? true : (hasErr('alarm_relations') ? false : undefined), value: events.length > 0
      ? `抽 ${events.length} 条原始事件${win ? `（${win}）` : ''}`
      : '未返回关联事件' },
    { label: '平台 AI 报告', ok: hasAi ? true : (hasErr('agent_report') ? false : undefined), value: hasAi
      ? `已获取平台已有分析（${String(typeof aiReport === 'string' ? aiReport : '').length} 字）`
      : '平台尚未生成（非阻断）' },
    { label: 'IDS 规则上下文', ok: ruleList.length > 0 ? true : (hasErr('rules_history') ? false : undefined), value: ruleList.length > 0
      ? `${ruleList.length} 条规则历史`
      : '无 rule_id，跳过' },
    { label: 'IOC 情报富化', ok: intel.length > 0 ? true : (hasErr('intelligence') ? false : undefined), value: intel.length > 0
      ? `查 ${intel.length} 个公网 IP${hits.length > 0 ? ` · 命中 ${hits.length} 个` : ' · 未命中'}`
      : '源/目的均为内网，跳过' },
    { label: 'LLM 定性', ok: root.conclusion?.source === 'llm' ? true : (hasErr('llm_verdict') ? false : undefined), value: root.conclusion?.source === 'llm'
      ? `模型产出（${String(root.conclusion.model ?? '默认模型').slice(0, 40)}）${root.conclusion?.degraded === true ? ' · 降级补判' : ''}`
      : errText('llm_verdict', `未产出${root.llm_skipped_reason ? `（${root.llm_skipped_reason}）` : ''}，以下为规则推演`) },
  ];
  function hasErr(prefix) {
    return errors.some((e) => typeof e?.stage === 'string' && e.stage.startsWith(prefix));
  }
}

/** 研判三段式共用组件：① 分析过程 ② 研判结果（聚合证据） ③ 研判结论 ④ 研判报告（七段式，有 report 才渲染）。值班台 done 卡与历史卡共用。 */
function TriageSectionTitle(props) {
  return h('div', { style: { fontSize: 12.5, fontWeight: 700, color: T.ink1, marginBottom: 6 } }, props.children);
}
function TriageProcessRows({ process, onLlmRetry, llmRetrying, llmRetryError }) {
  const rows = Array.isArray(process) ? process : [];
  return h('div', { style: { display: 'flex', flexDirection: 'column', gap: 3 } },
    rows.map((step, idx) => h('div', { key: step.label ?? idx, style: { display: 'flex', gap: 8, alignItems: 'baseline', fontSize: 12.5 } },
      h('span', { style: { width: 13, flexShrink: 0, fontWeight: 700, color: step.ok === true ? T.ok : step.ok === false ? T.crit : T.ink3 } }, step.ok === true ? '\u2713' : step.ok === false ? '\u2717' : '\u2013'),
      h('span', { style: { color: T.ink3, whiteSpace: 'nowrap', flexShrink: 0 } }, step.label),
      h('span', { style: { color: T.ink2, wordBreak: 'break-all', flex: 1 } }, step.value ?? ''),
      // 「LLM 定性未产出，以下为规则推演」行尾内联重试入口（evidence 直传，只重跑 LLM 不重取证）
      step.label === 'LLM 定性' && step.ok === false && typeof onLlmRetry === 'function'
        ? h(Btn, { sm: true, tone: 'primary', disabled: llmRetrying === true, onClick: onLlmRetry },
            llmRetrying ? '重试中…' : '↻ 重试 LLM')
        : null,
      step.label === 'LLM 定性' && llmRetryError
        ? h('span', { style: { fontSize: 11.5, color: T.crit } }, `上次重试失败：${llmRetryError}`)
        : null,
    )));
}
function TriageFieldsGrid({ fields, onLookupRule }) {
  const rows = Array.isArray(fields) ? fields : [];
  return h('div', { style: { display: 'grid', gridTemplateColumns: 'max-content 1fr', gap: '3px 14px', fontSize: 12.5, alignItems: 'baseline' } },
    rows.flatMap((f) => [
      h('span', { key: `${f.label}-k`, style: { color: T.ink3, whiteSpace: 'nowrap' } }, f.label),
      f.label === '命中规则'
        ? h(RuleIdText, { key: `${f.label}-v`, value: f.value, onLookupRule, style: { color: T.ink1 } })
        : h('span', { key: `${f.label}-v`, style: { color: T.ink1, wordBreak: 'break-all' } }, f.value),
    ]));
}
/** 告警详情字段 → 中文标签（sodp_triage_alarm 返回的 alarm 脱水对象；未收录 key 原样展示）。 */
const ALARM_DETAIL_LABELS = {
  alarm_id: '告警 ID',
  alarm_name: '告警名称',
  alarm_time: '告警时间',
  threat_level: '威胁等级',
  threat_name: '威胁名称',
  attack_stage: '攻击阶段',
  attack_outcome: '攻击结果',
  disposition_status: '处置状态',
  alarm_count: '聚合次数',
  src_ip: '源 IP',
  src_port: '源端口',
  dst_ip: '目的 IP',
  dst_port: '目的端口',
  protocol: '协议',
  device_id: '设备 ID',
  device_name: '设备名称',
  rule_id: '命中规则',
  customer_id: '客户 ID',
  description: '告警描述',
  payload: '载荷样本',
};

/** 告警详情字段中视为规则 sid 的键名（与 lib/tools/triage-alarm.js RULE_ID_KEYS 同语义）。 */
const ALARM_RULE_SID_KEYS = new Set([
  'rule_id', 'ruleid', 'ruleId', 'sid', 'rule_sid', 'rule_signature_id', 'signature_id',
  'signatureId', 'sig_id', 'sigId', 'ids_sid', 'hit_rule_id', 'detection_rule_id',
]);

/** 告警详情：triage.alarmDetail（sodp_alarm_detail 脱水字段）→ 默认折叠的字段表，点开看全量。 */
function AlarmDetailBlock({ alarm, onLookupRule }) {
  const a = alarm && typeof alarm === 'object' ? alarm : {};
  const entries = Object.entries(a).filter(([, v]) => v !== undefined && v !== null && v !== '');
  if (entries.length === 0) return null;
  return h('details', { style: { marginTop: 8 } },
    h('summary', { style: { fontSize: 12, color: T.ink3, cursor: 'pointer' } }, `告警详情（sodp_alarm_detail 返回字段，共 ${entries.length} 项）`),
    h('div', { style: { display: 'grid', gridTemplateColumns: 'max-content 1fr', gap: '3px 14px', fontSize: 12, alignItems: 'baseline', marginTop: 6, background: T.cardAlt, border: `1px solid ${T.border}`, borderRadius: 6, padding: '8px 10px' } },
      entries.flatMap(([key, value]) => [
        h('span', { key: `${key}-k`, style: { color: T.ink3, whiteSpace: 'nowrap' } }, ALARM_DETAIL_LABELS[key] ?? key),
        ALARM_RULE_SID_KEYS.has(key)
          ? h(RuleIdText, { key: `${key}-v`, value: value, onLookupRule, style: { color: T.ink2 } })
          : h('span', {
            key: `${key}-v`,
            style: {
              color: T.ink2, wordBreak: 'break-all', whiteSpace: 'pre-wrap',
              fontFamily: key === 'payload' || key === 'description' ? 'ui-monospace, Menlo, monospace' : undefined,
            },
          }, typeof value === 'object' ? JSON.stringify(value) : String(value)),
      ])));
}

/** 七段式段名（INCIDENT_CREATE_STANDARD 固定顺序）：按行首「段名：」切分渲染。 */
const SEVEN_SECTION_HEADS = ['告警类型', '告警详情', '攻击IP', '受影响资产', '风险等级', '事件概况', '处置指引'];
/** 研判报告块：conclusion.report 七段式 Markdown 脱水渲染——段标题加粗，正文 pre-wrap。 */
function TriageReportBlock({ report, source, riskLevel, incidentLevel, degraded }) {
  const text = String(report ?? '').trim();
  if (!text) return null;
  const splitRe = new RegExp(`(?=^(?:${SEVEN_SECTION_HEADS.join('|')})[：:])`, 'm');
  const parts = text.split(splitRe).map((s) => s.trim()).filter(Boolean);
  return h('div', { style: { background: T.cardAlt, border: `1px solid ${T.border}`, borderRadius: 6, padding: '9px 11px' } },
    (source === 'template' || incidentLevel !== undefined || degraded === true)
      ? h('div', { style: { display: 'flex', gap: 6, marginBottom: 6, flexWrap: 'wrap' } },
        incidentLevel !== undefined ? h(Tag, { tone: 'dim' }, `研判定级：${riskLevel ?? '未知'}（incident_level=${incidentLevel}）`) : null,
        source === 'template' ? h(Tag, { tone: 'dim' }, '模板兜底 · LLM 未产出') : null,
        degraded === true ? h(Tag, { tone: 'med' }, 'LLM 定性降级补判 · 报告为模板兜底') : null)
      : null,
    parts.map((part, idx) => {
      const m = part.match(/^([^\n：:]+)[：:]([\s\S]*)$/);
      const label = m && SEVEN_SECTION_HEADS.includes(m[1].trim()) ? m[1].trim() : '';
      const body = label ? m[2] : part;
      return h('div', { key: idx, style: { marginTop: idx === 0 ? 0 : 8, fontSize: 12.5, color: T.ink2, lineHeight: 1.6, whiteSpace: 'pre-wrap', wordBreak: 'break-all' } },
        label ? h('b', { style: { color: T.ink1 } }, `${label}：`) : null,
        String(body).trim());
    }));
}

function TriageConclusionBlock({ triage }) {
  const t = triage ?? {};
  return h('div', null,
    h('div', { style: { display: 'flex', gap: 6, marginBottom: 6, flexWrap: 'wrap' } },
      h(Tag, { tone: t.tone ?? 'dim' }, t.verdictLabel ?? '\u2014'),
      t.derived !== undefined ? h(Tag, { tone: 'dim' }, t.derived ? '本地证据推演' : (t.llmModel ? `LLM 定性 · ${t.llmModel}` : '平台结论')) : null),
    h('div', { style: { fontSize: 12.5, color: T.ink1, lineHeight: 1.55, marginBottom: 4 } }, h('b', null, '\u7ed3\u8bba\u4f9d\u636e\uff1a'), t.summary || '\u2014'),
    h('div', { style: { fontSize: 12.5, color: T.ink2, lineHeight: 1.55 } }, h('b', null, '处置建议：'), t.advice || '\u2014'),
  );
}
function TriageThreeSections({ triage, onLlmRetry, llmRetrying, llmRetryError, onLookupRule }) {
  const t = triage ?? {};
  const hasProcess = Array.isArray(t.process) && t.process.length > 0;
  // 「命中规则」兜底：fields 缺失或值无 sid 时，从归档的告警脱水 alarmDetail.rule_id 回填
  const fieldRows = Array.isArray(t.fields) ? t.fields.slice() : [];
  const alarmSid = String(t.alarmDetail?.rule_id ?? '').trim();
  if (extractRuleSids(alarmSid).length > 0) {
    const idx = fieldRows.findIndex((f) => f?.label === '命中规则');
    if (idx >= 0) {
      if (extractRuleSids(String(fieldRows[idx].value ?? '')).length === 0) {
        fieldRows[idx] = { ...fieldRows[idx], value: alarmSid };
      }
    } else {
      fieldRows.push({ label: '命中规则', value: alarmSid });
    }
  }
  const hasFields = fieldRows.length > 0;
  return h('div', { style: { display: 'flex', flexDirection: 'column', gap: 12 } },
    hasProcess ? h('div', null,
      h(TriageSectionTitle, null, '① 分析过程（sodp_triage_alarm 编排链路）'),
      h(TriageProcessRows, { process: t.process, onLlmRetry, llmRetrying, llmRetryError }),
      h(AlarmDetailBlock, { alarm: t.alarmDetail, onLookupRule })) : null,
    hasFields ? h('div', null,
      h(TriageSectionTitle, null, '② 研判结果（聚合证据）'),
      h(TriageFieldsGrid, { fields: fieldRows, onLookupRule })) : null,
    h('div', null,
      h(TriageSectionTitle, null, '③ 研判结论'),
      h(TriageConclusionBlock, { triage: t })),
    typeof t.report === 'string' && t.report.trim()
      ? h('div', null,
        h(TriageSectionTitle, null, '④ 研判报告'),
        h(TriageReportBlock, { report: t.report, source: t.reportSource, riskLevel: t.riskLevel, incidentLevel: t.incidentLevel, degraded: t.degradedReport }))
      : null,
  );
}

function extractTriageVerdict(result) {
  const root = result && typeof result === 'object' && !Array.isArray(result) ? result : {};
  const containers = ['conclusion', 'analysis', 'ai_analysis', 'verdict_detail', 'triage']
    .map((key) => root[key])
    .filter((c) => c && typeof c === 'object' && !Array.isArray(c));
  const scanObjects = [root, ...containers];

  // 七段式研判报告（INCIDENT_CREATE_STANDARD）：conclusion.report 透传给研判卡「④ 研判报告」段；
  // risk_level/incident_level 供定级标签与建单预填（标准切片 incident_level ← 风险等级）；
  // reportSource 区分 llm/template（模板兜底标注「LLM 未产出」）。
  const concl = root.conclusion && typeof root.conclusion === 'object' && !Array.isArray(root.conclusion) ? root.conclusion : {};
  const report = typeof concl.report === 'string' && concl.report.trim() ? concl.report.trim() : undefined;
  const riskLevel = typeof concl.risk_level === 'string' && concl.risk_level.trim() ? concl.risk_level.trim() : undefined;
  const incidentLevel = Number.isInteger(concl.incident_level) ? concl.incident_level : undefined;
  const reportSource = typeof concl.source === 'string' ? concl.source : undefined;
  // LLM 定性失败（超时/断流/降级补判也未拿到 verdict）→ 值班台渲染「重试 LLM 定性」入口；
  // degraded：降级补判拿到 verdict 但报告为模板兜底（非七段式原文）。
  const llmFailed = Array.isArray(root.partial_errors)
    && root.partial_errors.some((e) => typeof e?.stage === 'string' && e.stage.startsWith('llm'))
    && concl.source !== 'llm';
  const degradedReport = concl.degraded === true;

  const firstString = (keys) => {
    for (const obj of scanObjects) {
      for (const key of keys) {
        const value = obj[key];
        if (typeof value === 'string' && value.trim()) return value.trim();
      }
    }
    return '';
  };
  const classifyText = (text) => {
    const v = String(text).toLowerCase();
    if (!v) return '';
    if (/(误报|false[-_ ]?positive|白名单|误触)/.test(v)) return 'fp';
    if (/(已忽略|可忽略|忽略|ignored|降噪)/.test(v)) return 'ignored';
    if (/(已拦截|已阻断|拦截|阻断|blocked|reject|drop|防护成功|无成功攻击)/.test(v)) return 'blocked';
    if (/(真实威胁|攻击成功|失陷|威胁确认|恶意|webshell|c2|后门|挖矿|反弹 ?shell|threat|success|compromis)/.test(v)) return 'threat';
    return '';
  };

  const directKeys = ['verdict', 'verdict_label', 'verdictLabel', 'ai_verdict', 'classification', 'triage_verdict', '定性'];
  let verdict = '';
  let verdictLabel = '';
  outer:
  for (const key of directKeys) {
    for (const obj of scanObjects) {
      const raw = obj[key];
      if (raw === undefined || raw === null) continue;
      if (typeof raw === 'object') {
        const inner = classifyText(String(raw.verdict ?? raw.label ?? ''));
        if (inner) { verdict = inner; verdictLabel = String(raw.label ?? '').slice(0, 30); break outer; }
        continue;
      }
      const text = String(raw).trim();
      if (!text) continue;
      const normalized = text.toLowerCase();
      if (['threat', 'blocked', 'fp', 'ignored', 'unknown'].includes(normalized)) {
        verdict = normalized;
      } else {
        verdict = classifyText(text);
        if (verdict) verdictLabel = text.slice(0, 16);
      }
      if (verdict) break outer;
    }
  }
  if (!verdict) verdict = classifyText(firstString(['conclusion', 'ai_conclusion']));

  const summary = firstString(['summary', 'ai_summary', 'analysis_summary', 'conclusion_summary', '研判依据'])
    || (typeof root.ai_existing_report === 'string' ? root.ai_existing_report : '')
    || (typeof root.conclusion === 'string' ? root.conclusion : '');
  const advice = firstString(['advice', 'suggestion', 'recommendation', 'next_action', '处置建议'])
    || (typeof root.hint === 'string' ? root.hint : '');


  const alarmDetail = result && typeof result === 'object' && result.alarm && typeof result.alarm === 'object'
    ? result.alarm : undefined;
  if (!verdict) {
    // 编排只聚合证据、无 LLM 定性字段 → 本地证据推演产出结构化结论
    return { ...deriveTriageFromEvidence(result), report, riskLevel, incidentLevel, reportSource, llmFailed, degradedReport, process: buildTriageProcess(result), alarmDetail };
  }
  const derived = deriveTriageFromEvidence(result);
  const finalSummary = summary && summary !== '平台尚未生成该告警的 AI 分析报告' ? summary : derived.summary;
  return {
    verdict,
    verdictLabel: verdictLabel || (U23_VERDICT_LABELS[verdict] ?? verdict),
    summary: finalSummary,
    advice: advice || derived.advice,
    tone: U23_VERDICT_TONES[verdict] ?? 'dim',
    derived: false,
    llmModel: root.conclusion?.source === 'llm' ? String(root.conclusion.model ?? '默认模型').slice(0, 60) : undefined,
    report,
    riskLevel,
    incidentLevel,
    reportSource,
    llmFailed,
    degradedReport,
    fields: derived.fields,
    process: buildTriageProcess(result),
    alarmDetail,
  };
}

/**
 * 卡 U2.4：单告警研判结果 → history-store 记录（对齐 U1.2 记录结构 + HistoryTab 展示字段）。
 * evidence 为紧凑 JSON 串（≤800 字），多余字段按规格保留。
 */
function triageResultToRecord(alarmGroup, triage, intelTag) {
  const g = alarmGroup ?? {};
  const t = triage ?? {};
    // 结构化证据：标签行文本（历史卡按「标签：值」逐行渲染；旧版为 JSON 串）
    const fieldVal = (label) => (Array.isArray(t.fields) ? t.fields.find((x) => x?.label === label)?.value : undefined);
    const evidenceLines = [
      `告警 ID：${g.alarmId ?? '-'}`,
      `威胁内容：${g.threatName ?? '-'}`,
      `网络路径：${fieldVal('网络路径') ?? `源 ${g.srcIp ?? '-'} → 目的 ${g.dstIp ?? '-'}`}`,
      `防护动作：${fieldVal('防护动作') ?? String(g.attackOutcome ?? '-')}`,
      `样本事件：${fieldVal('样本事件') ?? '-'}`,
      `威胁情报：${fieldVal('威胁情报') ?? (intelTag || '未命中')}`,
      `命中规则：${fieldVal('命中规则') ?? (g.rule || '-')}`,
      `告警时间：${g.alarmTime ?? '-'}`,
      `研判口径：${g.tool ?? 'sodp_triage_alarm'}`,
    ];
    let evidence = evidenceLines.join('\n');
    if (evidence.length > 800) evidence = evidence.slice(0, 800);
  return {
    // 主键唯一化：同一告警多次研判/复查产生独立记录，id 不复用 alarmId
    //（告警 ID 展示走 targetId；history-store.update 按 id 首匹配，重复 id 会写错记录）
    id: `${g.alarmId ?? 'rec'}-${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}`,
    ts: Date.now(),
    time: '刚刚 (值班台一键研判)',
    title: `${String(g.alarmId ?? '').slice(0, 8)} · ${g.threatName ?? '未知威胁'}`,
    severity: String(g.threatLevel ?? 3),
    sevKey: g.sevKey ?? 'med',
    sevLabel: g.sevLabel ?? '中危',
    verdict: t.verdict ?? 'unknown',
    verdictLabel: t.verdictLabel ?? U23_VERDICT_LABELS.unknown,
    llmModel: t.llmModel,
    source: 'agent',
    sourceLabel: '值班台一键研判',
    targetType: 'alarm',
    targetId: g.alarmId,
    groupKey: g.key,
    summary: t.summary ?? '',
    advice: t.advice ?? '',
    tone: t.tone ?? 'dim',
    fields: Array.isArray(t.fields) ? t.fields : undefined,
    process: Array.isArray(t.process) ? t.process : undefined,
    alarmDetail: t.alarmDetail && typeof t.alarmDetail === 'object' ? t.alarmDetail : undefined,
    // 七段式研判报告归档：历史卡经 TriageThreeSections ④ 段渲染；incidentLevel 供建单预填
    report: typeof t.report === 'string' && t.report.trim() ? t.report.trim() : undefined,
    riskLevel: t.riskLevel,
    incidentLevel: t.incidentLevel,
    reportSource: t.reportSource,
    evidence,
    toolCalls: ['sodp_triage_alarm'],
    attacker: g.srcIp,
    victim: g.dstIp,
    tenant: g.customerName,
    intelTag: intelTag ?? '',
    // 告警原始 payload 按平台 base64 原文入库（≤256KB 截断护栏），展示端经 decodePayloadText 解码；
    // 聚合行无 payload 时回退 triage.alarmDetail.payload（triage-alarm.js 已解码截断的明文）
    payload: (typeof g.rep?.payload === 'string' && g.rep.payload)
      ? g.rep.payload.slice(0, 262144)
      : (typeof t.alarmDetail?.payload === 'string' && t.alarmDetail.payload ? t.alarmDetail.payload : undefined),
    // 卡 U3.5：「创建事件」所需的告警原始上下文（create-incident 预填来源）
    alarmCtx: {
      alarmIds: Array.isArray(g.alarmIds) ? g.alarmIds : (g.alarmId ? [g.alarmId] : []),
      tenantId: g.tenantId,
      customerName: g.customerName,
      deviceName: g.deviceName,
      alarmTime: g.alarmTime,
      alarmCount: g.mergedCount ?? g.rep?.alarm_count,
      threatName: g.threatName,
      srcIp: g.srcIp,
      dstIp: g.dstIp,
      threatLevel: g.threatLevel,
    },
    writtenBack: false,
    sessionId: undefined,
  };
}

// ============================================================================
// 研判飞轮（归档记录 → 误报率/改判率 + 值班台聚合组历史 verdict 提示）
// ============================================================================

const FLYWHEEL_VERDICTS = ['threat', 'blocked', 'fp', 'unknown', 'ignored'];

/**
 * 研判记录判定：值班台一键研判归档才计入飞轮统计。
 * 写操作归档（回写叙事/改级，targetType='incident'）与纯 IOC 核查排除——
 * 它们也带 verdict 字段但不代表一次研判定性。
 */
function isTriageRecord(record) {
  const r = record ?? {};
  if (r.targetType === 'alarm') return true;
  if (typeof r.groupKey === 'string' && r.groupKey) return true;
  const calls = Array.isArray(r.toolCalls) ? r.toolCalls : [];
  return calls.some((tool) => String(tool).startsWith('sodp_triage'));
}

/**
 * 「真实研判」记录判定：排除标记误报/忽略/撤销等操作归档（toolCalls 仅
 * sodp_alarm_update_status、markedOf 溯源原记录）。注意 markStatus 不能作判别
 * 字段——建单/追加绑定会把 markStatus=processing 就地 patch 到真研判记录上。
 * 无 toolCalls 且无 markedOf 的旧记录按研判记（标记功能上线前的归档）。
 */
function isAnalysisRecord(record) {
  const r = record ?? {};
  const calls = Array.isArray(r.toolCalls) ? r.toolCalls : [];
  if (calls.some((tool) => String(tool).startsWith('sodp_triage'))) return true;
  if (r.markedOf || calls.length > 0) return false;
  return true;
}

/**
 * 归档记录 → 聚合组 key（与 aggregateAlarms 的 `${src_ip}|${dst_ip}|${threat_name}` 对齐）。
 * 新记录直取 groupKey 字段；旧记录按 attacker|victim|「告警短ID · 威胁名」title 后缀推导；
 * 均不可得时退化 alarm:targetId（同一告警重复研判仍可聚为一组）。
 */
function recordGroupKey(record) {
  const r = record && typeof record === 'object' ? record : {};
  if (typeof r.groupKey === 'string' && r.groupKey) return r.groupKey;
  const src = String(r.attacker ?? '');
  const dst = String(r.victim ?? '');
  const title = String(r.title ?? '');
  const sep = title.indexOf(' · ');
  const threat = sep >= 0 ? title.slice(sep + 3).trim() : '';
  if (!src && !dst && !threat) {
    return typeof r.targetId === 'string' && r.targetId ? `alarm:${r.targetId}` : '';
  }
  return `${src}|${dst}|${threat}`;
}

/**
 * 归档记录 → 研判飞轮统计（纯函数）。
 * 口径：
 * - 误报率 = 确认误报 ÷ 已定性记录（threat+blocked+fp；unknown 待人工不计入分母）；
 * - 改判率 = 同聚合组相邻两次研判定性不同的组数 ÷ 有复判（≥2 条记录）的组数；
 *   verdict 序列含 unknown（复判未定性也算一次翻案）；
 * - byGroup：按聚合组 key 聚合的 verdict 分布与最近一次结论，供值班台行内提示；
 *   lastRecord 为组内最新归档（含标记操作流水），lastAnalysis 为最近一次真实
 *   研判记录（「最新研判」展示口径，忽略标记误报/忽略等操作归档）。
 */
function buildVerdictFlywheel(records) {
  const list = (Array.isArray(records) ? records : []).filter(isTriageRecord);
  const counts = { threat: 0, blocked: 0, fp: 0, unknown: 0, ignored: 0 };
  const byGroup = new Map();
  list.forEach((r, idx) => {
    const verdict = FLYWHEEL_VERDICTS.includes(r?.verdict) ? r.verdict : 'unknown';
    counts[verdict] += 1;
    const key = recordGroupKey(r) || `rec:${r?.id ?? `anon-${idx}`}`;
    const ts = historyTs(r?.ts);
    const entry = byGroup.get(key) ?? {
      key, count: 0, counts: { threat: 0, blocked: 0, fp: 0, unknown: 0, ignored: 0 },
      seq: [], lastTs: 0, lastVerdict: 'unknown', changed: false,
    };
    entry.count += 1;
    entry.counts[verdict] += 1;
    entry.seq.push({ ts, verdict, record: r });
    byGroup.set(key, entry);
  });
  let repeatGroups = 0;
  let changedGroups = 0;
  for (const entry of byGroup.values()) {
    entry.seq.sort((a, b) => a.ts - b.ts);
    const last = entry.seq[entry.seq.length - 1];
    entry.lastTs = last.ts;
    entry.lastVerdict = last.verdict;
    entry.lastRecord = last.record;
    // 「最新研判」展示口径：取组内最近一次真实研判记录，标记误报/忽略等操作
    // 归档不覆盖研判内容（处置态由 latestAlarmMark(seq) 单独表达）。
    entry.lastAnalysis = null;
    for (let i = entry.seq.length - 1; i >= 0; i -= 1) {
      if (isAnalysisRecord(entry.seq[i].record)) { entry.lastAnalysis = entry.seq[i].record; break; }
    }
    if (entry.seq.length >= 2) {
      repeatGroups += 1;
      entry.changed = last.verdict !== entry.seq[entry.seq.length - 2].verdict;
      if (entry.changed) changedGroups += 1;
    }
  }
  const decided = counts.threat + counts.blocked + counts.fp;
  return {
    total: list.length,
    counts,
    decided,
    groups: byGroup.size,
    fpRate: decided > 0 ? counts.fp / decided : null,
    repeatGroups,
    changedGroups,
    overturnRate: repeatGroups > 0 ? changedGroups / repeatGroups : null,
    byGroup,
  };
}

/** 比率 → 百分比文案（null → '—'，无样本时不显示 0% 误导）。 */
function pctRate(rate) {
  return rate === null || rate === undefined ? '—' : `${Math.round(rate * 100)}%`;
}

/** 值班台行内「历史:」Tag 的悬浮说明：分布 + 最近一次时间 + 改判警示。 */
function flywheelHintTitle(entry) {
  const parts = FLYWHEEL_VERDICTS
    .filter((v) => entry.counts[v] > 0)
    .map((v) => `${U23_VERDICT_LABELS[v] ?? v}×${entry.counts[v]}`);
  return `近7天同聚合组（源IP+目的资产+威胁名）已研判 ${entry.count} 次：${parts.join(' · ')}；最近一次 ${formatRelative(new Date(entry.lastTs).toISOString())}${entry.changed ? '；最新结论与上一次不同（已改判）' : ''}`;
}

/**
 * 研判飞轮 hook：拉本地归档（listHistory）→ buildVerdictFlywheel。
 * refreshKey 变化（一键研判归档、手动刷新）后重拉；SWR 缓存 'wb:flywheel'；
 * 挂载（含刷新页面/重挂）先回放快照再直接重拉，此后每 U23_POLL_MS 后台异步重拉一次。
 * @returns {{phase:string, stats:object|null, byGroup:Map, errorHint:string|null}}
 */
function useVerdictFlywheel(ctx, refreshKey = 0) {
  const [state, setState] = useState(() => {
    const hit = wbGet('wb:flywheel');
    return hit ? { phase: 'ready', ...hit.data } : { phase: 'loading', stats: null, byGroup: new Map(), errorHint: null };
  });
  const [tick, setTick] = useState(0);
  useEffect(() => {
    const timer = setInterval(() => setTick((n) => n + 1), U23_POLL_MS);
    return () => clearInterval(timer);
  }, []);
  useEffect(() => {
    let cancelled = false;
    const sig = `${refreshKey}|${tick}`;
    const hit = wbGet('wb:flywheel');
    if (hit) setState({ phase: 'ready', ...hit.data }); // 有快照先回放，随后异步重拉（新鲜缓存也直接更新）
    (async () => {
      const res = await listHistory(ctx, { limit: 500 });
      if (cancelled) return;
      const stats = res.ok ? buildVerdictFlywheel(res.data) : null;
      const data = res.ok
        ? { stats, byGroup: stats.byGroup, errorHint: null }
        : { stats: null, byGroup: new Map(), errorHint: res.errorHint ?? '历史读取失败' };
      wbSet('wb:flywheel', data, sig);
      setState({ phase: res.ok ? 'ready' : 'error', ...data });
    })();
    return () => { cancelled = true; };
  }, [ctx, refreshKey, tick]);
  return state;
}

/** 队列行去重 key：优先 alarm_id，缺省取 JSON 前缀。 */
const u23RowKey = (row) => String(row?.alarm_id ?? '') || JSON.stringify(row ?? {}).slice(0, 120);

/** pageRows 按 u23RowKey 去重后并入 rows/seen（就地修改）。 */
function u23MergeRows(rows, seen, pageRows) {
  for (const row of pageRows) {
    if (!row || typeof row !== 'object') continue;
    const key = u23RowKey(row);
    if (seen.has(key)) continue;
    seen.add(key);
    rows.push(row);
  }
}

/**
 * 卡 U2.3：待处置队列 hook。mount 拉取 + 手动 refresh；
 * 每次只拉 1 页（U23_PAGE_SIZE=20 行），滚动近底经 loadMore 逐页续载，
 * 全部行前端去重后聚合；phase: 'loading' | 'ready' | 'error'。
 * 挂载（含刷新页面/重挂）先回放缓存快照再直接重拉；此后每 U23_POLL_MS
 * 后台异步刷新一次——refresh 按已加载页深度整体重取、末次一次性切换，
 * 轮询期间列表不抖动，中途失败保留旧行仅置 errorHint。
 * 时间窗跟随顶栏 range（'24h'|'7d'）：sodp_alarm_search 带 start_time 滚动窗口，
 * 缓存按 wb:queue:<range>:<sev>:<keyword> 分键；切换 range 或筛选条件时换键重新播种并重拉。
 * 筛选下服务端：sev chip → threat_levels，搜索框 keyword → search（/alarms/search 模糊字段，
 * 输入经 U23_SEARCH_DEBOUNCE_MS 防抖后才进入本 hook）；iocOnly 仍是前端筛选不进参数。
 * @returns {{phase:string, rows:Array, groups:Array, total:number|null, errorHint:string|null,
 *           pagesDone:number, hasMore:boolean, loadingMore:boolean, refresh:Function, loadMore:Function}}
 */
function usePendingQueue(ctx, refreshKey = 0, range = '7d', filters = {}) {
  const seqRef = useRef(0);
  const rowsRef = useRef([]);       // 已去重的累积原始行（跨页）
  const seenRef = useRef(new Set());
  const loadingRef = useRef(false); // 翻页互斥：同一时刻只允许一个请求在途
  const pagesDoneRef = useRef(0);   // 已加载页数：refresh 按同深度整体重拉，不回坍已续载行

  const sev = String(filters?.sev ?? 'all');
  const keyword = String(filters?.keyword ?? '').trim();
  const cacheKey = `wb:queue:${range}:${sev}:${keyword}`; // 按时间窗+筛选条件分键，避免跨条件互相污染快照
  const seedRows = useCallback((rows) => {
    rowsRef.current = Array.isArray(rows) ? rows.slice() : [];
    seenRef.current = new Set(rowsRef.current.map(u23RowKey));
  }, []);

  const [state, setState] = useState(() => {
    const hit = wbGet(cacheKey);
    if (!hit) return { phase: 'loading', rows: [], groups: [], total: null, errorHint: null, pagesDone: 0, hasMore: true, loadingMore: false, fetchOk: false };
    seedRows(hit.data.rows);
    pagesDoneRef.current = hit.data.pagesDone ?? 0;
    return { phase: 'ready', ...hit.data, errorHint: null, loadingMore: false };
  });

  // 以 rowsRef 为准整体重算聚合并落 SWR 缓存（有在途请求或错误时不写缓存）。
  // fetchOk：本轮 fetch 已成功完成（至少一页拉到）。0 行 + 无错误 + fetchOk=true
  // 是「平台确实没有 pending 告警」的显式空态（phase 'empty'），绝不悬在 'loading'
  // ——否则平台清空 pending 后值班台骨架屏永远转（2026-12-09 实测回归）。
  const publish = useCallback((extra = {}) => {
    const rows = rowsRef.current.slice();
    setState((cur) => {
      const errorHint = extra.errorHint !== undefined ? extra.errorHint : cur.errorHint;
      const fetchOk = extra.fetchOk ?? cur.fetchOk ?? false;
      const next = {
        phase: rows.length > 0 ? 'ready' : (errorHint ? 'error' : (fetchOk ? 'empty' : 'loading')),
        rows,
        groups: aggregateAlarms(rows),
        total: extra.total !== undefined ? extra.total : cur.total,
        errorHint,
        pagesDone: extra.pagesDone !== undefined ? extra.pagesDone : cur.pagesDone,
        hasMore: extra.hasMore !== undefined ? extra.hasMore : cur.hasMore,
        loadingMore: extra.loadingMore ?? false,
        fetchOk,
      };
      if (next.phase === 'ready' && !next.loadingMore && !next.errorHint) {
        wbSet(cacheKey, { rows: next.rows, groups: next.groups, total: next.total, pagesDone: next.pagesDone, hasMore: next.hasMore }, String(refreshKey));
      }
      return next;
    });
  }, [refreshKey, cacheKey]);

  /** 拉单页 pending 告警：{ok, pageRows, total, errorHint}，不触碰累积状态（loadPage/refresh 各自落账）。 */
  const fetchPage = useCallback(async (page) => {
    const args = { disposition_status: 'pending', start_time: u23StartTime(range), end_time: new Date().toISOString(), filter_classtype: 1, page, page_size: U23_PAGE_SIZE, sort_by: 'alarm_time', sort_order: 'desc' };
    if (U23_SEV_TO_LEVELS[sev]) args.threat_levels = U23_SEV_TO_LEVELS[sev];
    if (keyword) args.search = keyword;
    const res = await callSodp(ctx, 'sodp_alarm_search', args, { timeoutMs: 30000 });
    if (!res.ok) return { ok: false, errorHint: res.errorHint ?? '返回结构异常' };
    const { rows: pageRows, pagination } = extractAlarmRows(res.data);
    const totalRaw = Number(pagination?.total);
    return { ok: true, pageRows, total: Number.isFinite(totalRaw) ? totalRaw : null };
  }, [ctx, range, sev, keyword]);

  const loadPage = useCallback(async (page) => {
    const seq = seqRef.current;
    loadingRef.current = true;
    setState((cur) => ({ ...cur, loadingMore: true }));
    const res = await fetchPage(page);
    if (seq !== seqRef.current) return; // refresh 已重置游标，过期响应丢弃
    loadingRef.current = false;
    if (!res.ok) {
      publish({ errorHint: res.errorHint, loadingMore: false });
      return;
    }
    u23MergeRows(rowsRef.current, seenRef.current, res.pageRows);
    pagesDoneRef.current = page;
    // 还有下一页：本页返回满页，且（平台给了 total 时）已采样行数未达 total
    const hasMore = res.pageRows.length >= U23_PAGE_SIZE && (res.total === null || rowsRef.current.length < res.total);
    publish({ total: res.total, errorHint: null, pagesDone: page, hasMore, loadingMore: false, fetchOk: true });
  }, [fetchPage, publish]);

  // 整深度重拉：新数据先入缓冲、全部页到位后一次性切换（轮询期间列表不抖动）；
  // 中途失败保留旧行仅置 errorHint，pagesDone 以 ref 为准回填。
  const refresh = useCallback(async () => {
    const pages = Math.max(1, pagesDoneRef.current);
    const seq = (seqRef.current += 1);
    loadingRef.current = false;
    setState((cur) => ({ ...cur, errorHint: null, pagesDone: 0, loadingMore: true }));
    const rows = [];
    const seen = new Set();
    let total = null; let lastSize = 0; let done = 0; let errorHint = null;
    for (let page = 1; page <= pages; page += 1) {
      const res = await fetchPage(page);
      if (seq !== seqRef.current) return; // 已被新一轮 refresh 取代，本轮结果丢弃
      if (!res.ok) { errorHint = res.errorHint; break; }
      u23MergeRows(rows, seen, res.pageRows);
      total = res.total; lastSize = res.pageRows.length; done = page;
      if (lastSize < U23_PAGE_SIZE) break; // 不满页即到底
    }
    loadingRef.current = false;
    if (done > 0) {
      rowsRef.current = rows;
      seenRef.current = seen;
      pagesDoneRef.current = done;
    }
    publish({
      total: done > 0 ? total : undefined,
      errorHint,
      pagesDone: pagesDoneRef.current,
      hasMore: done > 0 ? lastSize >= U23_PAGE_SIZE && (total === null || rows.length < total) : undefined,
      loadingMore: false,
      fetchOk: done > 0,
    });
  }, [fetchPage, publish]);

  const loadMore = useCallback(() => {
    if (loadingRef.current || state.loadingMore || state.phase === 'error' || !state.hasMore) return;
    void loadPage(state.pagesDone + 1);
  }, [loadPage, state.loadingMore, state.phase, state.hasMore, state.pagesDone]);

  useEffect(() => {
    const hit = wbGet(cacheKey);
    if (hit) {
      seedRows(hit.data.rows);
      pagesDoneRef.current = hit.data.pagesDone ?? 0;
      setState({ phase: 'ready', ...hit.data, errorHint: null, loadingMore: false }); // 过期：先回放旧队列
    } else {
      // 无该窗口快照（首挂/切换时间窗）：清空旧窗口行，回 loading 等 refresh 填充
      seedRows([]);
      pagesDoneRef.current = 0;
      setState({ phase: 'loading', rows: [], groups: [], total: null, errorHint: null, pagesDone: 0, hasMore: true, loadingMore: false, fetchOk: false });
    }
    void refresh(); // 挂载/刷新页面/切换时间窗直接后台更新（新鲜缓存也重拉）
  }, [refresh, refreshKey, seedRows, cacheKey]);

  // 每 U23_POLL_MS 后台异步刷新一次（整深度重拉，不中断当前浏览）。
  useEffect(() => {
    const timer = setInterval(() => { void refresh(); }, U23_POLL_MS);
    return () => clearInterval(timer);
  }, [refresh]);
  return { ...state, refresh, loadMore };
}

/**
 * 卡 U2.3：情报富化 hook 工厂。返回 hook 签名 useIntelTags(groups)：
 * 对展示组（前 U23_DISPLAY_GROUPS=30 组）去重后的公网 src_ip（≤20 个）
 * 以手写并发 4 池查询 sodp_intelligence_query，组件挂载后异步填充。
 * @returns {Map<string, {hit:boolean, tag:string, full?:string, severity?:*, confidence?:*, pending?:boolean, internal?:boolean}>}
 */
function makeIntelTagsHook(ctx) {
  return function useIntelTags(groups) {
    const [tags, setTags] = useState(() => new Map());
    const groupList = Array.isArray(groups) ? groups : [];
    const fingerprint = groupList.slice(0, U23_DISPLAY_GROUPS).map((g) => g.srcIp).join(',');
    useEffect(() => {
      if (!fingerprint) return undefined;
      let cancelled = false;
      // 立即占位：内网直接标「内网」，待查 IP 标「查询中…」
      setTags((current) => {
        const next = new Map(current);
        for (const group of groupList.slice(0, U23_DISPLAY_GROUPS)) {
          if (isPrivateIp(group.srcIp)) next.set(group.srcIp, { hit: false, tag: '内网', internal: true });
        }
        return next;
      });
      const ips = [...new Set(fingerprint.split(',').filter(Boolean))].filter((ip) => !isPrivateIp(ip)).slice(0, U23_INTEL_MAX_IPS);
      setTags((current) => {
        const next = new Map(current);
        for (const ip of ips) {
          const existing = next.get(ip);
          if (!existing || existing.pending) next.set(ip, { hit: false, tag: '查询中…', pending: true });
        }
        return next;
      });
      // 手写并发 4 池：cursor 单调递增派发，worker 数 = min(4, 待查数)
      (async () => {
        let cursor = 0;
        const worker = async () => {
          while (cursor < ips.length) {
            const ip = ips[cursor];
            cursor += 1;
            const res = await callSodp(ctx, 'sodp_intelligence_query', { ioc: ip, ioc_type: 'ip' }, { timeoutMs: U23_INTEL_TIMEOUT });
            if (cancelled) return;
            let entry;
            if (res.ok && res.data && Number(res.data.status) === 200) {
              const body = res.data.data ?? res.data;
              const name = body?.threat_name ?? body?.name ?? body?.threat?.name;
              const label = String(name ?? '情报命中').slice(0, 14);
              entry = { hit: true, tag: label, full: String(name ?? '情报命中'), severity: body?.severity ?? body?.level, confidence: body?.confidence };
            } else if (res.ok) {
              entry = { hit: false, tag: '未命中' }; // status 1002 等：平台无情报
            } else {
              entry = { hit: false, tag: '查询失败' };
            }
            setTags((current) => { const next = new Map(current); next.set(ip, entry); return next; });
          }
        };
        await Promise.all(Array.from({ length: Math.min(U23_INTEL_CONCURRENCY, ips.length) }, worker));
      })();
      return () => { cancelled = true; };
    }, [fingerprint]); // eslint-disable-line react-hooks/exhaustive-deps
    return tags;
  };
}

// ---- 会话内研判证据缓存 + 「重试 LLM 定性」共享逻辑（QueueTab 结论卡 / HistoryTab 详情共用） ----

// alarmId → sodp_triage_alarm 原始返回（含已聚合的 Stage1-4 证据）；FIFO 最多 40 条。
const llmEvidenceCache = new Map();
const LLM_EVIDENCE_CACHE_MAX = 40;

function cacheTriageEvidence(alarmId, data) {
  const key = String(alarmId ?? '');
  if (!key || !data || typeof data !== 'object') return;
  if (llmEvidenceCache.has(key)) llmEvidenceCache.delete(key);
  llmEvidenceCache.set(key, data);
  while (llmEvidenceCache.size > LLM_EVIDENCE_CACHE_MAX) llmEvidenceCache.delete(llmEvidenceCache.keys().next().value);
}

/** 「重试 LLM 定性」工具调用：有会话缓存证据→直传跳过平台取证；无（历史老记录）→ 整单重跑。 */
function callLlmVerdictRetry(ctx, alarmId, raw) {
  const args = { alarm_id: String(alarmId) };
  if (raw && typeof raw === 'object') {
    args.evidence = {
      alarm: raw.alarm,
      ai_existing_report: raw.ai_existing_report,
      raw_events_sample: raw.raw_events_sample,
      rule_context: raw.rule_context,
      ioc_enrichment: raw.ioc_enrichment,
    };
    args.include_llm_verdict = true;
    args.include_report = true;
  }
  return callSodp(ctx, 'sodp_triage_alarm', args, { timeoutMs: raw ? U23_LLM_RETRY_TIMEOUT : U23_TRIAGE_TIMEOUT });
}

/** 重试结果 → 归档记录 patch（新值缺失时保留旧值）。 */
function llmRetryPatch(record, triage) {
  const base = record ?? {};
  return {
    verdict: triage.verdict ?? base.verdict,
    verdictLabel: triage.verdictLabel ?? base.verdictLabel,
    llmModel: triage.llmModel ?? base.llmModel,
    summary: triage.summary ?? base.summary,
    advice: triage.advice ?? base.advice,
    tone: triage.tone ?? base.tone,
    report: triage.report ?? base.report,
    riskLevel: triage.riskLevel ?? base.riskLevel,
    incidentLevel: triage.incidentLevel ?? base.incidentLevel,
    reportSource: triage.reportSource ?? base.reportSource,
    process: triage.process ?? base.process,
  };
}

// ---- 研判在途标记持久化：页面刷新/重开后恢复「排队中/研判中」状态 ----
// alarmId → {state:'queued'|'running', queuedAt|startedAt}；localStorage 优先、
// sessionStorage 兜底（两者都写，读时 localStorage 优先，跨标签页也可见）。
const TRIAGE_INFLIGHT_KEY = 'sodp:triage:inflight:v1';
const TRIAGE_INFLIGHT_STALE_MS = 10 * 60 * 1000; // 超过 10min 的在途标记视为脏数据丢弃
const TRIAGE_RUNNING_GRACE_MS = 30000; // running 占位在外层预算之上多留的过期余量

function inflightReadAll() {
  for (const name of ['localStorage', 'sessionStorage']) {
    try {
      const raw = globalThis[name]?.getItem(TRIAGE_INFLIGHT_KEY);
      if (raw !== null && raw !== undefined) {
        const m = JSON.parse(raw);
        return m && typeof m === 'object' && !Array.isArray(m) ? m : {};
      }
    } catch { /* 存储不可用/内容损坏 → 试下一个 */ }
  }
  return {};
}
function inflightSet(alarmId, entry) {
  const m = inflightReadAll();
  const k = String(alarmId);
  if (entry === null) delete m[k]; else m[k] = entry;
  let raw;
  try { raw = JSON.stringify(m) } catch { return; }
  for (const name of ['localStorage', 'sessionStorage']) {
    try { globalThis[name]?.setItem(TRIAGE_INFLIGHT_KEY, raw) } catch { /* ignore */ }
  }
}

// ---- 卡 U2.3 + U2.4：待研判值班台（真实数据 + 真实一键研判；整体替换现版 mock QueueTab） ----
/** 待处置队列首屏骨架：按真实 7 列表格铺占位条，行间错相位流光，顶部 spinner + 状态文案。 */
function QueueSkeleton({ rangeLabel = '近 7 天' }) {
  const HEADS = ['告警 ID', '威胁名称', '等级', '所属客户租户', '攻击源 IP → 目的资产 IP', '最新告警', '快捷研判'];
  const d = (i, k = 0) => i * 0.09 + k * 0.04; // 行间错相位，避免整面同步闪烁
  return h(Card, {
    title: `${rangeLabel}待处置聚合告警队列`,
    hint: `sodp_alarm_search · disposition_status=pending · ${rangeLabel} · 每批最新 ${U23_PAGE_SIZE} 条`,
    right: h(Tag, { tone: 'info' }, '正在加载…'),
  },
    h('div', { style: { display: 'flex', alignItems: 'center', gap: 8, marginBottom: 10, fontSize: 12, color: T.ink3 } },
      h(Spinner, null),
      h('span', null, '聚合去重 · 威胁画像填充中')),
    h('table', { style: { width: '100%', borderCollapse: 'collapse', fontSize: 12.5 } },
      h('thead', null, h('tr', null, HEADS.map((label) => h('th', {
        key: label, style: { textAlign: 'left', color: T.ink3, fontWeight: 500, padding: '7px 8px', borderBottom: `1px solid ${T.border}`, whiteSpace: 'nowrap' },
      }, label)))),
      h('tbody', null, Array.from({ length: 6 }, (_, i) => h('tr', { key: i },
        h('td', { style: tdStyle() }, h(Sk, { w: 56, h: 11, delay: d(i) })),
        h('td', { style: tdStyle() },
          h('div', { style: { display: 'flex', alignItems: 'center', gap: 6 } },
            h(Sk, { w: 110 + (i % 3) * 26, h: 12, delay: d(i, 1) }),
            h(Sk, { w: 46, h: 16, r: 999, delay: d(i, 2) })),
          h(Sk, { w: `${62 - (i % 4) * 8}%`, h: 9, delay: d(i, 3), style: { marginTop: 5, maxWidth: 240 } })),
        h('td', { style: tdStyle() }, h(Sk, { w: 46, h: 17, r: 999, delay: d(i, 1) })),
        h('td', { style: tdStyle() }, h(Sk, { w: 78, h: 11, delay: d(i, 2) })),
        h('td', { style: tdStyle() }, h(Sk, { w: 148, h: 11, delay: d(i, 3) })),
        h('td', { style: tdStyle() }, h(Sk, { w: 54, h: 11, delay: d(i, 1) })),
        h('td', { style: tdStyle() },
          h('div', { style: { display: 'flex', gap: 6 } },
            h(Sk, { w: 62, h: 21, r: 6, delay: d(i, 2) }),
            h(Sk, { w: 74, h: 21, r: 6, delay: d(i, 3) }))),
      )))),
  );
}

function QueueTab({ ctx, range = '7d', refreshKey = 0, onArchiveRecord, onQuickHunt, onAskSession, writeAllowed, onAppendIncident, onCreateIncident, onRecheck, onMarkStatus, onLookupRule }) {
  const markCtl = useMarkAlarmStatus(onMarkStatus);
  const [keyword, setKeyword] = useState('');
  const [sev, setSev] = useState('all');
  const [iocOnly, setIocOnly] = useState(false);
  // 研判状态筛选：'all'|'untriaged'|'stale'|'triaged'（判定见 judgeStateOf，本地归档 join，纯前端过滤）
  const [judge, setJudge] = useState('all');
  // 搜索词防抖：停顿 U23_SEARCH_DEBOUNCE_MS 后才下发重拉（避免逐键敲请求）；
  // 等级 chip 点击无防抖即时生效——两者都会改变 cacheKey 触发 usePendingQueue 重新请求。
  const [debouncedKeyword, setDebouncedKeyword] = useState('');
  useEffect(() => {
    const timer = setTimeout(() => setDebouncedKeyword(keyword), U23_SEARCH_DEBOUNCE_MS);
    return () => clearTimeout(timer);
  }, [keyword]);
  const queue = usePendingQueue(ctx, refreshKey, range, { sev, keyword: debouncedKeyword });
  const rangeLabel = u23RangeLabel(range);
  const useIntelTags = useMemo(() => makeIntelTagsHook(ctx), [ctx]);
  const intelTags = useIntelTags(queue.groups);
  const flywheel = useVerdictFlywheel(ctx, refreshKey);
  const askReady = !!getWorkspace(ctx);
  const openCase = useCallback(createOpenCase(ctx), [ctx]);
  const [triageMap, setTriageMap] = useState({}); // alarmId -> {state:'idle'|'queued'|'running'|'done', open, triage, record}
  const [batchRunning, setBatchRunning] = useState(false);
  // 行内展开「告警详情」：detailKey -> {open, phase:'idle'|'loading'|'ready'|'error', data, errorHint}
  const [detailMap, setDetailMap] = useState({});
  const detailKey = (g) => g.alarmId || g.key;

  const patchGroup = useCallback((alarmId, patch) => {
    setTriageMap((cur) => ({ ...cur, [alarmId]: { state: 'idle', open: false, ...(cur[alarmId] ?? {}), ...patch } }));
  }, []);

  /** 懒拉 sodp_alarm_detail；无 alarm_id 的组直接以聚合行字段展示。结果进 WB_CACHE（U23_DETAIL_TTL）。 */
  const loadDetail = useCallback(async (group) => {
    const k = detailKey(group);
    if (!group.alarmId) {
      setDetailMap((m) => ({ ...m, [k]: { ...(m[k] ?? {}), open: true, phase: 'ready', data: null, errorHint: null } }));
      return;
    }
    const cacheKey = `wb:detail:${group.alarmId}`;
    const hit = wbGet(cacheKey, U23_DETAIL_TTL);
    if (hit?.fresh) {
      setDetailMap((m) => ({ ...m, [k]: { ...(m[k] ?? {}), open: true, phase: 'ready', data: hit.data, cached: true, errorHint: null } }));
      return;
    }
    setDetailMap((m) => ({ ...m, [k]: { ...(m[k] ?? {}), open: true, phase: 'loading', errorHint: null } }));
    const res = await callSodp(ctx, 'sodp_alarm_detail', { alarm_id: String(group.alarmId) }, { timeoutMs: 15000 });
    if (res.ok) wbSet(cacheKey, res.data);
    setDetailMap((m) => ({
      ...m,
      [k]: {
        open: m[k]?.open ?? true,
        phase: res.ok ? 'ready' : 'error',
        data: res.ok ? res.data : null,
        cached: false,
        errorHint: res.ok ? null : (res.errorHint ?? '远端执行失败'),
      },
    }));
  }, [ctx]);

  /** 点击告警名展开/收起详情；首次展开或上次失败后展开才触发拉取。 */
  const toggleDetail = useCallback((group) => {
    const k = detailKey(group);
    const cur = detailMap[k];
    if (cur?.open) {
      setDetailMap((m) => ({ ...m, [k]: { ...cur, open: false } }));
      return;
    }
    setDetailMap((m) => ({ ...m, [k]: { ...(m[k] ?? {}), open: true } }));
    if (!cur || (cur.phase !== 'ready' && cur.phase !== 'loading')) void loadDetail(group);
  }, [detailMap, loadDetail]);

  /**
   * 聚合组研判状态（平台 pending 组 × 本地研判归档确定性 join）：
   * - 'untriaged' 未研判：归档无本组记录且本会话未跑过一键研判；
   * - 'stale' 需复判：最近一次结论未定性（verdict=unknown/无法识别的旧值），
   *   或研判时刻早于组内最新告警时间——研判后同组又进新告警，旧结论不覆盖新增样本；
   * - 'triaged' 已研判：最新结论已定性（threat/blocked/fp/ignored）且覆盖当前最新告警。
   * join 键 g.key 与归档 recordGroupKey 同算法（src_ip|dst_ip|threat_name）；归档仅留 7 天，
   * 超窗组按未研判计。会话内研判（entry.record.ts=归档时刻）与飞轮归档取较新者为最新结论。
   */
  const judgeStateOf = useCallback((g) => {
    const entry = triageMap[g.alarmId];
    const sessionRec = entry?.state === 'done' && entry.record ? entry.record : null;
    const hist = flywheel.byGroup?.get(g.key);
    if (!sessionRec && !hist) return 'untriaged';
    const sessionTs = sessionRec ? historyTs(sessionRec.ts) : 0;
    const histTs = historyTs(hist?.lastTs);
    const latestTs = Math.max(sessionTs, histTs);
    const verdict = sessionTs >= histTs && sessionRec
      ? sessionRec.verdict
      : hist?.lastVerdict;
    if (!FLYWHEEL_VERDICTS.includes(verdict) || verdict === 'unknown') return 'stale';
    const alarmMs = Date.parse(String(g.alarmTime ?? ''));
    if (Number.isFinite(alarmMs) && alarmMs > latestTs) return 'stale';
    return 'triaged';
  }, [triageMap, flywheel.byGroup]);

  const filtered = useMemo(() => queue.groups.filter((g) => {
    if (sev !== 'all' && g.sevKey !== sev) return false;
    if (judge !== 'all' && judgeStateOf(g) !== judge) return false;
    if (iocOnly) {
      const intel = intelTags.get(g.srcIp);
      if (!(intel && intel.hit)) return false;
    }
    const hay = `${g.alarmId}${g.threatName}${g.rule}${g.customerName}${g.srcIp}${g.dstIp}`.toLowerCase();
    return !(keyword.trim() && !hay.includes(keyword.trim().toLowerCase()));
  }), [queue.groups, sev, judge, judgeStateOf, iocOnly, intelTags, keyword]);

  /** 行内「一键研判 / 二次复查」：真实调 sodp_triage_alarm，完成后 appendHistory + onArchiveRecord。
   *  本地已有本组分析记录（归档 join，同 judgeStateOf 口径）时按「二次复查」执行：
   *  归档记录带 recheckOf 溯源、sourceLabel 记为「值班台二次复查」，与首判区分。 */
  const runTriage = useCallback(async (group) => {
    if (!group?.alarmId) { showToast('该聚合组缺少 alarm_id，无法自动研判'); return; }
    if (triageMap[group.alarmId]?.state === 'running') return;
    const priorHist = flywheel.byGroup?.get(group.key);
    const priorRec = priorHist?.lastAnalysis ?? priorHist?.lastRecord ?? null;
    const isRecheck = Boolean(priorRec?.id);
    patchGroup(group.alarmId, { state: 'running', open: false });
    inflightSet(group.alarmId, { state: 'running', startedAt: Date.now() });
    const startedAt = Date.now();
    const res = await callSodp(ctx, 'sodp_triage_alarm', { alarm_id: group.alarmId, max_raw_events: 3, enrich_iocs: true }, { timeoutMs: U23_TRIAGE_TIMEOUT });
    if (!res.ok) {
      patchGroup(group.alarmId, { state: 'idle' });
      inflightSet(group.alarmId, null);
      showToast(`${isRecheck ? '二次复查' : '一键研判'}失败（${shortAlarmId(group)}）：${res.errorHint ?? '远端执行失败'}`);
      return;
    }
    const triage = extractTriageVerdict(res.data);
    const intelTag = intelTags.get(group.srcIp)?.tag ?? '';
    const record = triageResultToRecord(group, triage, intelTag);
    if (isRecheck) {
      record.recheckOf = priorRec.id;
      record.sourceLabel = '值班台二次复查';
      record.time = '刚刚 (值班台二次复查)';
    }
    record.durationMs = Date.now() - startedAt;
    const archived = await appendHistory(ctx, record);
    onArchiveRecord?.(record);
    cacheTriageEvidence(group.alarmId, res.data); // 供「重试 LLM 定性」/历史详情跨 Tab 复用
    inflightSet(group.alarmId, null);
    patchGroup(group.alarmId, { state: 'done', open: true, triage, record, raw: res.data, llmRetrying: false, llmRetryError: undefined });
    showToast(`${shortAlarmId(group)} ${isRecheck ? '二次复查' : '一键研判'}完成：${triage.verdictLabel}（${(record.durationMs / 1000).toFixed(1)}s，已归档至分析历史${archived.ok ? '' : ' · 本地归档失败'}）`);
  }, [ctx, triageMap, intelTags, flywheel.byGroup, onArchiveRecord, patchGroup]);

  /**
   * 研判串行道：行内「一键研判」与「一键研判当前列表」共用一条 FIFO——
   * 控制台同时只跑 1 条 sodp_triage_alarm，后续点击置 queued 排队等待
   *（多入口 LLM 争抢仍由 lib/llm-verdict.js 闸门兜底：agent 并行工具调用、
   * 二次复查等非本队列路径不受影响）。
   */
  const triageLaneRef = useRef({ running: false, queue: [] });
  const drainTriageLane = useCallback(async () => {
    const lane = triageLaneRef.current;
    if (lane.running) return;
    lane.running = true;
    setBatchRunning(true);
    try {
      while (lane.queue.length > 0) {
        const g = lane.queue.shift();
        showToast(`研判中（${shortAlarmId(g)}）${lane.queue.length > 0 ? ` · 队列余 ${lane.queue.length}` : ''}`);
        await runTriage(g);
      }
    } finally {
      lane.running = false;
      setBatchRunning(false);
    }
  }, [runTriage]);
  const enqueueTriage = useCallback((groups) => {
    const lane = triageLaneRef.current;
    let added = 0;
    for (const g of Array.isArray(groups) ? groups : [groups]) {
      if (!g?.alarmId) continue;
      const st = triageMap[g.alarmId]?.state;
      if (st === 'running' || st === 'queued' || st === 'done') continue;
      patchGroup(g.alarmId, { state: 'queued', open: false });
      inflightSet(g.alarmId, { state: 'queued', queuedAt: Date.now() });
      lane.queue.push(g);
      added += 1;
    }
    if (added > 0) void drainTriageLane();
  }, [triageMap, patchGroup, drainTriageLane]);

  // 页面重开恢复在途标记：running 的原调用与结果随页面销毁（服务端即便跑完也因
  // appendHistory 在调用侧而无归档），不能显示真「研判中」——改置「排队中」，等其外层
  // 预算过期（避免与服务端仍在跑的旧调用并发同一告警）后自动重新入队续跑；queued 从未
  // 真正执行，与预算已过期的 running 一起由下方列表就绪 effect 立即重新入队。
  const groupsRef = useRef([]);
  groupsRef.current = queue.groups;
  const drainRef = useRef(drainTriageLane);
  drainRef.current = drainTriageLane;
  const inflightRestoredRef = useRef(false);
  useEffect(() => {
    if (inflightRestoredRef.current) return;
    inflightRestoredRef.current = true;
    const saved = inflightReadAll();
    const now = Date.now();
    const timers = [];
    for (const [alarmId, m] of Object.entries(saved)) {
      const at = Number(m?.startedAt ?? m?.queuedAt ?? 0);
      if (at <= 0 || now - at > TRIAGE_INFLIGHT_STALE_MS) { inflightSet(alarmId, null); continue; }
      if (m.state !== 'running') continue; // queued 与预算已过期的 running 交给列表就绪后的恢复 effect
      const remain = at + U23_TRIAGE_TIMEOUT + TRIAGE_RUNNING_GRACE_MS - now;
      if (remain <= 0) continue;
      patchGroup(alarmId, { state: 'queued', open: false });
      timers.push(setTimeout(() => {
        const cur = groupsRef.current.find((x) => x?.alarmId && String(x.alarmId) === alarmId);
        if (!cur) { inflightSet(alarmId, { state: 'queued', queuedAt: at }); patchGroup(alarmId, { state: 'idle' }); return; }
        triageLaneRef.current.queue.push(cur); // 占位已是 queued，直接进 FIFO 尾部续跑
        void drainRef.current();
      }, remain));
    }
    return () => timers.forEach(clearTimeout);
  }, [patchGroup]);

  const inflightResumedRef = useRef(false);
  useEffect(() => {
    if (inflightResumedRef.current || queue.groups.length === 0) return;
    inflightResumedRef.current = true;
    const saved = inflightReadAll();
    const now = Date.now();
    const resume = queue.groups.filter((g) => {
      const m = g?.alarmId ? saved[g.alarmId] : null;
      if (!m) return false;
      if (m.state === 'queued') return true;
      if (m.state !== 'running') return false;
      const at = Number(m.startedAt ?? 0);
      if (at <= 0 || now - at > TRIAGE_INFLIGHT_STALE_MS) return false;
      if (at + U23_TRIAGE_TIMEOUT + TRIAGE_RUNNING_GRACE_MS - now > 0) return false; // 预算内 → 上面 effect 已置排队等续跑
      inflightSet(g.alarmId, { state: 'queued', queuedAt: at });
      return true;
    });
    if (resume.length > 0) {
      enqueueTriage(resume);
      showToast(`页面重开：已恢复 ${resume.length} 条中断的研判队列`);
    }
  }, [queue.groups, enqueueTriage]);

  /**
   * 「重试 LLM 定性」：把首轮已聚合证据原样回传（args.evidence 直传），工具跳过平台取证只跑
   * Stage 5 LLM 定性；无会话缓存证据（历史老记录）时整单重跑，与历史页 runHistoryLlmRetry 同口径。
   * targetRecord 指定回写的归档记录（当前展示的那条），拿到结论后经 sodp/historyUpdate 回写；
   * 重试对象即本组会话研判记录时同步会话结论卡，否则由 refreshKey 驱动归档/飞轮源重拉。
   */
  const runLlmRetry = useCallback(async (group, targetRecord) => {
    const alarmId = String(group?.alarmId ?? '');
    const entry = triageMap[alarmId];
    const base = targetRecord ?? entry?.record;
    if (!alarmId || !base?.id || entry?.llmRetrying) return;
    patchGroup(alarmId, { llmRetrying: true, llmRetryError: undefined });
    const res = await callLlmVerdictRetry(ctx, alarmId, entry?.raw ?? llmEvidenceCache.get(alarmId));
    if (!res.ok) {
      patchGroup(alarmId, { llmRetrying: false, llmRetryError: res.errorHint ?? '远端执行失败' });
      showToast(`LLM 定性重试失败（${shortAlarmId(group)}）：${res.errorHint ?? '远端执行失败'}`);
      return;
    }
    const triage = extractTriageVerdict(res.data);
    cacheTriageEvidence(alarmId, res.data);
    const record = Object.assign({ ...base }, llmRetryPatch(base, triage));
    const { id: _id, ts: _ts, time: _time, ...patch } = record;
    const archived = await updateHistory(ctx, record.id, patch);
    onArchiveRecord?.(record);
    patchGroup(alarmId, entry?.record && String(entry.record.id) === String(record.id)
      ? { llmRetrying: false, triage, record, raw: res.data }
      : { llmRetrying: false, raw: res.data });
    showToast(triage.llmFailed
      ? `${shortAlarmId(group)} LLM 定性重试仍未产出（可稍后再试）`
      : `${shortAlarmId(group)} LLM 定性重试完成：${triage.verdictLabel}（已更新归档记录${archived.ok ? '' : ' · 归档回写失败'}）`);
  }, [ctx, triageMap, onArchiveRecord, patchGroup]);

  /** 「重试 LLM 定性」行内入口参数：与 HistoryTab.llmRetryProps 同口径（记录定位告警 + 归档 id 即可重试）。 */
  const llmRetryProps = useCallback((view, record) => {
    const alarmId = Array.isArray(view?.alarmCtx?.alarmIds) ? view.alarmCtx.alarmIds[0] : undefined;
    const key = String(alarmId ?? '');
    return {
      onLlmRetry: alarmId && view?.id ? () => void runLlmRetry({ alarmId: key }, record) : undefined,
      llmRetrying: key ? triageMap[key]?.llmRetrying === true : false,
      llmRetryError: key ? triageMap[key]?.llmRetryError : undefined,
    };
  }, [runLlmRetry, triageMap]);

  /** 「一键研判当前列表」：筛选后前 10 个 idle 组全部推入串行道（逐条执行，后续点击同入队）。 */
  const runBatch = useCallback(() => {
    const targets = filtered.filter((g) => (triageMap[g.alarmId]?.state ?? 'idle') === 'idle' && g.alarmId).slice(0, U23_BATCH_SIZE);
    if (targets.length === 0) { showToast('当前列表无可入队的待研判组'); return; }
    enqueueTriage(targets);
  }, [filtered, triageMap, enqueueTriage]);

  const totalLabel = Number.isFinite(Number(queue.total)) ? Number(queue.total).toLocaleString('en-US') : '未知';

  // 等级/关键词已下服务端（返回即过滤后页），自动续载不再为其暂停；仅 iocOnly 仍纯前端
  // 过滤，命中行可能凑不满一页，此时暂停自动续载（避免为凑匹配行无界翻页），表尾保留手动「加载更多」。
  const filtersActive = iocOnly || judge !== 'all';
  const loadSentinelRef = useRef(null);
  useEffect(() => {
    const node = loadSentinelRef.current;
    if (!node || !queue.hasMore || filtersActive || typeof IntersectionObserver === 'undefined') return undefined;
    const observer = new IntersectionObserver((entries) => {
      if (entries.some((e) => e.isIntersecting)) queue.loadMore();
    }, { rootMargin: `0px 0px ${U23_LOAD_AHEAD_PX}px 0px` });
    observer.observe(node);
    return () => observer.disconnect();
  }, [queue.hasMore, queue.loadMore, filtersActive, filtered.length]);

  const queueRefreshing = queue.loadingMore && queue.pagesDone === 0 && queue.rows.length > 0;
  return h('section', null,
    queueRefreshing
      ? h('div', { style: { display: 'flex', alignItems: 'center', gap: 8, marginBottom: 10, padding: '6px 12px', borderRadius: 8, fontSize: 12, background: T.card, border: `1px solid ${T.border}`, color: T.ink2 } },
          h(Spinner, { size: 11 }),
          h('span', null, '后台刷新中，当前为缓存快照'))
      : null,
    h(FilterBar, null,
      h('div', { style: { display: 'flex', gap: 8, alignItems: 'center', flex: '1 0 100%' } },
        h('div', { style: { flex: 1, minWidth: 0 } },
          h(TextInput, { value: keyword, onChange: setKeyword, width: '100%', minWidth: 0, placeholder: '搜索告警 ID、威胁名、源/目的 IP、客户…' })),
        h(Btn, {
          tone: 'primary', sm: true, disabled: batchRunning || (queue.phase === 'loading' && queue.rows.length === 0), onClick: () => void runBatch(),
        }, batchRunning ? '研判中…' : '一键研判当前列表'),
        h(Btn, {
          sm: true,
          onClick: () => onAskSession({
            title: `批量研判${rangeLabel}待处置告警`,
            prompt: `请调用 sodp_triage_pending_alarms 拉取${rangeLabel}未处置告警（disposition_status=pending，start_time=${u23StartTime(range)}），按威胁等级与聚合次数去重并富化公网源 IP 情报，给出优先处置清单`,
          }),
        }, '对话式批量巡检 →'),
      ),
      h('div', { style: { display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap', flex: '1 0 100%' } },
        [['all', '全部等级'], ['crit', '严重'], ['high', '高危'], ['med', '中危']].map(([key, label]) => h(Chip, {
          key, active: sev === key, onClick: () => setSev(key),
        }, label)),
        h(SelectBox, {
          value: judge, onChange: setJudge,
          title: '按本地研判归档判定（近 7 天）：未研判=无记录；需复判=未定性或研判后同组又进新告警；已研判=最新结论已定性且覆盖最新告警',
          options: [
            { value: 'all', label: '研判：不限' },
            { value: 'untriaged', label: '研判：未研判' },
            { value: 'stale', label: '研判：需复判' },
            { value: 'triaged', label: '研判：已研判' },
          ],
        }),
        h('label', { style: { display: 'inline-flex', alignItems: 'center', gap: 5, fontSize: 12, color: T.ink2, cursor: 'pointer' } },
          h('input', { type: 'checkbox', checked: iocOnly, onChange: (e) => setIocOnly(e.target.checked) }),
          '仅看命中威胁情报'),
      ),
    ),
    queue.phase === 'loading' && queue.rows.length === 0
      ? h(QueueSkeleton, { rangeLabel })
      : queue.phase === 'error' && queue.rows.length === 0
        ? h(Card, { title: '待处置告警队列加载失败（连接异常）', style: { textAlign: 'center' } },
          h('div', { style: { color: T.crit, fontSize: 12.5, marginBottom: 10 } }, queue.errorHint ?? '远端执行失败'),
          h(Btn, { sm: true, onClick: () => void queue.refresh() }, '重试'))
        : queue.groups.length === 0
          ? h(Card, {
            title: `平台当前没有待处置（pending）告警（${rangeLabel}）`,
            style: { textAlign: 'center', color: T.ink3, padding: 30 },
            hint: '值班台只展示 disposition_status=pending 的告警；处置中 / 已处置 / 已忽略的告警不进入本队列，可用 Tab4 FQL 速查按状态检索。',
          },
            h(Btn, { sm: true, onClick: () => void queue.refresh() }, '↻ 重新检查队列'))
          : h(Card, {
            title: `${rangeLabel}待处置聚合告警队列（数据源：sodp_alarm_search · disposition_status=pending）`,
            hint: `按「源 IP + 目的资产 + 威胁名称」聚合去重 · 按最新告警时间倒序展示 · 每批加载最新 ${U23_PAGE_SIZE} 条，滚动至末尾约 10 行前自动续载 · 公网攻击源自动并发富化威胁情报 · 点击告警名展开详情 · 每 ${U23_POLL_MS / 60000} 分钟自动后台刷新`,
            right: h('div', { style: { display: 'flex', flexDirection: 'column', alignItems: 'flex-end', gap: 4 } },
              h(Tag, { tone: 'info' }, `待处置聚合组 ${filtered.length} 组 · 已加载最新 ${queue.rows.length} 条（平台待处置 total ${totalLabel}）`),
              flywheel.stats && flywheel.stats.total > 0
                ? h('span', {
                    style: { fontSize: 11, color: T.ink3 },
                    title: '研判飞轮：近 7 天本地归档聚合 · 误报率=确认误报÷已定性记录 · 改判率=同聚合组复判结论翻转的组÷复判组数 · 历史结论已回填各行「历史:」提示',
                  },
                  `研判飞轮 · 归档 ${flywheel.stats.total} 条 · 误报率 ${pctRate(flywheel.stats.fpRate)} · 改判率 ${pctRate(flywheel.stats.overturnRate)}（复判 ${flywheel.stats.repeatGroups} 组）`)
                : null),
          },
            h('table', { style: { width: '100%', borderCollapse: 'collapse', fontSize: 12.5 } },
              h('thead', null, h('tr', null, ['告警 ID', '威胁名称', '等级', '所属客户租户', '攻击源 IP → 目的资产 IP', '最新告警', '快捷研判'].map((label) => h('th', {
                key: label, style: { textAlign: 'left', color: T.ink3, fontWeight: 500, padding: '7px 8px', borderBottom: `1px solid ${T.border}`, whiteSpace: 'nowrap' },
              }, label)))),
              h('tbody', null,
                filtered.length === 0
                  ? h('tr', null, h('td', { colSpan: 7, style: { textAlign: 'center', color: T.ink3, padding: 24 } }, '当前筛选条件下暂无待处置告警'))
                  : filtered.flatMap((g) => {
                    const entry = triageMap[g.alarmId] ?? { state: 'idle', open: false };
                    const det = detailMap[detailKey(g)] ?? { open: false, phase: 'idle' };
                    // 最新研判记录：会话内研判（record.ts 为归档时刻）与飞轮归档组内最近一次
                    // 真实研判（lastAnalysis，不含标记误报/忽略等操作归档）取较新者；组内从未
                    // 研判过才回退 lastRecord 展示操作流水。处置态由 alarmMarkState 单独表达。
                    const histEntry = flywheel.byGroup?.get(g.key);
                    const judgeRec = (() => {
                      const session = entry.state === 'done' && entry.record ? entry.record : null;
                      const sessionTs = session ? historyTs(session.ts) : 0;
                      const histRec = histEntry?.lastAnalysis ?? histEntry?.lastRecord ?? null;
                      const histTs = historyTs(histRec?.ts);
                      if (session && (!histRec || sessionTs >= histTs)) return session;
                      return histRec ?? session;
                    })();
                    const judgeView = judgeRec ? historyRecordToView(judgeRec) : null;
                    const alarmMarkState = latestAlarmMark(histEntry?.seq);
                    const mainRow = h('tr', { key: g.alarmId || g.key },
                      h('td', { style: tdStyle() },
                        h('div', {
                          onClick: () => toggleDetail(g),
                          title: det.open ? '点击收起告警详情' : '点击展开告警详情',
                          style: { display: 'flex', alignItems: 'center', gap: 6, color: T.ink1, cursor: 'pointer', fontFamily: 'ui-monospace, Menlo, monospace', whiteSpace: 'nowrap' },
                        },
                          h('span', { style: { color: T.ink3, fontSize: 10, width: 10, flexShrink: 0 } }, det.open ? '▾' : '▸'),
                          h('b', {
                            title: g.alarmId,
                            style: { textDecoration: 'underline', textDecorationStyle: 'dotted', textUnderlineOffset: 3 },
                          }, shortAlarmId(g) || '—'))),
                      h('td', {
                        onClick: () => toggleDetail(g),
                        style: { ...tdStyle(), cursor: 'pointer', maxWidth: 260 },
                      },
                        h('div', { style: { display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap', minWidth: 0 } },
                          h('span', {
                            title: g.threatName,
                            style: { color: T.ink1, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', maxWidth: 180, flexShrink: 1, minWidth: 0 },
                          }, g.threatName),
                          entry.state === 'done' && entry.triage ? h(Tag, { tone: entry.triage.tone }, `AI${entry.triage.llmModel ? '·LLM' : ''}: ${entry.triage.verdictLabel}`) : null,
                          (() => {
                            const hist = flywheel.byGroup?.get(g.key);
                            if (!hist) return null;
                            return h(Tag, {
                              tone: hist.changed ? 'high' : (U23_VERDICT_TONES[hist.lastVerdict] ?? 'dim'),
                              title: flywheelHintTitle(hist),
                            }, `历史:${U23_VERDICT_LABELS[hist.lastVerdict] ?? hist.lastVerdict}${hist.count > 1 ? `×${hist.count}` : ''}${hist.changed ? '↺' : ''}`);
                          })()),
                        h('div', {
                          title: g.rule ? `命中规则 ${g.rule}（点击数字 sid 查看规则内容）` : '',
                          style: { fontSize: 11, color: T.ink3, fontFamily: 'ui-monospace, Menlo, monospace', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', maxWidth: 240 },
                        }, h(RuleIdText, { value: g.rule, onLookupRule }))),
                      h('td', { style: tdStyle() }, h(SevTag, { sev: g.sevKey })),
                      h('td', { style: tdStyle() }, g.customerName),
                      h('td', { style: { ...tdStyle(), fontFamily: 'ui-monospace, Menlo, monospace' } }, `${g.srcIp} → ${g.dstIp}`),
                      h('td', { style: { ...tdStyle(), color: T.ink2, fontVariantNumeric: 'tabular-nums' } }, formatRelative(g.alarmTime)),
                      h('td', { style: tdStyle() },
                        h('div', { style: { display: 'flex', gap: 6, flexWrap: 'wrap' } },
                          entry.state === 'running'
                            ? h(Btn, { sm: true, disabled: true }, '研判中…')
                            : entry.state === 'queued'
                              ? h(Btn, { sm: true, disabled: true }, '排队中…')
                              : entry.state === 'done'
                                ? h(Btn, { sm: true, onClick: () => patchGroup(g.alarmId, { open: !entry.open }) }, entry.open ? '收起结论' : '查看结论')
                                : h(Btn, {
                                    sm: true, tone: 'primary', disabled: !g.alarmId,
                                    title: judgeRec ? '本地已有本组分析记录：按同源口径重跑 sodp_triage_alarm 复查' : undefined,
                                    onClick: () => enqueueTriage(g),
                                  }, judgeRec ? '二次复查' : '一键研判'),
                          h(Btn, {
                            sm: true,
                            onClick: () => onAskSession({
                              title: `溯源告警 ${shortAlarmId(g)}`,
                              prompt: `请调用 sodp_triage_alarm 对聚合告警 ${g.alarmId}（${g.threatName}，${g.srcIp} -> ${g.dstIp}）进行深度溯源，检查原始报文载荷、IDS 规则与攻击源情报，判定是否为真实攻击`,
                              // 卡 U3.4：已研判过的组带上归档记录 id，新会话 id 会自动回写关联
                              recordId: entry.record?.id,
                            }),
                          }, '对话溯源 →'),
                          !isPrivateIp(g.srcIp) && g.srcIp !== '-'
                            ? h(Btn, { sm: true, onClick: () => onQuickHunt(g.srcIp) }, '情报')
                            : null,
                        )),
                    );
                    const expandRow = det.open
                      ? h('tr', { key: `${detailKey(g)}-expand` },
                        h('td', {
                          colSpan: 7,
                          style: { background: T.cardAlt, padding: '10px 16px', borderLeft: `3px solid ${T.border}`, borderBottom: `1px solid ${T.borderSubtle}`, wordBreak: 'break-all' },
                        },
                          h('div', { style: { display: 'flex', alignItems: 'center', gap: 8, marginBottom: 6, flexWrap: 'wrap' } },
                            h(Tag, { tone: 'info' }, '告警详情'),
                            h('span', { style: { fontSize: 12, color: T.ink3 } },
                              det.phase === 'loading' ? '正在拉取 sodp_alarm_detail …'
                                : det.phase === 'ready' && det.data ? `数据源：sodp_alarm_detail（${det.cached ? '缓存' : '实时拉取'}）`
                                : det.phase === 'error' ? `sodp_alarm_detail 拉取失败（${det.errorHint}），以下为聚合采样字段`
                                : '数据源：sodp_alarm_search 聚合行（无 alarm_id，未拉详情）'),
                            det.phase === 'error' ? h(Btn, { sm: true, onClick: () => void loadDetail(g) }, '重试') : null),
                          judgeView
                            ? h('div', { style: { marginBottom: 10, padding: '10px 12px', background: T.card, border: `1px solid ${T.border}`, borderRadius: 8 } },
                              h('div', { style: { display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap', marginBottom: 8, fontSize: 12 } },
                                h('span', { style: { color: T.ink3 } }, '最新研判'),
                                h(Tag, { tone: judgeView.tone }, judgeView.verdictLabel),
                                h('span', { style: { color: T.ink3, fontSize: 11.5 } }, judgeView.time),
                                alarmMarkState
                                  ? h(Tag, { tone: 'info', title: '平台告警处置状态（人工标记/建单绑定，不覆盖研判结论）' }, alarmMarkState === 'processing' ? '处置中' : alarmMarkState === 'false_positive' ? '已标记误报' : '已标记忽略')
                                  : null),
                              h(ArchiveRecordDetail, { item: judgeView, writeAllowed, askReady, onOpenCase: openCase, onAskRecord: onAskSession, onAppendIncident, onCreateIncident, onRecheck, alarmMark: alarmMarkState, markUI: markCtl.markUI, onArmMark: markCtl.armMark, onRunMark: markCtl.runMark, onLookupRule,
                                // 「重试 LLM」内联入口与「AI研判历史」同口径（缓存证据直传，老记录整单重跑）
                                ...llmRetryProps(judgeView, judgeRec) }))
                            : null,
                          det.phase === 'loading'
                            ? h('div', { style: { display: 'flex', flexDirection: 'column', gap: 6, padding: '2px 0' } },
                              Array.from({ length: 3 }, (_, idx) => h(Sk, { key: idx, w: `${88 - idx * 14}%`, h: 14, delay: idx * 0.12 })))
                            : (() => {
                              const view = alarmDetailView(g, det.data);
                              return h('div', null,
                                h(TriageFieldsGrid, { fields: view.fields, onLookupRule }),
                                view.sameIds ? h('div', { style: { marginTop: 8, fontSize: 12, color: T.ink3 } }, `同组聚合告警 ID：${view.sameIds}`) : null,
                                view.description ? h('div', { style: { marginTop: 8, fontSize: 12.5, color: T.ink2, lineHeight: 1.55 } }, h('b', null, '告警描述：'), view.description) : null,
                                view.payload ? h('pre', { style: { whiteSpace: 'pre-wrap', wordBreak: 'break-all', fontSize: 11.5, color: T.ink2, background: T.card, border: `1px solid ${T.border}`, borderRadius: 6, padding: '8px 10px', maxHeight: 320, overflow: 'auto', margin: '8px 0 0', fontFamily: 'ui-monospace, Menlo, monospace' } }, view.payload) : null);
                            })(),
                        ))
                      : null;
                    // 「查看结论」展开行：研判内容与「AI研判历史」展开卡同一渲染
                    //（ArchiveRecordDetail 单源：来源/调用链 + 研判三段/报告 + 载荷样本 + 操作条，含「重试 LLM」内联入口）
                    const detailRow = entry.state === 'done' && entry.open && judgeView
                      ? h('tr', { key: `${g.alarmId}-detail` },
                        h('td', {
                          colSpan: 7,
                          style: { background: T.cardAlt, padding: '12px 16px', borderLeft: `3px solid ${T.accent}`, borderBottom: `1px solid ${T.borderSubtle}`, wordBreak: 'break-all' },
                        },
                          h(ArchiveRecordDetail, {
                            item: judgeView, writeAllowed, askReady, onOpenCase: openCase, onAskRecord: onAskSession,
                            onAppendIncident, onCreateIncident, onRecheck,
                            alarmMark: alarmMarkState,
                            markUI: markCtl.markUI, onArmMark: markCtl.armMark, onRunMark: markCtl.runMark, onLookupRule,
                            ...llmRetryProps(judgeView, judgeRec),
                          })))
                      : null;
                    return [mainRow, expandRow, detailRow].filter(Boolean);
                  }),
                filtered.length > 0 && (queue.hasMore || queue.loadingMore || queue.errorHint)
                  ? h('tr', { key: '__queue_load_sentinel', ref: loadSentinelRef },
                      h('td', { colSpan: 7, style: { textAlign: 'center', padding: '12px 8px', color: T.ink3, fontSize: 12 } },
                        queue.loadingMore
                          ? '正在加载告警…'
                          : queue.errorHint
                            ? h('span', null, `加载更多失败：${queue.errorHint} `,
                                h(Btn, { sm: true, onClick: () => queue.loadMore() }, '重试'))
                            : h('span', null,
                                filtersActive ? '筛选生效中，自动续载已暂停 ' : '滚动至末尾自动加载，或 ',
                                h(Btn, { sm: true, onClick: () => queue.loadMore() }, '加载更多'))))
                  : filtered.length > 0
                    ? h('tr', { key: '__queue_load_end' },
                        h('td', { colSpan: 7, style: { textAlign: 'center', padding: '12px 8px', color: T.ink3, fontSize: 12 } }, '已加载全部待处置告警'))
                    : null),
            ),
          ),
  );
}
// ============================================================================
// dev/u25-history.js — 卡 U2.5：Tab3 分析历史档案（client 侧片段，整文件即插即用）
//
// 用法（由 lead 执行，本片段不改 client.js）：
//   1. 把本文件全部内容粘贴进 client.js 模块工厂闭包（替换现版 HistoryTab，
//      现版约 1102-1193 行），函数声明提升，粘贴位置无需严格对齐依赖顺序。
//   2. 删除 MOCK_HISTORY 常量（约 182-232 行，§4.2 壳数据分离铁律）。
//   3. ConsoleWorkbench 接线变更见文件尾注释。
//
// 依赖（均为 client.js 闭包既有名，不得在本文件 import）：
//   h, useState, useEffect, useCallback
//   T, TAG_TONES, SEV_BY_KEY
//   Card, Btn, Tag, SevTag, Chip, FilterBar, TextInput, SelectBox, EvidenceBox
//   callSodp(ctx, tool, args, {timeoutMs}) → { ok, data, errorHint }
//   listHistory(ctx, filters)             → { ok, data: records[], errorHint }
//   showToast(message)
//
// 数据契约（2026-12-08 实测）：
//   - 本地：lib/history-store.js 记录 { id, ts, title, severity, verdict,
//     source, targetType, targetId, sessionId?, summary, evidence, toolCalls }，
//     容忍 U2.4 归档写入的多余字段 attacker/victim/tenant/sevKey/intelTag/
//     writtenBackAt/advice/payload（告警原始 payload 的 base64 原文）。
// ============================================================================

// ---- 视图层常量 ----

/** 定性结论 → 卡片徽标文案（本地记录缺失 verdict 时归 unknown）。 */
const HISTORY_VERDICT_LABELS = {
  threat: '真实威胁 · 需处置',
  blocked: '已拦截 · 观测级',
  fp: '确认误报',
  unknown: '待定性',
  ignored: '已忽略',
};

/** 威胁等级数字 → sev key（1=严重 2=高危 3=中危 4=低危，与 sodp_alarm_search 对齐）。 */
const HISTORY_SEV_NUM_TO_KEY = { 1: 'crit', 2: 'high', 3: 'med', 4: 'low' };
/** 筛选 chip sev key → 归档 severity 数字（listHistory 服务端 severity 过滤参数）。 */
const HISTORY_SEV_KEY_TO_NUM = { crit: 1, high: 2, med: 3, low: 4 };
/** 历史档案每批渲染行数：本地归档已全量入内存，按页切片懒渲染（对齐值班台 U23_PAGE_SIZE 交互）。 */
const HISTORY_PAGE_SIZE = 20;

/** 平台报告 type → 定性徽标文案；未知 type 原文展示。 */
const REPORT_TYPE_LABELS = { daily: '日报', weekly: '周报', monthly: '月报', quarterly: '季报' };

/** 宽容解析时间值为毫秒时间戳（number / 数字串 / 日期串），不可解析返回 0。 */
function historyTs(value) {
  if (typeof value === 'number' && Number.isFinite(value)) return value;
  if (typeof value === 'string' && value.trim()) {
    const numeric = Number(value);
    if (Number.isFinite(numeric)) return numeric;
    const parsed = Date.parse(value);
    if (Number.isFinite(parsed)) return parsed;
  }
  return 0;
}

/** 毫秒时间戳 → 'MM-DD HH:mm'（本地时区）；无效输入或 0（historyTs 失败哨兵）返回 '-'。 */
function formatHistoryTime(ts) {
  if (!Number.isFinite(ts) || ts <= 0) return '-';
  const date = new Date(ts);
  if (!Number.isFinite(date.getTime())) return '-';
  const two = (n) => String(n).padStart(2, '0');
  return `${two(date.getMonth() + 1)}-${two(date.getDate())} ${two(date.getHours())}:${two(date.getMinutes())}`;
}

/**
 * 本地 history-store 记录 → 历史卡片视图（mockup HISTORY_DATA 行结构）。
 * @param {object} record lib/history-store.js 行（容忍多余字段）
 */
function historyRecordToView(record) {
  const r = record ?? {};
  const sevKey = typeof r.sevKey === 'string' && SEV_BY_KEY[r.sevKey]
    ? r.sevKey
    : (HISTORY_SEV_NUM_TO_KEY[Number(r.severity)] ?? 'low');
  const verdict = typeof r.verdict === 'string' && r.verdict ? r.verdict : 'unknown';
  return {
    id: r.id,
    ts: historyTs(r.ts),
    time: formatHistoryTime(historyTs(r.ts)),
    sev: sevKey,
    sevLabel: SEV_BY_KEY[sevKey]?.label ?? '低危',
    verdict,
    verdictLabel: HISTORY_VERDICT_LABELS[verdict] ?? HISTORY_VERDICT_LABELS.unknown,
    source: 'agent',
    sourceLabel: r.sourceLabel || '本地 Agent 研判',
    writtenBack: !!r.writtenBackAt,
    tenant: r.tenant || r.targetId || '-',
    title: r.title,
    summary: r.summary,
    attacker: r.attacker || '-',
    victim: r.victim || '-',
    tools: Array.isArray(r.toolCalls) ? r.toolCalls : [],
    evidence: typeof r.evidence === 'string' ? r.evidence : (r.evidence || []).join('\n'),
    advice: r.advice || '-',
    llmModel: typeof r.llmModel === 'string' && r.llmModel ? r.llmModel : undefined,
    tone: r.tone ?? U23_VERDICT_TONES[r.verdict] ?? 'dim',
    fields: Array.isArray(r.fields) ? r.fields : undefined,
    process: Array.isArray(r.process) ? r.process : undefined,
    alarmDetail: r.alarmDetail && typeof r.alarmDetail === 'object' ? r.alarmDetail : undefined,
    // 七段式研判报告（INCIDENT_CREATE_STANDARD）：历史卡 ④ 段渲染 + 建单预填切片数据源
    report: typeof r.report === 'string' && r.report.trim() ? r.report : undefined,
    riskLevel: typeof r.riskLevel === 'string' && r.riskLevel ? r.riskLevel : undefined,
    incidentLevel: Number.isInteger(r.incidentLevel) ? r.incidentLevel : undefined,
    reportSource: typeof r.reportSource === 'string' ? r.reportSource : undefined,
    // 归档入库的告警 payload（base64 原文；旧记录可能无此字段）
    payload: typeof r.payload === 'string' && r.payload ? r.payload : undefined,
    sessionId: r.sessionId,
    // 卡 U3.5：创建事件 / 回写所需的目标与告警上下文
    targetId: r.targetId,
    targetType: r.targetType,
    incidentId: r.incidentId,
    alarmCtx: r.alarmCtx && typeof r.alarmCtx === 'object' ? r.alarmCtx : undefined,
    // 二次复查沿用原聚合组（复判/改判率口径）与原始情报标签
    groupKey: r.groupKey,
    intelTag: r.intelTag,
    // 平台告警处置标记快照（标记误报/忽略/撤销的操作记录、建单/追加绑定 patch 所带）
    markStatus: typeof r.markStatus === 'string' ? r.markStatus : undefined,
    // 就地 patch 类快照的写入时刻（记录 ts 仍是归档时刻，时序比较须用 markStatusAt）
    markStatusAt: Number.isFinite(r.markStatusAt) ? r.markStatusAt : undefined,
  };
}

/**
 * 归档组（记录/视图数组，或飞轮 seq 项）→ 最近一次平台告警处置状态快照：
 * 'false_positive'|'ignored'|'processing'|null；'pending'（撤销记录）视为未处置。
 * 'processing'（处置中）由建单/追加到事件的绑定 patch 写入（markStatusAt=绑定时刻）。
 * 时序按 markStatusAt 优先、记录 ts 兜底——就地 patch 的记录 ts 是归档时刻，
 * 早于绑定时刻，直接用 ts 会被组内更早的标记/撤销记录盖住真实状态。
 */
function latestAlarmMark(items) {
  let mark = null; let markTs = -Infinity;
  for (const it of items ?? []) {
    const m = it?.markStatus ?? it?.record?.markStatus;
    if (m !== 'false_positive' && m !== 'ignored' && m !== 'pending' && m !== 'processing') continue;
    const ts = Number(it?.markStatusAt ?? it?.record?.markStatusAt ?? it?.ts ?? it?.record?.ts) || 0;
    if (ts >= markTs) { markTs = ts; mark = m; }
  }
  return mark === 'pending' ? null : mark;
}

/**
 * 卡 U2.5：本地归档 hook（单源：本地 history-store；平台 sodp_report_list 源已按需求移除）。
 * 错误语义：读取失败 → phase='error'；refreshKey 变化或 refresh() 时重拉。
 * 筛选条件下沉 listHistory 服务端过滤（filters 变化即重查）；研判飞轮另走全量拉取、不随筛选变。
 * @param {{ keyword?:string, severity?:number|string, verdict?:string }} [filters] 透传 history-store list()
 * @returns {{ phase:'loading'|'ok'|'error', views:object[], localError:(string|undefined), flywheel:(object|null), refresh:Function }}
 */
function useHistoryArchive(ctx, refreshKey, filters = {}) {
  const [nonce, setNonce] = useState(0);
  const filterSig = JSON.stringify(filters ?? {});
  const [state, setState] = useState(() => {
    const hit = wbGet('wb:history:v2');
    return hit ? { phase: hit.data.phase, views: hit.data.views, localError: hit.data.localError, flywheel: hit.data.flywheel ?? null } : { phase: 'loading', views: [], localError: undefined, flywheel: null };
  });

  // 研判飞轮：全量口径（误报率/改判率统计不随列表筛选变化），仅随 refreshKey/refresh 重拉。
  useEffect(() => {
    let cancelled = false;
    (async () => {
      const res = await listHistory(ctx, { limit: 500 });
      if (cancelled) return;
      const flywheel = res?.ok === true && Array.isArray(res.data) ? buildVerdictFlywheel(res.data) : null;
      setState((cur) => ({ ...cur, flywheel }));
    })();
    return () => { cancelled = true; };
  }, [ctx, refreshKey, nonce]);

  // 列表视图：keyword/severity/verdict 下沉到 history-store 查询，filterSig 变化即重拉（过期快照先回放）。
  useEffect(() => {
    let cancelled = false;
    const sig = `${refreshKey}|${nonce}|${filterSig}`;
    const hit = wbGet('wb:history:v2');
    if (hit && hit.fresh && hit.sig === sig) { setState((cur) => ({ ...cur, phase: hit.data.phase, views: hit.data.views, localError: hit.data.localError })); return () => { cancelled = true; }; }
    if (hit && hit.sig === sig) setState((cur) => ({ ...cur, phase: hit.data.phase, views: hit.data.views, localError: hit.data.localError })); // 过期：先回放
    else setState((cur) => ({ ...cur, phase: 'loading' }));
    (async () => {
      const localRes = await listHistory(ctx, { ...filters, limit: 500 });
      if (cancelled) return;
      const localError = localRes?.ok === true
        ? undefined
        : (localRes?.errorHint || '本地研判历史读取失败');
      const localViews = localRes?.ok === true && Array.isArray(localRes.data)
        ? [...localRes.data]
          .sort((a, b) => historyTs(b?.ts) - historyTs(a?.ts))
          .map(historyRecordToView)
        : [];
      const phase = localError ? 'error' : 'ok';
      const payload = { phase, views: localViews, localError };
      wbSet('wb:history:v2', payload, sig);
      if (!cancelled) setState((cur) => ({ ...cur, ...payload }));
    })();
    return () => { cancelled = true; };
  }, [ctx, refreshKey, nonce, filterSig]);
  const refresh = useCallback(() => setNonce((n) => n + 1), []);
  return { ...state, refresh };
}

/**
 * 归档研判记录展开详情：历史档案展开行与值班台告警详情「最新研判」共用的完整渲染——
 * 来源/调用链 meta + 结构化研判三段（process/fields，否则旧版证据网格）+ 载荷样本 + 操作按钮。
 * @param {{ item:object, writeAllowed:boolean, askReady?:boolean, onOpenCase?:Function,
 *          onAskRecord?:Function, onAppendIncident?:Function, onCreateIncident?:Function, onRecheck?:Function }} props
 */
/**
 * 「标记误报/标记忽略」arm/run 状态 hook（Tab 级使用：条件渲染的 ArchiveRecordDetail 内
 * 不可挂 hook——渲染探针按全局 hook 序号对账，条件子树内增减 hook 会错位）。
 * armed 槽位 `${recordId}:${markKey}`，4s 未二次点击自动解除；running 同槽位互斥。
 */
function useMarkAlarmStatus(onMarkStatus) {
  const [markUI, setMarkUI] = useState({ armed: null, running: null });
  const armTimerRef = useRef(0);
  const armMark = useCallback((item, key) => {
    const token = Date.now();
    armTimerRef.current = token;
    setMarkUI({ armed: `${item?.id ?? item?.targetId ?? 'rec'}:${key}`, running: null });
    setTimeout(() => { if (armTimerRef.current === token) setMarkUI({ armed: null, running: null }); }, 4000);
  }, []);
  const runMark = useCallback(async (item, key) => {
    const slotKey = `${item?.id ?? item?.targetId ?? 'rec'}:${key}`;
    armTimerRef.current = 0;
    setMarkUI({ armed: null, running: slotKey });
    await onMarkStatus?.(item, key);
    setMarkUI({ armed: null, running: null });
  }, [onMarkStatus]);
  return { markUI, armMark, runMark };
}

function ArchiveRecordDetail({ item, writeAllowed, askReady, onOpenCase, onAskRecord, onAppendIncident, onCreateIncident, onRecheck, alarmMark, markUI, onArmMark, onRunMark, onLlmRetry, llmRetrying, llmRetryError, onLookupRule }) {
  const summaryIsJson = typeof item?.summary === 'string' && item.summary.startsWith('{');
  // 标记/追加按钮作用域的告警 id 集（本组件保持无 hook：arm/run 状态由所属 Tab 托管，
  // 条件展开树内挂 hook 会破坏依赖全局 hook 序号的渲染探针）
  const markIds = (() => {
    const out = new Set();
    if (item?.targetType === 'alarm' && item?.targetId) out.add(String(item.targetId));
    for (const a of item?.alarmCtx?.alarmIds ?? []) out.add(String(a));
    return [...out];
  })();
  // 平台告警处置状态：组内最新标记快照（alarmMark）优先；无快照时回退研判归档的
  // 告警详情 disposition_status（处置中/误报/已忽略均为锁定或终态语义）。
  // 'processing'=处置中（已绑定事件）：创建事件/追加到事件/标记误报/标记忽略均不开放；
  // false_positive/ignored=已标记：仅开放对应「取消误报/取消忽略」。
  const snapshotMark = ['processing', 'false_positive', 'ignored'].includes(item?.alarmDetail?.disposition_status)
    ? item.alarmDetail.disposition_status : null;
  const alarmState = alarmMark ?? snapshotMark;
  // 归档 payload：与 alarmDetail.payload 同源时不重复展示（AlarmDetailBlock 已渲染）
  const payloadText = item?.payload && item.payload !== item.alarmDetail?.payload
    ? decodePayloadText(item.payload) : '';
  const payloadView = payloadText.length > 50000
    ? `${payloadText.slice(0, 50000)}\n…（已截断，原文共 ${payloadText.length} 字）`
    : payloadText;
  return h('div', null,
    h('div', { style: { display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap', fontSize: 11.5, color: T.ink3, marginBottom: 10 } },
      h('span', null, '来源：', h('b', null, item.sourceLabel)),
      h('span', null, '· 调用链：'),
      (item.tools ?? []).map((tool) => h('code', {
        key: tool, style: { background: T.card, border: `1px solid ${T.borderSubtle}`, padding: '1px 7px', borderRadius: 4, fontSize: 11.5, color: T.ink2 },
      }, tool))),
    summaryIsJson
      ? h('details', { style: { marginBottom: 10 } },
        h('summary', { style: { fontSize: 12, color: T.ink3, cursor: 'pointer' } }, '旧版记录：原始 JSON 快照（未含结构化结论，点开查看）'),
        h('pre', { style: { whiteSpace: 'pre-wrap', wordBreak: 'break-all', fontSize: 11.5, color: T.ink2, background: T.card, border: `1px solid ${T.border}`, borderRadius: 6, padding: '8px 10px', maxHeight: 180, overflow: 'auto', margin: '6px 0 0' } }, item.summary))
      : null,
    (Array.isArray(item.process) && item.process.length > 0) || (Array.isArray(item.fields) && item.fields.length > 0) || (typeof item.report === 'string' && item.report.trim())
      ? h(TriageThreeSections, { triage: item, onLlmRetry, llmRetrying, llmRetryError, onLookupRule })
      // 标记误报/忽略/撤销的操作归档（非研判）：只展示「处理结果」，证据链/建议两栏不渲染
      : (Array.isArray(item.tools) && item.tools.includes('sodp_alarm_update_status'))
        ? h(EvidenceBox, { title: '处理结果', style: { marginBottom: 12 } },
          h('p', { style: { color: T.ink2, lineHeight: 1.6, margin: 0 } }, item.summary || item.advice))
        : h('div', { style: { display: 'grid', gridTemplateColumns: '1.35fr 1fr', gap: 14, marginBottom: 12 } },
        h(EvidenceBox, { title: '核心证据链摘要' },
          (() => {
            const evText = String(item.evidence ?? '');
            if (evText.startsWith('{')) {
              return h('details', {},
                h('summary', { style: { fontSize: 12, color: T.ink3, cursor: 'pointer' } }, '旧版记录：原始 JSON 证据快照'),
                h('pre', { style: { whiteSpace: 'pre-wrap', wordBreak: 'break-all', fontSize: 11.5, color: T.ink2, margin: '6px 0 0' } }, evText));
            }
            const rows = evText.split('\n').filter(Boolean)
              .map((line) => { const m = line.match(/^([^\uff1a]{2,14})\uff1a(.+)$/); return m ? { label: m[1], value: m[2] } : null; })
              .filter(Boolean);
            if (rows.length >= 2) {
              return h('div', { style: { display: 'grid', gridTemplateColumns: 'max-content 1fr', gap: '3px 12px', fontSize: 12, alignItems: 'baseline' } },
                rows.flatMap((r) => [
                  h('span', { key: `${r.label}-k`, style: { color: T.ink3, whiteSpace: 'nowrap' } }, r.label),
                  h('span', { key: `${r.label}-v`, style: { color: T.ink2, wordBreak: 'break-all' } }, r.value),
                ]));
            }
            return h('pre', { style: { whiteSpace: 'pre-wrap', wordBreak: 'break-all', fontSize: 12, color: T.ink2, margin: 0, fontFamily: 'inherit' } }, evText);
          })()),
        h(EvidenceBox, { title: '处置建议与后续动作' },
          h('p', { style: { color: T.ink2, lineHeight: 1.6, margin: 0 } }, item.advice)),
      ),
    payloadView
      ? h('div', { style: { marginBottom: 12 } },
        h('div', { style: { fontSize: 12, color: T.ink3, marginBottom: 4 } }, '载荷样本（告警 payload · base64 解码）：'),
        h('pre', { style: { whiteSpace: 'pre-wrap', wordBreak: 'break-all', fontSize: 11.5, color: T.ink2, background: T.card, border: `1px solid ${T.border}`, borderRadius: 6, padding: '8px 10px', maxHeight: 320, overflow: 'auto', margin: 0, fontFamily: 'ui-monospace, Menlo, monospace' } }, payloadView))
      : null,
    h('div', { style: { display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' } },
      // 追加到事件：把告警绑定到平台已有事件（sodp_incident_append_alarms）；
      // 处置中/已标记态不开放（告警已脱离 pending 可操作域）
      writeAllowed && markIds.length > 0 && onAppendIncident && !alarmState
        ? h(Btn, { sm: true, tone: 'primary', onClick: () => onAppendIncident(item) }, '追加到事件')
        : null,
      // 已标记误报/忽略/处置中的告警终态语义：不再支持创建事件（alarmState 由组内最新标记
      // 快照或研判归档的告警详情 disposition_status 决定）
      writeAllowed && item.targetType === 'alarm' && onCreateIncident && !alarmState
        ? h(Btn, { sm: true, tone: 'primary', onClick: () => onCreateIncident({ record: item }) }, '创建事件')
        : null,
      // 二次复查：仅告警研判记录可同源重跑（sodp_triage_alarm），其余类型按 §0.2 隐藏降级
      onRecheck && item.targetType === 'alarm' && (item.targetId || (Array.isArray(item.alarmCtx?.alarmIds) && item.alarmCtx.alarmIds.length > 0))
        ? h(Btn, { sm: true, onClick: () => onRecheck(item) }, '二次复查')
        : null,
      // 处置中（已绑定事件）：创建事件/追加到事件/标记误报/标记忽略全部锁定，仅展示状态提示
      alarmState === 'processing'
        ? h(Tag, { tone: 'info', title: '告警已绑定事件（处置中）：创建事件 / 追加到事件 / 标记误报 / 标记忽略均不可操作' }, '处置中 · 操作已锁定')
        : null,
      // 标记误报/标记忽略：直改平台告警处置状态（sodp_alarm_update_status，writeMode=confirm 门禁）；
      // 两步 inline 确认（第一次点击 armed→高亮「确认」，4s 未点自动解除）；armed/running 槽位 = `${record.id}:${markKey}`。
      // 已标记态：不再支持改状态，按钮替换为对应「取消误报/取消忽略」（status→pending 撤销标记）
      alarmState !== 'processing' && writeAllowed && typeof onArmMark === 'function' && typeof onRunMark === 'function' && markIds.length > 0
        ? (alarmState === 'false_positive' || alarmState === 'ignored'
          ? (() => {
              const key = alarmState === 'false_positive' ? 'unmark_fp' : 'unmark_ignored';
              const label = alarmState === 'false_positive' ? '取消误报' : '取消忽略';
              const slotKey = `${item?.id ?? item?.targetId ?? 'rec'}:${key}`;
              const armed = markUI?.armed === slotKey;
              const running = markUI?.running === slotKey;
              return h(Btn, {
                sm: true,
                tone: armed ? 'primary' : 'default',
                disabled: markUI?.running !== null && markUI?.running !== undefined,
                title: '撤销平台处置标记，告警恢复为未处置（pending）',
                onClick: () => (armed ? void onRunMark(item, key) : onArmMark(item, key)),
              }, running ? '取消中…' : (armed ? `确认${label}` : label));
            })()
          : [['fp', '标记误报'], ['ignored', '标记忽略']].map(([key, label]) => {
            const slotKey = `${item?.id ?? item?.targetId ?? 'rec'}:${key}`;
            const armed = markUI?.armed === slotKey;
            const running = markUI?.running === slotKey;
            return h(Btn, {
              key, sm: true,
              tone: armed ? 'primary' : 'default',
              disabled: markUI?.running !== null && markUI?.running !== undefined,
              title: key === 'fp'
                ? '平台告警状态改为误报（false_positive，检测规则问题；仅未处置告警可设）'
                : '平台告警状态改为已忽略（ignored，运营侧降噪；仅未处置告警可设）',
              onClick: () => (armed ? void onRunMark(item, key) : onArmMark(item, key)),
            }, running ? '标记中…' : (armed ? `确认${label}` : label));
          }))
        : null,
      // 会话入口统一置于动作区末尾（与值班台研判行动作条同序）
      item.sessionId && onOpenCase
        ? h(Btn, { sm: true, onClick: () => onOpenCase(item) }, '跳转原会话 →')
        : (askReady && item.id && onAskRecord
          ? h(Btn, {
              sm: true,
              onClick: () => onAskRecord({
                title: `深挖已归档研判 ${String(item.id).slice(0, 12)}`,
                prompt: `请基于已归档研判记录「${item.title ?? item.id}」（定性：${item.verdictLabel}，攻击链 ${item.attacker} → ${item.victim}）继续深入排查关联攻击面并给出处置建议`,
                recordId: item.id,
              }),
            }, '转入对话继续深挖 →')
          : null),
    ));
}

/**
 * Tab 3：分析历史档案（整函数替换现版 mock 实现）。
 * 筛选条与卡片布局复刻现版/mockup Tab3；数据改由 useHistoryArchive 本地单源。
 * @param {{ ctx:object, refreshKey:number, writeAllowed:boolean, askReady?:boolean, onAppendIncident:Function, onOpenCase:Function, onAskRecord?:Function }} props
 *   - onOpenCase(view)：sessionId 判断在工作台（ConsoleWorkbench.openCase）；
 *   - askReady：uiWorkspace face 可用（卡 U3.4）；false 时不渲染「转入对话继续深挖」入口（§0.2 隐藏降级）；
 *   - onAskRecord({title,prompt,recordId})：工作台 askSession（卡 U3.4：无关联记录可拉起新会话并自动回写 sessionId）。
 *   - onAppendIncident(view)：writeAllowed 且告警未脱离 pending（未标记误报/忽略、未绑定事件处置中）时出现「追加到事件」。
 */
function HistoryTab({ ctx, refreshKey, writeAllowed, askReady = false, onAppendIncident, onOpenCase, onAskRecord, onCreateIncident, onRecheck, onMarkStatus, onLookupRule }) {
  const markCtl = useMarkAlarmStatus(onMarkStatus);
  const [keywordInput, setKeywordInput] = useState('');
  const [keyword, setKeyword] = useState('');
  const [sev, setSev] = useState('all');
  const [verdict, setVerdict] = useState('all');
  // 默认仅看未回写平台的研判记录（已回写视为已闭环归档，需显式筛选才展示）
  const [wb, setWb] = useState('pending');
  const [expanded, setExpanded] = useState({});
  const [shownCount, setShownCount] = useState(HISTORY_PAGE_SIZE);

  // 关键词防抖 300ms；筛选变化直接重查 history-store（keyword/severity/verdict 服务端过滤）
  useEffect(() => {
    const timer = setTimeout(() => setKeyword(keywordInput.trim()), 300);
    return () => clearTimeout(timer);
  }, [keywordInput]);
  const filters = useMemo(() => ({
    keyword: keyword || undefined,
    severity: sev === 'all' ? undefined : HISTORY_SEV_KEY_TO_NUM[sev],
    verdict: verdict === 'all' ? undefined : verdict,
    writtenBack: wb === 'all' ? undefined : wb,
  }), [keyword, sev, verdict, wb]);
  const archive = useHistoryArchive(ctx, refreshKey, filters);

  // 「重试 LLM 定性」（分析过程 LLM 失败行行内）：本会话研判过的告警直传缓存证据零平台查询；
  // 老记录无缓存则整单重跑。成功后 sodp/historyUpdate 回写本条归档 + 本地列表刷新。
  const [llmRetryMap, setLlmRetryMap] = useState({}); // recordId -> {loading, error}
  const runHistoryLlmRetry = useCallback(async (item) => {
    const alarmId = Array.isArray(item?.alarmCtx?.alarmIds) ? item.alarmCtx.alarmIds[0] : undefined;
    const rid = item?.id;
    if (!alarmId || !rid || llmRetryMap[rid]?.loading) return;
    setLlmRetryMap((cur) => ({ ...cur, [rid]: { loading: true, error: undefined } }));
    const cached = llmEvidenceCache.get(String(alarmId));
    const res = await callLlmVerdictRetry(ctx, alarmId, cached);
    if (!res.ok) {
      setLlmRetryMap((cur) => ({ ...cur, [rid]: { loading: false, error: res.errorHint ?? '远端执行失败' } }));
      showToast(`LLM 定性重试失败（告警 ${String(alarmId).slice(0, 8)}）：${res.errorHint ?? '远端执行失败'}`);
      return;
    }
    const triage = extractTriageVerdict(res.data);
    cacheTriageEvidence(alarmId, res.data);
    const archived = await updateHistory(ctx, String(rid), llmRetryPatch(item, triage));
    setLlmRetryMap((cur) => ({ ...cur, [rid]: { loading: false, error: undefined } }));
    archive.refresh?.();
    showToast(triage.llmFailed
      ? `LLM 定性重试仍未产出（可稍后再试）`
      : `LLM 定性重试完成：${triage.verdictLabel}（${cached ? '复用缓存证据' : '整单重跑'}，已更新归档记录${archived.ok ? '' : ' · 归档回写失败'}）`);
  }, [ctx, archive, llmRetryMap]);
  const llmRetryProps = useCallback((view) => {
    const alarmId = Array.isArray(view?.alarmCtx?.alarmIds) ? view.alarmCtx.alarmIds[0] : undefined;
    const rid = view?.id;
    return {
      onLlmRetry: alarmId && rid ? () => void runHistoryLlmRetry(view) : undefined,
      llmRetrying: rid ? llmRetryMap[rid]?.loading === true : false,
      llmRetryError: rid ? llmRetryMap[rid]?.error : undefined,
    };
  }, [runHistoryLlmRetry, llmRetryMap]);

  // 筛选/归档刷新后展示窗口回坍到首页大小（本地归档已全量入内存，懒渲染按页切片）
  const filterSig = `${keyword}|${sev}|${verdict}|${wb}`;
  useEffect(() => { setShownCount(HISTORY_PAGE_SIZE); }, [filterSig, refreshKey]);
  const filtered = archive.views;
  // 聚合视图：相同 targetType+targetId 的记录收拢为「一目标一行」，
  // 组内按 ts 倒序成研判时间线（行=最新一条，×N 徽标提示记录数）——
  // 根治同告警 id 多行共享 expanded/React key 的联动展开，复查轨迹可读。
  const groups = useMemo(() => {
    const byTarget = new Map();
    for (const item of filtered) {
      const key = `${item.targetType ?? 'record'}:${item.targetId ?? item.id}`;
      const entry = byTarget.get(key);
      if (entry) entry.items.push(item);
      else byTarget.set(key, { key, items: [item] });
    }
    return [...byTarget.values()];
  }, [filtered]);
  const shown = groups.slice(0, shownCount);
  const hasMore = groups.length > shownCount;
  const loadMore = useCallback(() => setShownCount((n) => n + HISTORY_PAGE_SIZE), []);
  const loadSentinelRef = useRef(null);
  useEffect(() => {
    const node = loadSentinelRef.current;
    if (!node || !hasMore || typeof IntersectionObserver === 'undefined') return undefined;
    const observer = new IntersectionObserver((entries) => {
      if (entries.some((e) => e.isIntersecting)) loadMore();
    }, { rootMargin: `0px 0px ${U23_LOAD_AHEAD_PX}px 0px` });
    observer.observe(node);
    return () => observer.disconnect();
  }, [hasMore, loadMore, shown.length]);
  return h('section', null,
    h(FilterBar, null,
      h('div', { style: { flex: '1 1 220px', minWidth: 160 } },
        h(TextInput, { value: keywordInput, onChange: setKeywordInput, width: '100%', minWidth: 0, placeholder: '搜索事件/告警号、IP、客户名、工具名…' })),
      [['all', '全部等级'], ['crit', '严重'], ['high', '高危'], ['med', '中危']].map(([key, label]) => h(Chip, {
        key: key, active: sev === key, onClick: () => setSev(key),
      }, label)),
      h(SelectBox, {
        value: verdict, onChange: setVerdict, options: [
          { value: 'all', label: '全部定性结论' },
          { value: 'threat', label: '真实威胁（需处置）' },
          { value: 'blocked', label: '已拦截（观测级）' },
          { value: 'fp', label: '确认误报' },
          { value: 'ignored', label: '已忽略' },
            ],
      }),
      h(SelectBox, {
        value: wb, onChange: setWb, options: [
          { value: 'pending', label: '待回写（未回写平台）' },
          { value: 'written', label: '已回写平台' },
          { value: 'all', label: '全部回写状态' },
        ],
      }),
      h('span', { style: { marginLeft: 'auto', fontSize: 11.5, color: T.ink3 } }, '仅保留近 7 天记录'),
    ),
    archive.flywheel && archive.flywheel.total > 0
      ? h('div', { style: { display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center', marginBottom: 12 } },
        h(Tag, { tone: 'info', title: '近 7 天本地研判归档（写操作记录不计入）' }, `研判归档 ${archive.flywheel.total} 条 · 覆盖 ${archive.flywheel.groups} 个聚合组`),
        h(Tag, { tone: 'ok', title: '口径：确认误报 ÷ 已定性记录（真实威胁+已拦截+误报，待人工不计入分母）' }, `误报率 ${pctRate(archive.flywheel.fpRate)}`),
        h(Tag, { tone: archive.flywheel.changedGroups > 0 ? 'high' : 'dim', title: '口径：同聚合组相邻两次研判定性不同的组 ÷ 复判（≥2 条）组数' }, `改判率 ${pctRate(archive.flywheel.overturnRate)} · 复判 ${archive.flywheel.repeatGroups} 组`),
        h('span', { style: { fontSize: 11, color: T.ink3 } }, '研判飞轮：历史结论已回填值班台聚合组「历史:」行内提示'),
      )
      : null,
    archive.phase === 'loading' && archive.views.length === 0
      ? h(Card, { style: { textAlign: 'center', color: T.ink3, padding: 34 } },
        '正在加载本地分析历史…')
      : h('div', null,
        archive.localError
          ? h(Card, { borderColor: 'rgba(255,93,93,0.45)', style: { textAlign: 'center', color: T.crit, padding: 22, marginBottom: 10 } },
            `本地研判记录读取失败：${archive.localError}`)
          : null,
        h(Card, { style: { padding: '4px 14px 12px' } },
          h('table', { style: { width: '100%', borderCollapse: 'collapse', fontSize: 12.5, tableLayout: 'fixed' } },
            h('thead', null, h('tr', null, [
              ['归档时间', 96], ['告警 ID', 132], ['威胁名称', undefined],
              ['所属客户租户', 120], ['攻击源 IP → 目的资产 IP', 214], ['定性结论 / 回写', 176],
            ].map(([label, width]) => h('th', {
              key: label, style: { textAlign: 'left', color: T.ink3, fontWeight: 500, padding: '7px 8px', borderBottom: `1px solid ${T.border}`, whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis', width },
            }, label)))),
            h('tbody', null,
              filtered.length === 0
                ? h('tr', null, h('td', { colSpan: 6, style: { textAlign: 'center', color: T.ink3, padding: 24 } }, '当前筛选条件下暂无匹配的研判历史记录'))
                : shown.flatMap((group) => {
                  const item = group.items[0]; // 行=组内最新一条（views 已按 ts 倒序）
                  const rowKey = group.key;
                  const isOpen = expanded[rowKey] ?? false;
                  const verdictTone = (v) => (v === 'threat' ? 'crit' : v === 'fp' ? 'ok' : 'info');
                  const summaryIsJson = typeof item.summary === 'string' && item.summary.startsWith('{');
                  // title 已是「短ID · 威胁名」格式（triageResultToRecord）：剥掉 ID 前缀避免重复
                  const shortId = String(item.targetId ?? item.id ?? '').slice(0, 8) || '—';
                  const rawTitle = String(item.title ?? '');
                  const threatTitle = rawTitle.startsWith(`${shortId} · `)
                    ? rawTitle.slice(shortId.length + 3)
                    : rawTitle;
                  const toggle = () => setExpanded((cur) => ({ ...cur, [rowKey]: !isOpen }));
                  // 组内最新平台处置状态快照（误报/忽略/处置中）→ 详情隐藏创建事件/追加/标记入口，标记键变「取消X」
                  const alarmMark = latestAlarmMark(group.items);
                  const detailProps = { writeAllowed, askReady, onOpenCase, onAskRecord, onAppendIncident, onCreateIncident, onRecheck, alarmMark, markUI: markCtl.markUI, onArmMark: markCtl.armMark, onRunMark: markCtl.runMark, onLookupRule };
                  const mainRow = h('tr', { key: rowKey },
                    h('td', { style: { ...tdStyle(), color: T.ink3, fontSize: 12, fontVariantNumeric: 'tabular-nums', whiteSpace: 'nowrap' } }, item.time),
                    h('td', { style: tdStyle() },
                      h('div', {
                        onClick: toggle,
                        title: isOpen ? '点击收起研判详情' : '点击展开研判详情',
                        style: { display: 'flex', alignItems: 'center', gap: 6, color: T.ink1, cursor: 'pointer', fontFamily: 'ui-monospace, Menlo, monospace', whiteSpace: 'nowrap', overflow: 'hidden' },
                      },
                        h('span', { style: { color: T.ink3, fontSize: 10, width: 10, flexShrink: 0 } }, isOpen ? '▾' : '▸'),
                        h('b', {
                          title: item.targetId ?? item.id,
                          style: { textDecoration: 'underline', textDecorationStyle: 'dotted', textUnderlineOffset: 3 },
                        }, shortId),
                        group.items.length > 1
                          ? h('span', {
                              title: `该目标共 ${group.items.length} 条研判/操作记录，展开按时间线查看`,
                              style: { fontSize: 10.5, color: T.ink3, background: T.card, border: `1px solid ${T.borderSubtle}`, borderRadius: 4, padding: '0 4px', flexShrink: 0 },
                            }, `×${group.items.length}`)
                          : null)),
                    h('td', {
                      onClick: toggle,
                      style: { ...tdStyle(), cursor: 'pointer' },
                    },
                      h('div', {
                        title: threatTitle,
                        style: { color: T.ink1, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' },
                      }, threatTitle || '-'),
                      h('div', {
                        title: summaryIsJson ? '' : String(item.summary ?? ''),
                        style: { fontSize: 11.5, color: T.ink3, lineHeight: 1.5, display: '-webkit-box', WebkitLineClamp: 2, WebkitBoxOrient: 'vertical', overflow: 'hidden' },
                      }, summaryIsJson ? '旧版记录：原始 JSON 快照（展开查看）' : item.summary)),
                    h('td', { style: tdStyle() },
                      h('div', { title: item.tenant, style: { overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' } }, item.tenant)),
                    h('td', { style: { ...tdStyle(), fontFamily: 'ui-monospace, Menlo, monospace' } },
                      h('div', { title: `${item.attacker} → ${item.victim}`, style: { overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' } }, `${item.attacker} → ${item.victim}`)),
                    h('td', { style: tdStyle() },
                      h('div', { style: { display: 'flex', gap: 6, flexWrap: 'wrap' } },
                        h(Tag, { tone: verdictTone(item.verdict) }, item.verdictLabel),
                        alarmMark === 'processing'
                          ? h(Tag, { tone: 'info', title: '告警已绑定事件（处置中）：创建事件 / 追加到事件 / 标记误报 / 标记忽略均不可操作' }, '处置中')
                          : null,
                        h(Tag, { tone: item.writtenBack ? 'ok' : 'med' }, item.writtenBack ? '✓ 已回写平台' : '待回写确认'))),
                  );
                  const expandRow = isOpen
                    ? h('tr', { key: `${rowKey}-expand` },
                      h('td', {
                        colSpan: 6,
                        style: { background: T.cardAlt, padding: '12px 16px', borderLeft: `3px solid ${T.accent}`, borderBottom: `1px solid ${T.borderSubtle}` },
                      },
                        group.items.length > 1
                          ? h('div', null,
                            group.items.map((rec, idx) => h('div', {
                              key: `${rec.id}@${rec.ts}`,
                              style: idx === 0 ? {} : { marginTop: 14, borderTop: `1px dashed ${T.borderSubtle}`, paddingTop: 10 },
                            },
                              h('div', { style: { display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap', marginBottom: 8, fontSize: 11.5, color: T.ink3 } },
                                h(Tag, { tone: verdictTone(rec.verdict) }, rec.verdictLabel),
                                h('span', null, `${rec.time} · ${rec.sourceLabel}`)),
                              h(ArchiveRecordDetail, { item: rec, ...detailProps, ...llmRetryProps(rec) }))))
                          : h(ArchiveRecordDetail, { item, ...detailProps, ...llmRetryProps(item) })))
                    : null;
                  return [mainRow, expandRow];
                }),
              shown.length > 0 && hasMore
                ? h('tr', { key: '__history_load_sentinel', ref: loadSentinelRef },
                  h('td', { colSpan: 6, style: { textAlign: 'center', padding: '12px 8px', color: T.ink3, fontSize: 12 } },
                    h('span', null, '滚动至末尾自动加载，或 ',
                      h(Btn, { sm: true, onClick: loadMore }, `加载更多（已显示 ${shown.length}/${groups.length} 组）`))))
                : shown.length > 0
                  ? h('tr', { key: '__history_load_end' },
                    h('td', { colSpan: 6, style: { textAlign: 'center', padding: '12px 8px', color: T.ink3, fontSize: 12 } }, `已加载全部 ${groups.length} 组研判目标（共 ${filtered.length} 条记录）`))
                  : null,
            ),
          ),
        )),
  );
}

// ============================================================================
// ConsoleWorkbench 接线变更（lead 落地清单，本片段不动 client.js）：
// 1. 删除 MOCK_HISTORY 常量（约 182-232 行）与 triageToHistoryRecord（约
//    1319-1342 行，仅被直改列表的 archive 回调使用）。
// 2. 移除 `const [records, setRecords] = useState(MOCK_HISTORY)` 与直改列表的
//    `archive` 回调（setRecords 前插逻辑整段删除）。
// 3. 新增 `const [refreshKey, setRefreshKey] = useState(0)`；值班台归档动作改为
//    `onArchive: () => setRefreshKey((k) => k + 1)`（U2.4 接 historyAppend 后
//    仍是同一递增信号，HistoryTab 经 prop 依赖重拉）。
// 4. HistoryTab 调用改为：
//      h(HistoryTab, { ctx, refreshKey, writeAllowed,
//        onAppendIncident: (target) => setAppendTarget(target),
//        onOpenCase: openCase })
//    （openCase 已按 view.sessionId 判断，平台报告无 sessionId 时 toast 提示。）
// 5. Tab 页签上的 `records.length` 计数徽标（约 1432 行）随 records state 移除：
//    删除该 span，或改用 archive.views.length（需把 useHistoryArchive 提升到
//    ConsoleWorkbench 并透传 views —— 与本片段 HistoryTab 签名二选一）。
// 6. 头部「↻ 刷新数据」可顺带 setRefreshKey((k) => k + 1) 以同刷历史档案。
// ============================================================================
// ============================================================================
// dev/u26-overview.js — 卡 U2.6：Tab1 态势图表总览（client 侧片段，整文件即插即用）
//
// 用法（由 lead 执行，本片段不改 client.js）：
//   1. 把本文件全部内容粘贴进 client.js 模块工厂闭包（§4.2：函数声明提升，
//      粘贴位置无需严格对齐依赖顺序）。
//   2. 【整函数替换】现版 OverviewTab（client.js 约 917-980 行）。
//   3. 【整函数替换】现版 Heatmap（约 889-907 行，无 props 用 MOCK_HEAT）→
//      本文件的 props 版 Heatmap({weights, days})；MOCK_HEAT_DAYS 常量保留不删。
//   4. 删除 7 个 mock 常量（§4.2 壳数据分离铁律）：MOCK_KPIS / MOCK_TREND_7D /
//      MOCK_VERDICT_RING / MOCK_CLOSED_LOOP / MOCK_TOP_TYPES / MOCK_TOP_IPS /
//      MOCK_HEAT（HEAT_COLORS 仍被本版 Heatmap 使用，保留）。
//   5. ConsoleWorkbench 接线变更见文件尾注释。
//
// 依赖（均为 client.js 闭包既有名，不得在本文件 import）：
//   h, useState, useEffect, useCallback
//   T, TAG_TONES, SEV_META, HEAT_COLORS, MOCK_HEAT_DAYS
//   Card, KpiCard, Tag, Btn, ProgressBar, RankRow, TrendChart, Donut
//   callSodp(ctx, tool, args, {timeoutMs}) → { ok, data, errorHint }
//   listHistory(ctx, filters)             → { ok, data: records[], errorHint }
//   showToast(message)
//
// 真实 schema（2026-12-08 实测）：
//   - callSodp(ctx,'sodp_alarm_search',{start_time:<ISO>,page:N,page_size:100})
//     → data.data=行数组 + data.pagination={total,page_size,current}；
//     行：{ alarm_id, threat_level:1..4, threat_name, alarm_type,
//     alarm_time:ISO(+08:00|Z), src_ip, dst_ip, attack_outcome, alarm_count,
//     customer_name, threat_intel:{threat_name,summary} }。
//   - 未处置/已处置 KPI = sodp_alarm_search disposition_status 各态 total（start_time/end_time 窗口），
//     告警口径而非事件口径（sodp_incident_stats 是事件统计，不用）。
//     {approved,false_positive,ignored,pending,processing,returned,reviewing}。
//   - listHistory(ctx,{limit:500}) → 本地归档记录 {ts, verdict, sevKey...}
//     （lib/history-store.js；verdict: 'threat'|'blocked'|'fp'|其它）。
//   - 采样纪律：total 可达数十万 → 只拉前 3 页（300 行）做分布统计，
//     pagination.total 作「总量」KPI；所有图表 hint 注明「基于最新采样」。
// ============================================================================

// ---- 采样与分桶常量 ----
const OVERVIEW_SAMPLE_PAGES = 3;      // 只拉前 3 页做分布统计（采样纪律）
const OVERVIEW_PAGE_SIZE = 60;    // 3 页并行采样（36 万级 pending 下 ps=100 单页 ~9s 贴 524 边缘，ps=60 更稳）
const OVERVIEW_TIMEOUT_MS = 20000;
const OVERVIEW_HOUR_MS = 3600 * 1000;
// 未处置/已处置 KPI 的告警处置状态口径（sodp_alarm_search disposition_status 单值枚举，逐状态一次 page_size=1 取 total）
const OVERVIEW_DISP_STATUSES = ['pending', 'processing', 'resolved', 'ignored'];
// Top 榜精确口径：sodp_bi_query 服务端 GROUP BY（clickhouse.alarm，与 alarm_search/FQL
// 同 filter_classtype=1、alarm_origin=native 口径）——榜数字 = FQL 同窗口命中数。
// 攻击源榜 BI 拉全量 src_ip（top_n=100），「全部/仅公网」切换由客户端 isPublicIp 过滤。

/**
 * 时间分桶 key（卡 U2.6 要求的签名）。
 * '7d'  → 'MM-DD'（本地时区自然日）；
 * '24h' → 'HH:00'（本地时区，向下取整到 2 小时槽起点，共 12 个可能 key）。
 * 注：24h 窗口两端不足 2h 的边角数据按小时归位到相邻槽（'HH:00' 键的固有近似）。
 * 无效时间返回 ''（调用方跳过该行）。
 */
function bucketKey(isoTime, range) {
  const date = new Date(isoTime);
  if (!Number.isFinite(date.getTime())) return '';
  if (range === '24h') {
    const hour = Math.floor(date.getHours() / 2) * 2;
    return `${String(hour).padStart(2, '0')}:00`;
  }
  return `${String(date.getMonth() + 1).padStart(2, '0')}-${String(date.getDate()).padStart(2, '0')}`;
}

/** 24h 窗口的偶数小时对齐起点（≤ 窗口起点），overviewAxisKeys 与分桶共用同一基准。 */
function overviewAlignedStartMs(nowMs) {
  const start = new Date(nowMs - 24 * OVERVIEW_HOUR_MS);
  start.setMinutes(0, 0, 0);
  if (start.getHours() % 2 !== 0) start.setHours(start.getHours() - 1); // 对齐偶数小时槽
  return start.getTime();
}

/** 时间窗 → 时间轴 key 序列（升序=旧→新，与 TrendChart「今天」收尾对齐）。 */
function overviewAxisKeys(range, nowMs) {
  const keys = [];
  if (range === '24h') {
    const alignedStartMs = overviewAlignedStartMs(nowMs);
    for (let i = 1; i <= 12; i += 1) {
      keys.push(bucketKey(new Date(alignedStartMs + i * 2 * OVERVIEW_HOUR_MS).toISOString(), '24h'));
    }
    return keys;
  }
  for (let i = 6; i >= 0; i -= 1) {
    keys.push(bucketKey(new Date(nowMs - i * 24 * OVERVIEW_HOUR_MS).toISOString(), '7d'));
  }
  return keys;
}

/**
 * 时间戳 → 时间轴槽位 key。
 * 24h：按与对齐起点的槽序号定位（位置 p 覆盖 [alignedStart+2h(p+1), +2h(p+2))），
 *      避免 'HH:00' 键跨日撞桶把窗口头部边缘数据错计入最新槽；越界归入相邻端点槽。
 * 7d：自然日 key 直接映射。
 */
function overviewSlotKey(tsMs, range, alignedStartMs, axisKeys) {
  if (range !== '24h' || !axisKeys.length) return bucketKey(new Date(tsMs).toISOString(), range);
  const idx = Math.floor((tsMs - alignedStartMs) / (2 * OVERVIEW_HOUR_MS)) - 1;
  return axisKeys[Math.min(axisKeys.length - 1, Math.max(0, idx))];
}

/** 威胁等级归一（1=严重 2=高危 3=中危 4=低危；缺省/越界按低危兜底）。 */
function normLevel(value) {
  const n = Math.round(Number(value));
  if (!Number.isFinite(n)) return 4;
  return Math.min(4, Math.max(1, n));
}

/** 公网 IP 判定（攻击源榜「仅公网」过滤与失陷主机口径使用；IPv6 仅排除保留段）。 */
function isPublicIp(ip) {
  const text = String(ip ?? '').trim();
  if (!text) return false;
  if (text.includes(':')) {
    const low = text.toLowerCase();
    return !(/^(::1|f[cd]|fe[89ab])/.test(low));
  }
  const match = text.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!match) return false;
  const a = Number(match[1]);
  const b = Number(match[2]);
  if (a === 0 || a === 10 || a === 127) return false;
  if (a === 100 && b >= 64 && b <= 127) return false;      // CGNAT
  if (a === 169 && b === 254) return false;                // link-local
  if (a === 172 && b >= 16 && b <= 31) return false;       // 私网
  if (a === 192 && b === 168) return false;                // 私网
  if (a === 198 && (b === 18 || b === 19)) return false;   // 基准测试段
  if (a >= 224) return false;                              // 组播/保留
  return true;
}

/** 千分位整数格式化；非数值显示 '—'。 */
function fmtInt(value) {
  const n = Number(value);
  return Number.isFinite(n) ? n.toLocaleString('en-US') : '—';
}

/** 毫秒时长人性化：<60s 显示 '8.4s'；≥60s 显示 '2m 05s'；无效显示 '—'。 */
function fmtDuration(ms) {
  const n = Number(ms);
  if (!Number.isFinite(n) || n < 0) return '—';
  if (n < 60000) return `${(n / 1000).toFixed(1)}s`;
  return `${Math.floor(n / 60000)}m ${String(Math.round((n % 60000) / 1000)).padStart(2, '0')}s`;
}

/** 归档记录定性归并：'threat'/'blocked'/'fp' 入环；其余计 unknown（只入 dim 不入环）。 */
function verdictOf(record) {
  const v = record?.verdict;
  return (v === 'threat' || v === 'blocked' || v === 'fp') ? v : 'unknown';
}

/** 空统计（loading 初值 / 渲染兜底）。 */
function emptyOverviewStats() {
  return {
    sample: 0,
    total: 0,
    axisStartMs: 0,
    windowStart: '',
    windowEnd: '',
    byBucket: new Map(),
    byType: new Map(),
    bySrcIp: new Map(),
    topTypesExact: false,
    topIpsExact: false,
    disp: null,
    archived: [],
    errorHint: undefined,
  };
}

/**
 * 卡 U2.6 数据 hook：并行拉 alarm_search 前 3 页 + incident_stats + listHistory。
 * @returns {{ phase: 'loading'|'ok'|'error', stats: object, refresh: Function }}
 * stats = { sample, total, byBucket:Map(key→[c1,c2,c3,c4]), byType:Map(type→{count,maxLevel}),
 *           bySrcIp:Map(ip→{count,intelName,maxLevel}), disp:{pending,processing,resolved,ignored}|null,
 *           archived:records[], errorHint }
 * - byBucket 以时间轴 key 预置（Map 插入序=时间升序），OverviewTab 直接按插入序出图。
 * - 单源失败不掩盖其它：失败源提示聚合进 errorHint；三源全败才置 phase='error'。
 */
/** sodp_bi_query 返回 → result.rows 数组；业务码/结构异常统一归一为 errorHint（调用方回退采样口径）。 */
function overviewBiRows(res) {
  if (!res?.ok) return { rows: null, errorHint: res?.errorHint ?? '调用失败' };
  const biz = platformBizError(res.data);
  if (biz) return { rows: null, errorHint: `status=${biz.status} ${biz.message}` };
  const rows = res.data?.data?.result?.rows;
  return Array.isArray(rows) ? { rows } : { rows: null, errorHint: '返回结构异常' };
}

function useOverviewData(ctx, range, refreshKey = 0) {
  const cacheKey = 'wb:overview:' + range;
  const [snapshot, setSnapshot] = useState(() => {
    const hit = wbGet(cacheKey);
    return hit ? { phase: 'ok', stats: hit.data } : { phase: 'loading', stats: emptyOverviewStats() };
  });
  const refresh = useCallback(() => {
    let cancelled = false;
    setSnapshot((current) => ({ phase: 'loading', stats: current.stats }));
    (async () => {
      const nowMs = Date.now();
      const windowMs = range === '24h' ? 24 * OVERVIEW_HOUR_MS : 7 * 24 * OVERVIEW_HOUR_MS;
      const startTime = new Date(nowMs - windowMs).toISOString();
      const endTime = new Date(nowMs).toISOString();
      const axisKeys = overviewAxisKeys(range, nowMs);
      const alignedStartMs = overviewAlignedStartMs(nowMs);

      // 并行：告警前 3 页采样 + 事件七态 + 本地归档
      const pageTasks = [];
      for (let page = 1; page <= OVERVIEW_SAMPLE_PAGES; page += 1) {
        pageTasks.push(callSodp(ctx, 'sodp_alarm_search', { start_time: startTime, end_time: endTime, filter_classtype: 1, page, page_size: OVERVIEW_PAGE_SIZE }, { timeoutMs: OVERVIEW_TIMEOUT_MS })
          .then((res) => ({ page, ...res })));
      }
      // 未处置/已处置数：告警口径（非事件）——disposition_status 单值枚举，逐状态
      // page_size=1 只取 pagination.total；与采样同一 start_time/end_time/filter_classtype 窗口
      const [pageResults, dispResults, historyRes, biTypeRes, biIpRes] = await Promise.all([
        Promise.all(pageTasks),
        Promise.all(OVERVIEW_DISP_STATUSES.map((status) =>
          callSodp(ctx, 'sodp_alarm_search', { disposition_status: status, start_time: startTime, end_time: endTime, filter_classtype: 1, page: 1, page_size: 1 }, { timeoutMs: OVERVIEW_TIMEOUT_MS })
            .then((res) => ({ status, ...res })))),
        listHistory(ctx, { limit: 500 }),
        callSodp(ctx, 'sodp_bi_query', {
          datasource_id: 'clickhouse.alarm', chart_type: 'bar', filter_classtype: 1,
          config: { x_field: 'alarm.alarm_type', y_aggregation: 'count', top_n: 10 },
          time_range: { start: startTime, end: endTime },
        }, { timeoutMs: OVERVIEW_TIMEOUT_MS }),
        callSodp(ctx, 'sodp_bi_query', {
          datasource_id: 'clickhouse.alarm', chart_type: 'bar', filter_classtype: 1,
          config: { x_field: 'alarm.src_ip', y_aggregation: 'count', top_n: 100 },
          time_range: { start: startTime, end: endTime },
        }, { timeoutMs: OVERVIEW_TIMEOUT_MS }),
      ]);

      const errors = [];
      const rows = [];
      let total = 0;
      let totalKnown = false;
      const pageErrors = pageResults.filter((res) => !res.ok || !Array.isArray(res.data?.data));
      pageResults.forEach((res) => {
        if (res.ok && Array.isArray(res.data?.data)) {
          rows.push(...res.data.data);
          if (res.page === 1) {
            const t = Number(res.data.pagination?.total);
            if (Number.isFinite(t) && t >= 0) { total = t; totalKnown = true; }
          }
        }
      });
      if (pageErrors.length > 0) {
        const first = pageErrors[0];
        errors.push(`告警采样：${first.errorHint ?? '返回结构异常'}${first.page !== 1 ? '（首页正常，仅后继页失败）' : ''}`);
      }
      const alarmFailed = pageErrors.length === pageResults.length;

      // 分布统计（仅基于采样行）
      const byBucket = new Map(axisKeys.map((key) => [key, [0, 0, 0, 0]]));
      const byType = new Map();
      const bySrcIp = new Map();
      rows.forEach((row) => {
        const level = normLevel(row?.threat_level);
        const tsMs = new Date(row?.alarm_time).getTime();
        const key = Number.isFinite(tsMs) ? overviewSlotKey(tsMs, range, alignedStartMs, axisKeys) : '';
        if (key && byBucket.has(key)) byBucket.get(key)[level - 1] += 1;

        const typeName = String(row?.alarm_type ?? row?.threat_name ?? '').trim() || '未知类型';
        const typeEntry = byType.get(typeName) ?? { count: 0, maxLevel: 0 };
        typeEntry.count += 1;
        typeEntry.maxLevel = typeEntry.maxLevel === 0 ? level : Math.min(typeEntry.maxLevel, level);
        byType.set(typeName, typeEntry);

        const srcIp = String(row?.src_ip ?? '').trim();
        if (srcIp) {
          const entry = bySrcIp.get(srcIp) ?? { count: 0, intelName: '', maxLevel: 0 };
          entry.count += 1;
          entry.maxLevel = entry.maxLevel === 0 ? level : Math.min(entry.maxLevel, level);
          if (!entry.intelName) entry.intelName = String(row?.threat_intel?.threat_name ?? '').trim();
          bySrcIp.set(srcIp, entry);
        }
      });

      // Top 榜改用 BI 全窗口精确聚合；等级/情报名沿用采样行富化（缺失记 0 → 渲染 dim）。
      let exactByType = null;
      const biType = overviewBiRows(biTypeRes);
      if (biType.rows) {
        exactByType = new Map();
        biType.rows.forEach((row) => {
          const name = String(row?.x ?? '').trim();
          if (!name || name === '其他') return;
          exactByType.set(name, { count: Number(row?.value) || 0, maxLevel: byType.get(name)?.maxLevel ?? 0 });
        });
      } else {
        errors.push(`攻击类型榜聚合：${biType.errorHint}（回退采样口径）`);
      }
      let exactBySrcIp = null;
      const biIp = overviewBiRows(biIpRes);
      if (biIp.rows) {
        exactBySrcIp = new Map();
        biIp.rows.forEach((row) => {
          const ip = String(row?.x ?? '').trim();
          if (!ip) return;
          const sample = bySrcIp.get(ip);
          exactBySrcIp.set(ip, { count: Number(row?.value) || 0, intelName: sample?.intelName ?? '', maxLevel: sample?.maxLevel ?? 0 });
        });
      } else {
        errors.push(`攻击源榜聚合：${biIp.errorHint}（回退采样口径）`);
      }

      // 处置计数：单状态失败记 null（KPI 对应位显示 '—'），全败才算该数据源失败
      let disp = null;
      const dispFailedStatuses = [];
      dispResults.forEach((res) => {
        const t = Number(res.data?.pagination?.total);
        if (!(res.ok && Number.isFinite(t) && t >= 0)) dispFailedStatuses.push(res.status);
      });
      if (dispFailedStatuses.length === dispResults.length) {
        errors.push(`告警处置统计：${dispResults[0]?.errorHint ?? '返回结构异常'}`);
      } else {
        disp = {};
        dispResults.forEach((res) => {
          const t = Number(res.data?.pagination?.total);
          disp[res.status] = res.ok && Number.isFinite(t) && t >= 0 ? t : null;
        });
        if (dispFailedStatuses.length > 0) errors.push(`处置计数部分失败：${dispFailedStatuses.join('/')}`);
      }

      const historyOk = historyRes.ok && Array.isArray(historyRes.data);
      const archived = historyOk ? historyRes.data.filter((record) => record && typeof record === 'object') : [];
      if (!historyOk) errors.push(`本地归档：${historyRes.errorHint ?? '返回结构异常'}`);

      const stats = {
        sample: rows.length,
        total: totalKnown ? total : rows.length,
        axisStartMs: alignedStartMs,
        windowStart: startTime,
        windowEnd: endTime,
        byBucket,
        byType: exactByType ?? byType,
        bySrcIp: exactBySrcIp ?? bySrcIp,
        topTypesExact: exactByType !== null,
        topIpsExact: exactBySrcIp !== null,
        disp,
        archived,
        errorHint: errors.length > 0 ? errors.join('；') : undefined,
      };
      const phase = (alarmFailed && disp === null && !historyOk) ? 'error' : 'ok';
      wbSet(cacheKey, stats, String(refreshKey));
      if (!cancelled) setSnapshot({ phase, stats });
    })();
    return () => { cancelled = true; };
  }, [ctx, range, cacheKey]);
  useEffect(() => {
    const hit = wbGet(cacheKey);
    if (hit && hit.fresh && hit.sig === String(refreshKey)) { setSnapshot({ phase: 'ok', stats: hit.data }); return undefined; }
    if (hit) setSnapshot({ phase: 'ok', stats: hit.data }); // 过期：先回放旧态势
    return refresh();
  }, [refresh, refreshKey, cacheKey]);
  return { ...snapshot, refresh };
}

// ---- Tab 1：态势图表总览（真实数据，整函数替换现版 mock 版） ----
/**
 * @param {{ ctx, range: '24h'|'7d', onQuickHunt?: Function }} props
 * onQuickHunt(ip, window) → 攻击源行点击：跳 FQL/情报速查（window={startTime,endTime} 榜单采样窗，带入 FQL 使计数口径一致）
 */
function OverviewTab({ ctx, range, refreshKey = 0, onQuickHunt }) {
  const { phase, stats, refresh } = useOverviewData(ctx, range, refreshKey);
  const [ipPublicOnly, setIpPublicOnly] = useState(false);
  const retry = useCallback(() => {
    refresh();
    showToast('正在重新拉取 SODP 态势数据…');
  }, [refresh]);

  const loading = phase === 'loading';
  const hasStats = stats.sample > 0 || stats.archived.length > 0 || stats.byType.size > 0 || stats.byBucket.size > 0;
  const dataPending = loading && !hasStats;
  if (phase === 'error' && !hasStats) {
    return h('section', null,
      h(Card, {
        title: '态势数据拉取失败',
        hint: stats.errorHint ?? '全部数据源均不可达（RPC 通道或 SODP 平台连接异常）',
        borderColor: 'rgba(255,93,93,0.32)',
        style: { marginBottom: 14 },
      },
        h('div', { style: { display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10, padding: '8px 0' } },
          h('span', { style: { color: T.ink2, fontSize: 12.5 } }, '请到 Tab5 配置页检查连接状态后重试。'),
          h(Btn, { tone: 'primary', onClick: retry }, '↻ 重试'))));
  }

  // ---- 派生数据（量级均为个位~数百，直接算即可） ----
  // AI 折线：归档记录按与告警同口径分桶（本地归档无服务端时间过滤，需按窗口起点裁剪）
  const windowStartMs = Date.now() - (range === '24h' ? 24 * OVERVIEW_HOUR_MS : 7 * 24 * OVERVIEW_HOUR_MS);
  const axisKeys = [...stats.byBucket.keys()];
  const alignedStartMs = Number.isFinite(stats.axisStartMs) && stats.axisStartMs > 0
    ? stats.axisStartMs : overviewAlignedStartMs(Date.now());
  const archivedByBucket = new Map();
  stats.archived.forEach((record) => {
    const ts = Number(record?.ts);
    if (!Number.isFinite(ts) || ts < windowStartMs) return;
    const key = overviewSlotKey(ts, range, alignedStartMs, axisKeys);
    if (key) archivedByBucket.set(key, (archivedByBucket.get(key) ?? 0) + 1);
  });
  // byBucket 以时间轴 key 预置（插入序=时间升序），直接按序出图
  const trendDays = [...stats.byBucket.keys()].map((key) => ({
    date: key,
    sev: stats.byBucket.get(key) ?? [0, 0, 0, 0],
    ai: archivedByBucket.get(key) ?? 0,
  }));

  // 定性环形：归档 verdict 分布（unknown 计入 dim 段，同入环）
  const verdictCounts = { threat: 0, blocked: 0, fp: 0, unknown: 0 };
  stats.archived.forEach((record) => { verdictCounts[verdictOf(record)] += 1; });
  const ringSegments = [
    { label: '真实失陷/高危威胁', value: verdictCounts.threat, tone: 'crit' },
    { label: '攻击已拦截(观测级)', value: verdictCounts.blocked, tone: 'med' },
    { label: '业务/扫描器误报', value: verdictCounts.fp, tone: 'ok' },
    { label: '其他/未定性', value: verdictCounts.unknown, tone: 'dim' },
  ];
  const ringTotal = verdictCounts.threat + verdictCounts.blocked + verdictCounts.fp + verdictCounts.unknown;

  // 处置率：handled(resolved+ignored)/四态合计（告警口径，KPI 卡口径）
  const disp = stats.disp;
  const dispTotal = disp
    ? OVERVIEW_DISP_STATUSES.reduce((sum, k) => sum + (typeof disp[k] === 'number' ? disp[k] : 0), 0) : 0;
  const alarmHandled = disp && typeof disp.resolved === 'number' && typeof disp.ignored === 'number'
    ? disp.resolved + disp.ignored : null;
  const closedPercent = alarmHandled !== null && dispTotal > 0
    ? Math.min(100, Math.round((alarmHandled / dispTotal) * 100)) : 0;

  // Top 榜
  const topTypes = [...stats.byType.entries()]
    .sort((a, b) => b[1].count - a[1].count).slice(0, 10)
    .map(([name, entry]) => ({ name, count: entry.count, level: entry.maxLevel || 4 }));
  const maxTypeCount = topTypes[0]?.count || 1;
  const topIps = [...stats.bySrcIp.entries()]
    .filter(([ip]) => !ipPublicOnly || isPublicIp(ip))
    .sort((a, b) => b[1].count - a[1].count).slice(0, 10)
    .map(([ip, entry]) => ({ ip, count: entry.count, level: entry.maxLevel || 4 }));
  const maxIpCount = topIps[0]?.count || 1;

  // 攻击源行点击带入的时间窗：优先榜单拉取时实际窗口（与 BI/采样完全同口径），旧缓存缺字段时按 range 现算
  const fqlWindow = stats.windowStart && stats.windowEnd
    ? { startTime: stats.windowStart, endTime: stats.windowEnd }
    : { startTime: new Date(windowStartMs).toISOString(), endTime: new Date().toISOString() };

  // 已处置/未处置：告警 disposition 口径（pending=未处置；resolved+ignored=已处置终态；processing 处置中另计）
  const alarmOpen = disp && typeof disp.pending === 'number' ? disp.pending : null;

  // AI 研判耗时：归档记录 durationMs 均值（旧归档无该字段的样本不计入）
  const triageDurations = stats.archived
    .map((record) => Number(record?.durationMs))
    .filter((n) => Number.isFinite(n) && n >= 0);
  const avgTriageMs = triageDurations.length > 0
    ? triageDurations.reduce((sum, n) => sum + n, 0) / triageDurations.length : null;

  const partialBanner = stats.errorHint
    ? h('div', {
      style: {
        display: 'flex', alignItems: 'center', gap: 8, marginBottom: 12, padding: '8px 12px',
        borderRadius: 8, fontSize: 12, background: T.soft.crit, border: '1px solid rgba(255,93,93,0.32)',
      },
    },
      h('span', { style: { color: T.crit } }, '⚠ 部分数据源失败'),
      h('span', { style: { color: T.ink2, flex: 1 } }, stats.errorHint),
      h(Btn, { sm: true, onClick: retry }, '重试'))
    : null;

  const refreshingBanner = loading
    ? h('div', { style: { display: 'flex', alignItems: 'center', gap: 8, marginBottom: 12, padding: '6px 12px', borderRadius: 8, fontSize: 12, background: T.card, border: `1px solid ${T.border}`, color: T.ink2 } },
        h('span', { style: { color: T.accent } }, '↻'),
        h('span', null, hasStats ? '后台刷新中：当前为缓存快照，完成后自动更新' : '正在拉取态势数据，数据到位后自动填充'))
    : null;

  return h('section', null,
    refreshingBanner,
    partialBanner,
    // ---- KPI 4 卡（sub 即口径注释） ----
    h('div', { style: { display: 'grid', gridTemplateColumns: 'repeat(4, minmax(0, 1fr))', gap: 10, marginBottom: 16 } },
      h(KpiCard, {
        label: '告警总量',
        value: dataPending ? '…' : fmtInt(stats.total),
        sub: `口径：sodp_alarm_search start_time~end_time 窗口内总数 · 基于最新采样 ${fmtInt(stats.sample)} 条`,
        right: h('span', { style: { color: T.ink3 } }, 'Δ —'),
      }),
      h(KpiCard, {
        label: '未处置数',
        value: alarmOpen === null ? '—' : fmtInt(alarmOpen),
        valueColor: T.high,
        sub: disp
          ? `口径：start_time~end_time 窗口内 pending 告警 total · 另处置中 ${fmtInt(disp.processing)}`
          : '告警处置统计不可用',
        right: h(Tag, { tone: 'crit' }, '需关注'),
      }),
      h(KpiCard, {
        label: '已处置数',
        value: alarmHandled === null ? '—' : fmtInt(alarmHandled),
        valueColor: T.ok,
        sub: disp
          ? `口径：窗口内 resolved+ignored 告警合计 · 处置率 ${closedPercent}%`
          : '告警处置统计不可用',
        right: h(Tag, { tone: 'ok' }, '已闭环'),
      }),
      h(KpiCard, {
        label: 'AI 研判耗时',
        value: dataPending ? '…' : (avgTriageMs === null ? '—' : fmtDuration(avgTriageMs)),
        sub: avgTriageMs === null
          ? '暂无含耗时记录的研判归档（新研判起计入）'
          : `口径：本地归档研判平均耗时 · 有效样本 ${fmtInt(triageDurations.length)} 份`,
        right: h('span', { style: { color: T.ink3 } }, '均值'),
      }),
    ),
    // ---- 第一排：堆叠趋势 + AI 折线 & 定性环形 ----
    h('div', { style: { display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 14, marginBottom: 14 } },
      h(Card, {
        title: '告警等级堆叠趋势 & AI 自动研判量',
        hint: `柱状：sodp_alarm_search 等级聚合（${range === '24h' ? '12×2h 桶' : '按自然日'} · 基于最新采样） · 折线：本地 Agent 研判场次`,
        right: h('div', { style: { display: 'flex', gap: 14, fontSize: 12, color: T.ink2, flexWrap: 'wrap' } },
          [['严重', T.crit], ['高危', T.high], ['中危', T.med], ['低危', T.low]].map(([label, color]) => h('span', { key: label },
            h('i', { style: { display: 'inline-block', width: 9, height: 9, borderRadius: 2, marginRight: 5, background: color } }), label)),
          h('span', null, h('i', { style: { display: 'inline-block', width: 9, height: 9, borderRadius: '50%', marginRight: 5, background: T.accent } }), 'AI 研判场次')),
      }, h(TrendChart, { days: trendDays })),
      h(Card, {
        title: 'AI 研判定性分布',
        hint: '本地归档 verdict 分布 · 未定性计入 dim 段',
      },
        h('div', { style: { display: 'flex', alignItems: 'center', gap: 18, marginBottom: 14 } },
          h(Donut, { segments: ringSegments, centerTop: ringTotal, centerSub: '已研判案件' }),
          h('div', { style: { flex: 1, fontSize: 12.5, display: 'flex', flexDirection: 'column', gap: 7, color: T.ink1 } },
            ringSegments.map((seg) => {
              const tone = TAG_TONES[seg.tone];
              return h('div', { key: seg.label, style: { display: 'flex', justifyContent: 'space-between' } },
                h('span', null, h('i', { style: { display: 'inline-block', width: 7, height: 7, borderRadius: '50%', marginRight: 6, background: tone.color } }), ` ${seg.label}`),
                h('b', { style: { fontVariantNumeric: 'tabular-nums' } },
                  `${seg.value} (${ringTotal > 0 ? Math.round((seg.value / ringTotal) * 100) : 0}%)`));
            }),
            stats.archived.length === 0
              ? h('div', { style: { color: T.ink3, fontSize: 12 } }, '暂无本地归档（值班台一键研判后计入）')
              : null,
          ),
        ),
      ),
    ),
    // ---- 第二排：Top10 攻击类型 + Top 攻击源 IP（同款排行条，等高对齐） ----
    h('div', { style: { display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 14, marginBottom: 14 } },
      h(Card, { title: '高频攻击类型 Top 10', hint: `口径：start_time~end_time 窗口内 alarm_type 聚合（${stats.topTypesExact ? 'BI 服务端精确聚合' : '基于最新采样'}）` },
        topTypes.length === 0
          ? h('div', { style: { color: T.ink3, fontSize: 12.5, padding: '10px 0' } }, '采样窗口内暂无告警数据')
          : topTypes.map((row) => h(RankRow, {
            key: row.name,
            label: row.name,
            percent: Math.round((row.count / maxTypeCount) * 100),
            count: row.count,
            color: SEV_META[row.level]?.color ?? TAG_TONES.dim.color,
          }))),
      h(Card, {
        title: '高频攻击源 IP',
        hint: `口径：start_time~end_time 窗口内独立${ipPublicOnly ? '公网' : ''} src_ip（${stats.topIpsExact ? 'BI 服务端精确聚合' : '基于最新采样'}）· 点击行跳画像/FQL 速查（FQL 计数与本榜同口径）`,
        right: h('div', { style: { display: 'inline-flex', border: `1px solid ${T.border}`, borderRadius: 6, overflow: 'hidden' } },
          [['全部', false], ['仅公网', true]].map(([label, value]) => h('button', {
            key: label, type: 'button',
            onClick: () => setIpPublicOnly(value),
            style: {
              border: 'none', padding: '2px 8px', fontSize: 11, cursor: 'pointer',
              background: ipPublicOnly === value ? T.accentSoft : 'transparent',
              color: ipPublicOnly === value ? T.accent : T.ink3,
              fontWeight: ipPublicOnly === value ? 600 : 400,
            },
          }, label))),
      },
        topIps.length === 0
          ? h('div', { style: { color: T.ink3, fontSize: 12.5, padding: '10px 0' } }, ipPublicOnly ? '采样窗口内暂无公网攻击源' : '采样窗口内暂无攻击源数据')
          : topIps.map((row) => h('div', {
            key: row.ip,
            onClick: () => onQuickHunt?.(row.ip, fqlWindow),
            title: `画像/FQL 速查（${range === '24h' ? '近 24 小时' : '近 7 天'}窗口）：src_ip = "${row.ip}"`,
            style: { cursor: typeof onQuickHunt === 'function' ? 'pointer' : 'default', borderRadius: 6 },
          }, h(RankRow, {
            label: row.ip,
            percent: Math.round((row.count / maxIpCount) * 100),
            count: row.count,
            color: SEV_META[row.level]?.color ?? TAG_TONES.dim.color,
            mono: true,
          })))),
    ),
  );
}

// ============================================================================
// ConsoleWorkbench 接线变更（由 lead 在 client.js 落地）：
//
// 1. 新增攻击类型跳转回调（放在 quickHunt 附近，约 1358 行后）：
//      const huntType = useCallback((typeName) => {
//        setHunting((cur) => ({ ...cur, datasource: 'alarm', fql: `alarm_type LIKE "%${typeName}%"` }));
//        setTab('hunting');
//        showToast(`已在 FQL 速查填入 alarm_type LIKE "%${typeName}%"`);
//      }, []);
//
// 2. OverviewTab 挂载点（约 1436 行）改为：
//      tab === 'overview' ? h(OverviewTab, { ctx, range, onQuickHunt: quickHunt, onHuntType: huntType }) : null,
//    （ctx 为 ConsoleWorkbench 既有 props；quickHunt 既有回调复用。）
//
// 3. 删除 mock 常量：MOCK_KPIS / MOCK_TREND_7D / MOCK_VERDICT_RING /
//    MOCK_CLOSED_LOOP / MOCK_TOP_TYPES / MOCK_TOP_IPS / MOCK_HEAT
//    （约 65-123 行；MOCK_HEAT_DAYS 与 HEAT_COLORS 保留）。
//
// 4. 头部「↻ 刷新数据」按钮可顺带触发 OverviewTab 重拉：因 useOverviewData 的
//    refresh 在组件内部，如需页头联动，可给 ConsoleWorkbench 增设
//    overviewRefreshKey state 并作为 OverviewTab 的 key 或透传 prop（本片段
//    未强制，KPI 卡/图表随 range 切换与重试按钮自刷新）。
// ============================================================================
    // ======================================================================
    // 卡 U2.7：Tab4「FQL 与情报速查」client 侧片段（dev/u27-hunting.js）。
    //
    // 拼接说明（供 lead 合入 client.js 时参考）：
    //   1. 本文件整体位于插件 factory 闭包内（4 空格缩进），整块替换现版
    //      HuntingTab（client.js 约 1196-1253 行）。
    //   2. 合入时删除 mock 常量 MOCK_FQL_ROWS / MOCK_IOC_PROFILE；
    //      MOCK_FQL_PRESETS 由本文件的 FQL_TEMPLATES 取代——ConsoleWorkbench
    //      初始化行 `fql: MOCK_FQL_PRESETS[0].expr` 改为 `fql: FQL_TEMPLATES[0].expr`。
    //   3. ctx 获取（props 契约 { hunting, setHunting } 不变，quickHunt 兼容）：
    //      优先 props.ctx（推荐工作台渲染行改为 h(HuntingTab, { hunting, setHunting, ctx })），
    //      或在 ConsoleWorkbench 任意位置对 HUNTING_CTX_REF.current 赋值 ctx；
    //      两者缺省时 RPC 返回「不可用」提示，UI 不崩溃。
    //   4. 空态约束：不自动执行 FQL，不自动查询 IOC（无任何 useEffect 自动触发）。
    //
    // 依赖闭包符号：h、useState/useEffect/useCallback/useRef、T、TAG_TONES、
    //   Card/Btn/Tag/SevTag/Chip/TextInput/SelectBox/EvidenceBox/tdStyle、
    //   callSodp(ctx, tool, args, { timeoutMs })、getFace、showToast。
    //
    // 真实 schema（2026-12-08 真机实测，与本实现逐字段核对）：
    //   - sodp_fql_query({datasource,filter,page,page_size,start_time?}) → data.data =
    //     { parsed_filter, items, total, page, page_size }（FQL 走 filter 参数，
    //     query 被平台静默忽略——2026-12-09 真机复核修正）；行含 alarm_id /
    //     threat_level（字符串数字，如 "2"）/ threat_name / alarm_type /
    //     alarm_time（ISO UTC，如 "2026-12-08T11:15:10Z"）/ src_ip / dst_ip /
    //     attack_outcome / customer_name / alarm_count（字符串）。
    //   - sodp_fql_validate({datasource,filter}) → { status, message,
    //     data:{ valid, errors:[{message}] } }；失败仅提示不拦截执行。
    //   - sodp_intelligence_query({ioc,ioc_type}) → { status, message, data }；
    //     status 200=命中；1002=平台无情报（中性提示，非错误）。
    //   - sodp_ip_profile({ip}) → data.data = { ip, ip_type, window:{start,end},
    //     data_quality:{ degraded_sources, as_of }, summary:{ alarm_count,
    //     first_seen, last_seen, active_days } }；全零时间
    //     （0001-01-01T00:00:00Z）与 0 值按 '-' 显示。
    // ======================================================================

    const U27_MONO_FONT = 'ui-monospace, SFMono-Regular, Menlo, monospace';

    // ---- FQL 快捷模板（原 MOCK_FQL_PRESETS 迁移更名）----
    // expr 已于 2026-12-08 经真机 sodp_fql_validate(datasource=alarm) 校验通过。
    // 与 mock 原句差异（原句在真实 FQL 语法下不可执行）：
    //   - attack_outcome = "success"：真实枚举无 success（pass/allowed/blocked/reject/drop/black/white/logged/detected），
    //     「攻击成功」改写为 threat_level IN (1, 2) AND attack_outcome IN ("pass", "allowed")（高危且未被阻断）。
    //   - count > 50：alarm 数据源无 count/alarm_count 可过滤字段，改用 threat_name LIKE "%爆破%" 表达爆破语义。
    const FQL_TEMPLATES = [
      { label: '攻击成功高危告警', expr: 'threat_level IN (1, 2) AND attack_outcome IN ("pass", "allowed")' },
      { label: '疑似 C2 远控外联', expr: 'alarm_type LIKE "%C2%" OR alarm_type LIKE "%远控%"' },
      { label: '高频横向爆破', expr: 'dst_port IN (445, 3389, 22) AND threat_name LIKE "%爆破%"' },
    ];

    const U27_DATASOURCE_OPTIONS = [
      { value: 'alarm', label: 'datasource: alarm (聚合告警)' },
      { value: 'incident', label: 'datasource: incident (安全事件)' },
      { value: 'event', label: 'datasource: event (原始日志)' },
    ];

    // 注：FQL 页原「不限时间/近1小时/近24小时/近7天」时间筛选表单已移除（2026-12-09），
    // 页内不设常驻时间筛选；态势榜点击经 hunting.fqlStartTime/fqlEndTime 透传
    // sodp_fql_query 的 start_time/end_time（与该榜采样窗口一致），未带入则不限时检索。

    // ---- IOC 自动判型（detectIocType 依据）----
    // 判定顺序：ip → domain → url → sha256 → sha1 → md5 → 其余 hash（空输入返回 null）。
    const U27_IPV4_SEG = '(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)';
    const U27_IPV4_ADDR = `${U27_IPV4_SEG}(?:\\.${U27_IPV4_SEG}){3}`;
    const U27_IPV4_RE = new RegExp(`^${U27_IPV4_ADDR}$`);
    // IPv6：8 组完整式 + 「::」压缩全形态 + ::ffff: 与压缩嵌 IPv4 尾（完整 V4 地址，u27 真机修复版）。
    const U27_IPV6_RE = new RegExp('^(?:' + [
      `(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}`,
      `(?:[0-9A-Fa-f]{1,4}:){1,7}:`,
      `(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4}`,
      `(?:[0-9A-Fa-f]{1,4}:){1,5}(?::[0-9A-Fa-f]{1,4}){1,2}`,
      `(?:[0-9A-Fa-f]{1,4}:){1,4}(?::[0-9A-Fa-f]{1,4}){1,3}`,
      `(?:[0-9A-Fa-f]{1,4}:){1,3}(?::[0-9A-Fa-f]{1,4}){1,4}`,
      `(?:[0-9A-Fa-f]{1,4}:){1,2}(?::[0-9A-Fa-f]{1,4}){1,5}`,
      `[0-9A-Fa-f]{1,4}:(?::[0-9A-Fa-f]{1,4}){1,6}`,
      `:(?::[0-9A-Fa-f]{1,4}){1,7}`,
      '::',
      `::(?:[Ff]{4}:)?${U27_IPV4_ADDR}`,
      `(?:[0-9A-Fa-f]{1,4}:){1,4}:${U27_IPV4_ADDR}`,
    ].join('|') + ')$');
    const U27_DOMAIN_RE = /^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$/;
    const U27_URL_RE = /^https?:\/\/\S+$/i;
    const U27_SHA256_RE = /^[0-9a-f]{64}$/i;
    const U27_SHA1_RE = /^[0-9a-f]{40}$/i;
    const U27_MD5_RE = /^[0-9a-f]{32}$/i;

    /** IOC 自动判型：IPv4/IPv6→ip；域名→domain；http(s)://→url；64/40/32 hex→sha256/sha1/md5；其余→hash；空→null。 */
    function detectIocType(value) {
      const v = String(value ?? '').trim();
      if (!v) return null;
      if (U27_IPV4_RE.test(v) || U27_IPV6_RE.test(v)) return 'ip';
      if (U27_DOMAIN_RE.test(v)) return 'domain';
      if (U27_URL_RE.test(v)) return 'url';
      if (U27_SHA256_RE.test(v)) return 'sha256';
      if (U27_SHA1_RE.test(v)) return 'sha1';
      if (U27_MD5_RE.test(v)) return 'md5';
      return 'hash';
    }

    // ---- 值显示宽容化：空值 / 0 / 全零时间（0001-01-01T00:00:00Z）一律显示 '-' ----
    function u27IsBlankOrZero(value) {
      if (value === null || value === undefined) return true;
      if (typeof value === 'number') return !Number.isFinite(value) || value === 0;
      if (typeof value === 'boolean') return false;
      const s = String(value).trim();
      if (!s || s === '-' || /^(?:0|0\.0+)$/.test(s)) return true;
      if (/^(?:0000|0001)-\d{2}-\d{2}[T ]00:00:00/.test(s)) return true;
      return s === '0000-00-00' || s === '0000-00-00 00:00:00' || s === '00:00:00';
    }
    function u27Display(value) {
      return u27IsBlankOrZero(value) ? '-' : String(value);
    }

    /** 时间显示：ISO UTC → 本地 HH:mm:ss（withDate 时带日期）；解析失败回退原串内 HH:mm:ss 或原串。 */
    function u27FormatTime(value, withDate) {
      const s = value === null || value === undefined ? '' : String(value).trim();
      if (!s || u27IsBlankOrZero(s)) return '-';
      const normalized = /^\d{4}-\d{2}-\d{2} /.test(s) ? s.replace(' ', 'T') : s;
      const hasZone = /(?:Z|[+-]\d{2}:?\d{2})$/i.test(normalized);
      const parsed = new Date(hasZone ? normalized : `${normalized}Z`); // 平台实测返回 UTC；无时区按 UTC 解析
      if (!Number.isNaN(parsed.getTime())) {
        const pad = (n) => String(n).padStart(2, '0');
        const time = `${pad(parsed.getHours())}:${pad(parsed.getMinutes())}:${pad(parsed.getSeconds())}`;
        return withDate ? `${pad(parsed.getFullYear())}-${pad(parsed.getMonth() + 1)}-${pad(parsed.getDate())} ${time}` : time;
      }
      const m = s.match(/(\d{1,2}:\d{2}:\d{2})/);
      return m ? m[1] : s;
    }

    // ---- attack_outcome 语义映射（平台工具文档）----
    const U27_BLOCKED_OUTCOMES = new Set(['reject', 'drop', 'blocked']);
    const U27_ALLOWED_OUTCOMES = new Set(['pass', 'allowed']);
    function u27OutcomeTag(outcome) {
      const key = String(outcome ?? '').trim().toLowerCase();
      if (U27_BLOCKED_OUTCOMES.has(key)) return { tone: 'ok', label: '已阻断' };
      if (U27_ALLOWED_OUTCOMES.has(key)) return { tone: 'med', label: '放行观测' };
      return { tone: 'dim', label: '-' };
    }

    /** 威胁等级 → SevTag（行数据 threat_level 实测为字符串数字，如 "2"；非法值显示 dim '-'）。 */
    const U27_LEVEL_KEYS = { 1: 'crit', 2: 'high', 3: 'med', 4: 'low' };
    function u27LevelTag(level) {
      const key = U27_LEVEL_KEYS[Number(level)];
      if (!key) return h(Tag, { tone: 'dim' }, '-');
      return h(SevTag, { sev: key });
    }

    /** ip_profile.data_quality.degraded_sources 非空 → 「部分信号降级：…」hint 串；空 → undefined。 */
    function u27DegradedHint(sources) {
      if (sources === null || sources === undefined) return undefined;
      const raw = Array.isArray(sources)
        ? sources
        : typeof sources === 'object'
          ? Object.entries(sources).map(([k, v]) => (v && typeof v === 'object' ? k : `${k}=${v}`))
          : [sources];
      const labels = raw.map((item) => {
        if (item === null || item === undefined) return '';
        if (typeof item === 'string') return item;
        if (typeof item === 'object') {
          const named = item.name ?? item.source ?? item.key;
          if (named !== undefined && named !== null) return String(named);
          const firstString = Object.values(item).find((v) => typeof v === 'string' && v);
          return firstString ?? JSON.stringify(item);
        }
        return String(item);
      }).filter((s) => s && s.trim());
      return labels.length > 0 ? `部分信号降级：${labels.join('、')}` : undefined;
    }

    /** 宽容提取对象内首批标量字段（跳过指定键与嵌套对象/空值），供情报命中字段列表渲染。 */
    function u27ScalarEntries(data, skipKeys) {
      if (!data || typeof data !== 'object' || Array.isArray(data)) return [];
      const skip = new Set(skipKeys ?? []);
      return Object.entries(data)
        .filter(([k, v]) => !skip.has(k) && v !== null && v !== undefined && v !== '' && typeof v !== 'object')
        .map(([k, v]) => [k, typeof v === 'boolean' ? (v ? '是' : '否') : u27Display(v)]);
    }

    /** 依次取首个非空字符串字段。 */
    function u27PickString(data, keys) {
      if (!data || typeof data !== 'object') return undefined;
      for (const k of keys) {
        const v = data[k];
        if (typeof v === 'string' && v.trim()) return v.trim();
        if (typeof v === 'number' && Number.isFinite(v)) return String(v);
      }
      return undefined;
    }

    /** 宽容读取置信度：0-1 小数 / 0-100 数值 / 带 % 字符串 → 「置信度 N%」。 */
    function u27ConfidenceLabel(data, keys) {
      if (!data || typeof data !== 'object') return undefined;
      for (const k of keys) {
        const v = data[k];
        if (v === null || v === undefined || v === '') continue;
        if (typeof v === 'string' && /%$/.test(v.trim())) return `置信度 ${v.trim()}`;
        const n = Number(v);
        if (Number.isFinite(n) && n > 0) return `置信度 ${Math.round(n <= 1 ? n * 100 : n)}%`;
      }
      return undefined;
    }

    /**
     * 卡 U2.7 FQL 检索状态 hook：validate + query 两步（timeout 30s）。
     * validate 失败/语法不通过仅记录 result.validateWarning 字符串，不拦截执行。
     * 返回 { phase: 'idle'|'loading'|'done'|'error', run(datasource, query, opts?), result, errorHint }；
     * opts.startTime / opts.endTime（ISO）→ 透传 sodp_fql_query 的 start_time / end_time 时间窗
     * （概览榜跳转入参；平台实测两参数均生效，start+end 构成闭区间窗口）。
     * result = { items, total, page, page_size, parsedFilter, validateWarning }。
     */
    function useFqlResult(ctx) {
      const [snapshot, setSnapshot] = useState({ phase: 'idle', result: null, errorHint: undefined });
      const seqRef = useRef(0);
      const run = useCallback(async (datasource, query, opts) => {
        const seq = ++seqRef.current;
        const fql = String(query ?? '').trim();
        if (!fql) {
          setSnapshot({ phase: 'error', result: null, errorHint: 'FQL 查询语句为空，请输入语句或点击快捷模板' });
          return;
        }
        setSnapshot({ phase: 'loading', result: null, errorHint: undefined });
        // 步骤 1：sodp_fql_validate 宽容校验（任何失败只落 warning 串）。
        let validateWarning;
        const validateRes = await callSodp(ctx, 'sodp_fql_validate', { datasource, filter: fql }, { timeoutMs: 30000 });
        if (seq !== seqRef.current) return; // 已被更新的请求取代，丢弃过期结果
        if (!validateRes.ok) {
          validateWarning = `语法校验不可用（${validateRes.errorHint ?? '未知原因'}），已继续执行查询`;
        } else {
          const vData = validateRes.data && typeof validateRes.data === 'object' ? validateRes.data : {};
          const vStatus = vData.status;
          if (vStatus !== undefined && Number(vStatus) !== 200) {
            validateWarning = `FQL 语法提示（status=${vStatus}）：${vData.message ?? '未知'}；已继续执行查询`;
          } else if (vData.data && vData.data.valid === false) {
            const firstError = Array.isArray(vData.data.errors) && vData.data.errors.length > 0
              ? vData.data.errors[0]?.message
              : null;
            validateWarning = `FQL 语法提示：${firstError ?? vData.message ?? '校验未通过'}；已继续执行查询`;
          }
        }
        // 步骤 2：sodp_fql_query 执行检索（opts.startTime/opts.endTime → start_time/end_time 时间窗）。
        // FQL 表达式走 filter 参数：query 被平台静默忽略（2026-12-09 真机实测：
        // query 入参 parsed_filter 为空、total=全表；filter 入参正常解析过滤）。
        const queryArgs = { datasource, query: '', filter: fql, page: 1, page_size: opts?.pageSize ?? 20 };
        const startTime = String(opts?.startTime ?? '').trim();
        const endTime = String(opts?.endTime ?? '').trim();
        if (startTime) queryArgs.start_time = startTime;
        if (endTime) queryArgs.end_time = endTime;
        // filter_classtype 是 API 请求参数（1=原生告警口径，同 alarm_search/BI），非 FQL 字段
        if (opts?.filterClassType !== undefined) queryArgs.filter_classtype = opts.filterClassType;
        const queryRes = await callSodp(ctx, 'sodp_fql_query', queryArgs, { timeoutMs: 30000 });
        if (seq !== seqRef.current) return;
        if (!queryRes.ok) {
          setSnapshot({
            phase: 'error',
            result: validateWarning ? { validateWarning } : null,
            errorHint: queryRes.errorHint ?? 'FQL 查询执行失败',
          });
          return;
        }
        const payload = queryRes.data?.data ?? {};
        const items = Array.isArray(payload.items) ? payload.items : [];
        const totalNum = Number(payload.total);
        setSnapshot({
          phase: 'done',
          result: {
            items,
            total: Number.isFinite(totalNum) ? totalNum : items.length,
            page: payload.page ?? 1,
            page_size: payload.page_size ?? 20,
            parsedFilter: typeof payload.parsed_filter === 'string' && payload.parsed_filter ? payload.parsed_filter : undefined,
            validateWarning,
          },
          errorHint: undefined,
        });
      }, [ctx]);
      return { phase: snapshot.phase, run, result: snapshot.result, errorHint: snapshot.errorHint };
    }

    /**
     * 卡 U2.7 IOC 情报 + 外部画像 hook：sodp_intelligence_query 与 sodp_ip_profile 并行（timeout 30s）。
     * ioc 非 ip 类型跳过画像（profile=null）。status 200=命中；1002=平台无情报（中性，非错误）。
     * 情报/画像就绪后追加第二阶段：sodp_ioc_verdict 把已查得证据直传 LLM 定性（timeout 45s，
     * verdict={phase:'loading'|'done'|'skipped'|'error', conclusion, skippedReason, errorHint}）。
     * 返回 { phase, run(value), intel:{hit, data, iocType, errorHint}, profile:{data, errorHint}, profileHint, verdict, errorHint }。
     */
    function useIocIntel(ctx) {
      const [snapshot, setSnapshot] = useState({
        phase: 'idle', intel: null, profile: null, profileHint: undefined, verdict: null, errorHint: undefined,
      });
      const seqRef = useRef(0);
      const run = useCallback(async (value, opts) => {
        const seq = ++seqRef.current;
        const webSearch = opts?.webSearch === true;
        const ioc = String(value ?? '').trim();
        const iocType = detectIocType(ioc);
        if (!ioc || !iocType) {
          const hint = '请输入有效的 IOC（支持 IP / 域名 / URL / MD5 / SHA1 / SHA256）';
          setSnapshot({ phase: 'error', intel: { hit: false, data: null, iocType: null, errorHint: hint }, profile: null, profileHint: undefined, verdict: null, errorHint: hint });
          return;
        }
        const wantsProfile = iocType === 'ip';
        setSnapshot({
          phase: 'loading',
          intel: { hit: false, data: null, iocType, errorHint: undefined },
          profile: wantsProfile ? { data: null, errorHint: undefined } : null,
          profileHint: undefined,
          verdict: null,
          errorHint: undefined,
        });
        const [intelRes, profileRes] = await Promise.all([
          callSodp(ctx, 'sodp_intelligence_query', { ioc, ioc_type: iocType }, { timeoutMs: 30000 }),
          wantsProfile ? callSodp(ctx, 'sodp_ip_profile', { ip: ioc }, { timeoutMs: 30000 }) : Promise.resolve(null),
        ]);
        if (seq !== seqRef.current) return;
        let intel;
        if (!intelRes.ok) {
          intel = { hit: false, data: null, iocType, errorHint: intelRes.errorHint ?? '威胁情报查询失败' };
        } else {
          const status = intelRes.data?.status;
          if (Number(status) === 200) {
            intel = { hit: true, data: intelRes.data?.data ?? intelRes.data, iocType, errorHint: undefined };
          } else if (Number(status) === 1002) {
            intel = { hit: false, data: null, iocType, errorHint: undefined };
          } else {
            intel = {
              hit: false, data: null, iocType,
              errorHint: `情报服务异常（status=${status ?? '未知'}）${intelRes.data?.message ? `：${intelRes.data.message}` : ''}`,
            };
          }
        }
        let profile = null;
        let profileHint;
        if (wantsProfile) {
          if (!profileRes || !profileRes.ok) {
            profile = { data: null, errorHint: profileRes?.errorHint ?? '外部 IP 画像查询失败' };
          } else {
            profile = { data: profileRes.data?.data ?? null, errorHint: undefined };
            profileHint = u27DegradedHint(profile.data?.data_quality?.degraded_sources);
          }
        }
        // 情报/画像先行落屏，随后第二阶段 LLM 定性（已查得证据直传，平台零重复查询）。
        // webSearch=true → agentic 联网研判：模型可调 osint_lookup 查公开 OSINT，预算更长。
        setSnapshot({ phase: 'done', intel, profile, profileHint, verdict: { phase: 'loading', webSearch }, errorHint: undefined });
        const verdictRes = await callSodp(ctx, 'sodp_ioc_verdict', {
          ioc,
          ioc_type: iocType,
          intelligence: intelRes.ok ? (intelRes.data ?? null) : { query_failed: true, error: intelRes.errorHint ?? '威胁情报查询失败' },
          ip_profile: wantsProfile
            ? (profileRes && profileRes.ok ? (profileRes.data?.data ?? null) : { query_failed: true, error: profileRes?.errorHint ?? '外部 IP 画像查询失败' })
            : undefined,
          ...(webSearch ? { web_search: true } : {}),
        }, { timeoutMs: webSearch ? 110000 : 45000 });
        if (seq !== seqRef.current) return;
        let verdict;
        if (!verdictRes.ok) {
          const hint = verdictRes.errorHint ?? 'LLM 研判调用失败';
          // 旧版本 host 插件的编排表无 sodp_ioc_verdict（execTool 未命中→转发网关→Unknown tool），
          // 或 toolDomains 未放行该工具——定性属渐进增强，降级为 skipped 提示而非红错。
          verdict = /unknown tool/i.test(hint)
            ? { phase: 'skipped', skippedReason: 'host 侧插件仍是旧版本（无 sodp_ioc_verdict 编排入口），需整体重启 Harness 刷新模块缓存' }
            : /工具不在当前工具域|policy_rejected/i.test(hint)
              ? { phase: 'skipped', skippedReason: '当前 toolDomains 策略未放行 sodp_ioc_verdict（需含 core 域）' }
              : { phase: 'error', errorHint: hint };
        } else {
          const payload = verdictRes.data && typeof verdictRes.data === 'object' ? verdictRes.data : {};
          if (payload.conclusion && typeof payload.conclusion === 'object') {
            verdict = { phase: 'done', conclusion: payload.conclusion, webSearches: payload.web_searches, webSearch };
          } else if (typeof payload.llm_skipped_reason === 'string' && payload.llm_skipped_reason) {
            verdict = { phase: 'skipped', skippedReason: payload.llm_skipped_reason };
          } else {
            const llmErr = Array.isArray(payload.partial_errors)
              ? payload.partial_errors.find((e) => typeof e?.stage === 'string' && e.stage.startsWith('llm'))
              : undefined;
            verdict = llmErr
              ? { phase: 'error', errorHint: String(llmErr.error ?? 'LLM 研判失败') }
              : { phase: 'skipped', skippedReason: '未返回定性结论' };
          }
        }
        setSnapshot((cur) => ({ ...cur, verdict }));
      }, [ctx]);
      return { phase: snapshot.phase, run, intel: snapshot.intel, profile: snapshot.profile, profileHint: snapshot.profileHint, verdict: snapshot.verdict, errorHint: snapshot.errorHint };
    }

    // ---- 渲染小件 ----
    function u27BulletRows(entries) {
      return entries.map(([label, value]) => h('div', { key: label, style: { fontSize: 12, color: T.ink2, lineHeight: 1.6 } },
        '• ', h('b', null, `${label}：`), value));
    }
    function u27IntelHeadline(data) {
      const name = u27PickString(data, ['threat_name', 'threatName', 'name', 'title', 'family']) ?? '已命中威胁情报';
      const confidence = u27ConfidenceLabel(data, ['confidence', 'confidence_level', 'confidenceLevel', 'score', 'risk_score']);
      return confidence ? `${name} · ${confidence}` : name;
    }
    function u27IntelTags(data) {
      const tags = data?.tags;
      if (!Array.isArray(tags) || tags.length === 0) return null;
      return h('div', { style: { display: 'flex', gap: 6, flexWrap: 'wrap', margin: '2px 0 8px' } },
        tags.slice(0, 12).map((tag, idx) => {
          const label = typeof tag === 'string' ? tag : u27PickString(tag, ['name', 'label', 'tag', 'key']) ?? JSON.stringify(tag);
          return h(Tag, { key: `${idx}-${String(label)}`, tone: 'high' }, label);
        }));
    }
    function u27ProfileRows(profileData) {
      const s = profileData?.summary ?? {};
      const rows = [
        ['告警次数', u27Display(s.alarm_count)],
        ['首次捕获', u27FormatTime(s.first_seen, true)],
        ['最近活跃', u27FormatTime(s.last_seen, true)],
        ['活跃天数', u27Display(s.active_days)],
      ];
      const asOf = u27FormatTime(profileData?.data_quality?.as_of, true);
      if (asOf !== '-') rows.push(['数据截至', asOf]);
      return rows;
    }
    function u27IpTypeLabel(profileData) {
      const t = profileData?.ip_type;
      if (t === 'external') return '外部 IP';
      if (t === 'internal') return '内部 IP';
      return u27Display(t);
    }

    // 模块级 ctx 暂存：ConsoleWorkbench 未透传 ctx 时的替代接线点（HUNTING_CTX_REF.current = ctx）。
    const HUNTING_CTX_REF = { current: null };

    /**
     * 卡 U2.7：Tab4 FQL 与情报速查（整函数替换现版 mock 实现）。
     * props 契约保持 { hunting, setHunting }（可选 ctx）——工作台 quickHunt 写
     * setHunting({ ioc, fql }) 与 datasource/fql/ioc 字段完全兼容。
     */
    function HuntingTab({ hunting, setHunting, ctx }) {
      const fqlCtx = ctx ?? HUNTING_CTX_REF.current;
      useEffect(() => { if (ctx) HUNTING_CTX_REF.current = ctx; }, [ctx]);
      const fql = useFqlResult(fqlCtx);
      const ioc = useIocIntel(fqlCtx);
      const [queriedIoc, setQueriedIoc] = useState('');
      const [iocWebSearch, setIocWebSearch] = useState(false);
      const fqlLoading = fql.phase === 'loading';
      const iocLoading = ioc.phase === 'loading';
      const fqlReady = String(hunting.fql ?? '').trim().length > 0;
      const iocReady = String(hunting.ioc ?? '').trim().length > 0;
      const liveType = detectIocType(hunting.ioc);

      const runFql = useCallback(() => {
        if (fql.phase === 'loading') return;
        // hunting.fqlStartTime/fqlEndTime 由态势榜点击带入（与该榜采样同窗）；未带入则不限时检索
        fql.run(hunting.datasource, hunting.fql, { startTime: hunting.fqlStartTime, endTime: hunting.fqlEndTime });
      }, [fql, hunting.datasource, hunting.fql, hunting.fqlStartTime, hunting.fqlEndTime]);
      const runIoc = useCallback(() => {
        if (ioc.phase === 'loading') return;
        const value = String(hunting.ioc ?? '').trim();
        setQueriedIoc(value);
        ioc.run(value, { webSearch: iocWebSearch });
      }, [ioc, hunting.ioc, iocWebSearch]);

      return h('section', null,
        h('div', { style: { display: 'grid', gridTemplateColumns: 'minmax(0, 1.55fr) minmax(0, 1fr)', gap: 14, alignItems: 'start' } },
          // ---- 左卡：FQL 交互式检索 ----
          h(Card, {
            title: 'FQL 交互式检索（sodp_fql_query）',
            hint: '语法与桌面端告警/事件/日志检索一致；执行前经 sodp_fql_validate 宽容校验（校验失败仅黄色提示，不拦截查询）',
            right: h(SelectBox, {
              value: hunting.datasource,
              onChange: (value) => setHunting((cur) => ({ ...cur, datasource: value })),
              options: U27_DATASOURCE_OPTIONS,
            }),
          },
            h('div', { style: { display: 'flex', gap: 8, marginBottom: 10 } },
              h(TextInput, {
                value: hunting.fql,
                onChange: (value) => setHunting((cur) => ({ ...cur, fql: value })),
                onKeyDown: (e) => { if (e.key === 'Enter') runFql(); },
                minWidth: 0, width: '100%', mono: true,
                placeholder: '例如 threat_level IN (1, 2) AND attack_outcome IN ("pass", "allowed")',
              }),
              h(Btn, { tone: 'primary', onClick: runFql, disabled: fqlLoading || !fqlReady, style: { whiteSpace: 'nowrap' } },
                fqlLoading ? '查询中…' : '查询'),
            ),
            h('div', { style: { display: 'flex', gap: 6, flexWrap: 'wrap', marginBottom: 12 } },
              h('span', { style: { fontSize: 11.5, color: T.ink3 } }, '快捷模板：'),
              FQL_TEMPLATES.map((tpl) => h(Chip, {
                key: tpl.label,
                onClick: () => setHunting((cur) => ({ ...cur, fql: tpl.expr })),
              }, tpl.label)),
              hunting.fqlStartTime ? h(Chip, {
                key: 'fql-time-window',
                title: '时间窗随态势榜点击带入（sodp_fql_query start_time/end_time）· 点击移除，恢复不限时检索',
                onClick: () => setHunting((cur) => ({ ...cur, fqlStartTime: undefined, fqlEndTime: undefined })),
              }, `⏱ ${formatHistoryTime(new Date(hunting.fqlStartTime).getTime())} ~ ${formatHistoryTime(new Date(hunting.fqlEndTime).getTime())} ×`) : null,
            ),
            fql.result?.validateWarning ? h('div', {
              style: {
                fontSize: 12, color: T.high, background: T.soft.high,
                border: `1px solid ${TAG_TONES.high.border}`, borderRadius: 6,
                padding: '6px 10px', marginBottom: 10,
              },
            }, `⚠ ${fql.result.validateWarning}`) : null,
            fql.phase === 'done' && fql.result ? h('div', { style: { display: 'flex', gap: 10, alignItems: 'baseline', flexWrap: 'wrap', marginBottom: 8 } },
              h('span', { style: { fontSize: 13, fontWeight: 600, color: T.ink1, fontVariantNumeric: 'tabular-nums' } },
                `命中 ${Number(fql.result.total ?? 0).toLocaleString()} 条`),
              h('span', { style: { fontSize: 11.5, color: T.ink3 } },
                `第 ${fql.result.page ?? 1} 页 · 每页 ${fql.result.page_size ?? 20} 条`),
              fql.result.parsedFilter ? h('span', {
                title: fql.result.parsedFilter,
                style: { fontSize: 11, color: T.ink3, fontFamily: U27_MONO_FONT, maxWidth: 360, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' },
              }, `解析：${fql.result.parsedFilter.slice(0, 200)}`) : null,
            ) : null,
            fql.phase === 'error'
              ? h(EvidenceBox, { title: 'FQL 检索失败', style: { borderColor: TAG_TONES.crit.border } },
                  h('div', { style: { display: 'flex', gap: 10, alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap' } },
                    h('span', { style: { color: T.crit, fontSize: 12.5, wordBreak: 'break-all' } },
                      fql.errorHint ?? '执行失败，请稍后重试'),
                    h(Btn, { sm: true, onClick: runFql }, '↻ 重试'),
                  ))
              : h('div', { style: { borderTop: `1px solid ${T.border}`, fontSize: 12.5 } },
                  fql.phase === 'loading'
                    ? h('div', { style: { textAlign: 'center', color: T.ink3, padding: 22 } },
                        'FQL 检索中…（sodp_fql_validate → sodp_fql_query，超时 30s）')
                    : (fql.result?.items?.length ?? 0) === 0
                      ? h('div', { style: { textAlign: 'center', color: T.ink3, padding: 22 } },
                          fql.phase === 'done'
                            ? '无命中记录，可调整 FQL 条件或切换 datasource 后重试'
                            : '输入 FQL 语句或点击快捷模板，点「查询」运行真实查询')
                      : fql.result.items.map((row, idx) => {
                          const name = u27Display(row.threat_name ?? row.alarm_type);
                          const outcome = u27OutcomeTag(row.attack_outcome);
                          const extras = [
                            u27IsBlankOrZero(row.customer_name) ? null : u27Display(row.customer_name),
                            Number(row.alarm_count) > 1 ? `聚合 ${u27Display(row.alarm_count)} 次` : null,
                          ].filter(Boolean);
                          return h('div', { key: row.alarm_id ?? `row-${idx}`, style: { padding: '9px 0', borderBottom: `1px solid ${T.borderSubtle}` } },
                            h('div', { style: { display: 'flex', alignItems: 'flex-start', gap: 8 } },
                              h('span', { className: 'num', style: { fontVariantNumeric: 'tabular-nums', whiteSpace: 'nowrap', color: T.ink3, fontSize: 12, lineHeight: '20px', flexShrink: 0 } },
                                u27FormatTime(row.alarm_time)),
                              h('span', { style: { flexShrink: 0 } }, u27LevelTag(row.threat_level)),
                              h('span', {
                                title: name,
                                style: {
                                  flex: '1 1 auto', minWidth: 0, color: T.ink1, lineHeight: 1.45, overflowWrap: 'anywhere',
                                  display: '-webkit-box', WebkitBoxOrient: 'vertical', WebkitLineClamp: 2, overflow: 'hidden',
                                },
                              }, name),
                              h('span', { style: { flexShrink: 0 } },
                                h(Tag, { tone: outcome.tone, title: row.attack_outcome ? String(row.attack_outcome) : undefined }, outcome.label)),
                            ),
                            h('div', { style: { marginTop: 4, fontSize: 11.5, display: 'flex', gap: 10, alignItems: 'baseline', flexWrap: 'wrap' } },
                              h('span', { style: { fontFamily: U27_MONO_FONT, color: T.ink2, whiteSpace: 'nowrap' } },
                                `${u27Display(row.src_ip)} → ${u27Display(row.dst_ip)}`),
                              extras.length > 0
                                ? h('span', { style: { color: T.ink3, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' } }, extras.join(' · '))
                                : null,
                            ),
                          );
                        })),
          ),
          // ---- 右卡：IOC 威胁情报 & 外部 IP 画像 ----
          h(Card, {
            title: 'IOC 威胁情报 & 外部 IP 画像',
            hint: '自动判型调用 sodp_intelligence_query；IP 类型并行拉取 sodp_ip_profile 外部画像；证据就绪后经 sodp_ioc_verdict 接入 LLM 定性；勾选「联网研判」模型可自行查公开 OSINT（ThreatFox/URLhaus/ipinfo/DNS/crt.sh 等）补充证据',
          },
            h('div', { style: { display: 'flex', gap: 8, marginBottom: 8 } },
              h(TextInput, {
                value: hunting.ioc,
                onChange: (value) => setHunting((cur) => ({ ...cur, ioc: value })),
                onKeyDown: (e) => { if (e.key === 'Enter') runIoc(); },
                minWidth: 0, width: '100%', mono: true,
                placeholder: 'IP / 域名 / URL / 哈希，例如 45.83.192.14',
              }),
              h(Btn, { onClick: runIoc, disabled: iocLoading || !iocReady, style: { whiteSpace: 'nowrap' } },
                iocLoading ? '查询中…' : '查询'),
            ),
            h('div', { style: { marginBottom: 10, display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' } },
              liveType
                ? h(Tag, { tone: 'info' }, `自动判型：${liveType}`)
                : h('span', { style: { fontSize: 11.5, color: T.ink3 } }, '输入后自动判型（ip / domain / url / md5 / sha1 / sha256 / hash）'),
              h('label', { style: { display: 'flex', alignItems: 'center', gap: 4, fontSize: 11.5, color: T.ink3, cursor: 'pointer' },
                  title: 'LLM 定性阶段模型可自行联网查公开 OSINT（ThreatFox/URLhaus/ipinfo/BGPView/DNS/crt.sh/MalwareBazaar/hashlookup）补充证据；较慢（最多 ~110s）' },
                h('input', { type: 'checkbox', checked: iocWebSearch, onChange: (e) => setIocWebSearch(e.target.checked) }),
                '联网研判')),
            h(EvidenceBox, null,
              h('div', { style: { display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, marginBottom: 8, flexWrap: 'wrap' } },
                h('div', { style: { display: 'flex', alignItems: 'center', gap: 8, minWidth: 0 } },
                  h('span', { style: { fontFamily: U27_MONO_FONT, fontSize: 15, fontWeight: 700, color: T.ink1, wordBreak: 'break-all' } },
                    queriedIoc || String(hunting.ioc ?? '').trim() || '待输入 IOC'),
                  ioc.intel?.iocType ? h(Tag, { tone: 'info' }, `ioc_type: ${ioc.intel.iocType}`) : null,
                ),
                ioc.phase === 'loading' ? h(Tag, { tone: 'dim' }, '查询中…')
                  : ioc.intel?.hit ? h(Tag, { tone: 'crit' }, u27IntelHeadline(ioc.intel.data))
                  : ioc.intel?.errorHint ? h(Tag, { tone: 'high' }, '情报查询异常')
                  : ioc.phase === 'done' ? h(Tag, { tone: 'dim' }, '平台情报库无该 IOC 记录')
                  : null,
              ),
              ioc.phase === 'idle' ? h('div', { style: { fontSize: 12, color: T.ink3, lineHeight: 1.6 } },
                '输入 IOC 后点「查询」：并行执行平台威胁情报与（IP 类型）外部画像查询，本页不自动发起请求。') : null,
              ioc.phase === 'loading' ? h('div', { style: { fontSize: 12, color: T.ink3, lineHeight: 1.6 } },
                '威胁情报查询中…', ioc.intel?.iocType === 'ip' ? h('div', null, '外部 IP 画像查询中…') : null) : null,
              ioc.intel?.errorHint ? h('div', { style: { display: 'flex', gap: 8, alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', marginBottom: 4 } },
                h('span', { style: { fontSize: 12, color: T.crit, wordBreak: 'break-all' } }, ioc.intel.errorHint),
                h(Btn, { sm: true, onClick: runIoc }, '↻ 重试')) : null,
              ioc.intel?.hit && ioc.intel.data ? [
                u27IntelTags(ioc.intel.data),
                h('div', { key: 'fields', style: { fontSize: 12, color: T.ink2, lineHeight: 1.6 } },
                  u27BulletRows(u27ScalarEntries(ioc.intel.data, ['threat_name', 'threatName', 'name', 'title', 'family', 'confidence', 'confidence_level', 'confidenceLevel', 'score', 'risk_score', 'tags']))),
              ] : (!ioc.intel?.errorHint && ioc.phase === 'done')
                ? h('div', { style: { fontSize: 12, color: T.ink3, lineHeight: 1.6 } },
                    '平台情报库无该 IOC 记录（status=1002，属中性结果而非错误）。')
                : null,
              ioc.intel?.iocType === 'ip' ? h('div', { style: { marginTop: 10, borderTop: `1px solid ${T.borderSubtle}`, paddingTop: 8 } },
                h('div', { style: { fontSize: 11.5, color: T.ink3, marginBottom: 6, textTransform: 'uppercase', letterSpacing: '0.03em' } },
                  '外部 IP 画像 · sodp_ip_profile'),
                ioc.profile?.errorHint ? h('div', { style: { fontSize: 12, color: T.crit, wordBreak: 'break-all' } }, ioc.profile.errorHint)
                  : ioc.profile?.data ? [
                      h('div', { key: 'ip', style: { fontSize: 12.5, color: T.ink1, marginBottom: 4 } },
                        h('b', null, u27Display(ioc.profile.data.ip)), ` · ${u27IpTypeLabel(ioc.profile.data)}`),
                      ioc.profile.data.window ? h('div', { key: 'win', style: { fontSize: 12, color: T.ink2, lineHeight: 1.6 } },
                        '• ', h('b', null, '统计窗口：'),
                        `${u27FormatTime(ioc.profile.data.window.start, true)} ~ ${u27FormatTime(ioc.profile.data.window.end, true)}`) : null,
                      ...u27BulletRows(u27ProfileRows(ioc.profile.data)).map((row, i) => h('div', { key: `prow-${i}` }, row)),
                    ]
                  : ioc.phase === 'loading' ? h('div', { style: { fontSize: 12, color: T.ink3 } }, '画像查询中…')
                  : null,
                ioc.profileHint ? h('div', { style: { fontSize: 12, color: T.high, marginTop: 6 } }, `⚠ ${ioc.profileHint}`) : null,
              ) : (ioc.phase === 'done' && ioc.intel?.iocType && ioc.intel.iocType !== 'ip')
                ? h('div', { style: { fontSize: 11.5, color: T.ink3, marginTop: 8 } }, '非 IP 类型，已跳过外部画像（sodp_ip_profile 仅支持 IP）。')
                : null,
              // ---- LLM 定性（sodp_ioc_verdict：情报/画像证据就绪后接入大模型）----
              ioc.phase === 'done' && ioc.verdict ? h('div', { style: { marginTop: 10, borderTop: `1px solid ${T.borderSubtle}`, paddingTop: 8 } },
                h('div', { style: { fontSize: 11.5, color: T.ink3, marginBottom: 6, textTransform: 'uppercase', letterSpacing: '0.03em' } },
                  `LLM 定性 · sodp_ioc_verdict${ioc.verdict.webSearch ? ' · 联网研判' : ''}`),
                ioc.verdict.phase === 'loading'
                  ? h('div', { style: { fontSize: 12, color: T.ink3 } },
                      ioc.verdict.webSearch
                        ? '联网研判中…（模型可自行调用 osint_lookup 查公开 OSINT，最多 ~110s）'
                        : 'LLM 研判中…（Harness 部署默认模型，超时 45s）')
                  : ioc.verdict.phase === 'done' && ioc.verdict.conclusion ? [
                      h('div', { key: 'vt', style: { display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap', marginBottom: 4 } },
                        h(Tag, { tone: U23_VERDICT_TONES[ioc.verdict.conclusion.verdict] ?? 'dim' },
                          ioc.verdict.conclusion.verdict_label ?? ioc.verdict.conclusion.verdict ?? '待人工研判'),
                        ioc.verdict.conclusion.model
                          ? h(Tag, { tone: 'dim' }, `LLM · ${String(ioc.verdict.conclusion.model).slice(0, 40)}`) : null,
                        ioc.verdict.conclusion.partial === true ? h(Tag, { tone: 'high' }, '断流回收') : null,
                        Array.isArray(ioc.verdict.webSearches) && ioc.verdict.webSearches.length
                          ? h(Tag, { tone: 'info' }, `联网 ${ioc.verdict.webSearches.length} 次`) : null,
                      ),
                      Array.isArray(ioc.verdict.webSearches) && ioc.verdict.webSearches.length
                        ? h('div', { key: 'ws', style: { fontSize: 11.5, color: T.ink3, lineHeight: 1.6, marginBottom: 4 } },
                            ioc.verdict.webSearches.map((s, i) => h('div', { key: `ws-${i}` },
                              `• ${s.tool ?? 'osint'} ${s.ok === false ? '失败' : '成功'} ${typeof s.ms === 'number' ? `(${(s.ms / 1000).toFixed(1)}s)` : ''}：`,
                              h('span', { style: { fontFamily: U27_MONO_FONT } }, JSON.stringify(s.args ?? {}).slice(0, 120)))))
                        : null,
                      ioc.verdict.conclusion.summary
                        ? h('div', { key: 'vs', style: { fontSize: 12, color: T.ink2, lineHeight: 1.6 } },
                            '• ', h('b', null, '研判依据：'), ioc.verdict.conclusion.summary) : null,
                      ioc.verdict.conclusion.advice
                        ? h('div', { key: 'va', style: { fontSize: 12, color: T.ink2, lineHeight: 1.6 } },
                            '• ', h('b', null, '处置建议：'), ioc.verdict.conclusion.advice) : null,
                    ]
                  : ioc.verdict.phase === 'skipped'
                    ? h('div', { style: { fontSize: 12, color: T.ink3 } }, `LLM 未定性（${ioc.verdict.skippedReason ?? '未接入'}）`)
                    : h('div', { style: { fontSize: 12, color: T.crit, wordBreak: 'break-all' } }, ioc.verdict.errorHint ?? 'LLM 研判失败'),
              ) : null,
            ),
          ),
        ),
      );
    }

    // ---- 工作台根组件（Tab 骨架 + 头部 + 共享状态）----
    // ===== 工作台数据面板缓存（SWR）：切走再回/整体重挂时秒开回放上次数据，过期后台静默刷新 =====
    // 内存 Map 为主，sessionStorage 镜像兜底：页面刷新后内存清空，命中镜像回灌，
    // fresh 判定仍按各调用方 TTL（详情 5min、默认 90s），镜像只避免刷新后重复拉取。
    const WB_CACHE = new Map(); // key -> { at, data, sig }
    const WB_FRESH_MS = 90 * 1000; // 90s 内视为新鲜：重挂不再发请求
    const WB_LS_PREFIX = 'sodp:wb:';
    // Map/Set 不可直接 JSON 化（custMap/flywheel.byGroup/stats.byBucket 等均为 Map）。
    const wbReplacer = (k, v) => (v instanceof Map
      ? { $wbMap: [...v.entries()] }
      : v instanceof Set ? { $wbSet: [...v.values()] } : v);
    const wbReviver = (k, v) => (v && typeof v === 'object'
      ? (Array.isArray(v.$wbMap) ? new Map(v.$wbMap) : Array.isArray(v.$wbSet) ? new Set(v.$wbSet) : v)
      : v);
    /** sessionStorage 镜像中最旧的一条 key（配额淘汰用）。 */
    function wbOldestPersisted() {
      let oldestKey = null; let oldestAt = Infinity;
      try {
        for (let i = 0; i < sessionStorage.length; i += 1) {
          const k = sessionStorage.key(i);
          if (!k || !k.startsWith(WB_LS_PREFIX)) continue;
          try {
            const e = JSON.parse(sessionStorage.getItem(k));
            if (e && typeof e.at === 'number' && e.at < oldestAt) { oldestAt = e.at; oldestKey = k; }
          } catch (e) { /* 损坏条目跳过 */ }
        }
      } catch (e) { return null; }
      return oldestKey;
    }
    function wbPersist(key, entry) {
      let raw;
      try { raw = JSON.stringify(entry, wbReplacer); } catch (e) { return; }
      try { sessionStorage.setItem(WB_LS_PREFIX + key, raw); } catch (e) {
        // 配额满：淘汰最旧镜像条目重试一次，仍失败则退化为纯内存缓存
        const oldest = wbOldestPersisted();
        if (!oldest || oldest === WB_LS_PREFIX + key) return;
        try { sessionStorage.removeItem(oldest); sessionStorage.setItem(WB_LS_PREFIX + key, raw); } catch (e2) { /* ignore */ }
      }
    }
    function wbRestore(key) {
      try {
        const raw = sessionStorage.getItem(WB_LS_PREFIX + key);
        if (!raw) return null;
        const entry = JSON.parse(raw, wbReviver);
        return entry && typeof entry.at === 'number' ? entry : null;
      } catch (e) { return null; }
    }
    function wbGet(key, ttlMs = WB_FRESH_MS) {
      let hit = WB_CACHE.get(key);
      if (!hit) {
        hit = wbRestore(key); // 刷新页面后内存空，从镜像回灌
        if (hit) WB_CACHE.set(key, hit);
      }
      if (!hit) return null;
      return { at: hit.at, data: hit.data, sig: hit.sig, fresh: (Date.now() - hit.at) < ttlMs };
    }
    function wbSet(key, data, sig = '') {
      const entry = { at: Date.now(), data, sig };
      WB_CACHE.set(key, entry);
      wbPersist(key, entry);
    }

    // ======================================================================
    // 卡 U4.1：「检测规则」速查（IDS 规则库，弹窗形态）
    //
    // 数据契约（网关 sodp/execTool 透传，字段名全部宽容提取）：
    //   - sodp_rules_history { sid:number } → { items:[{ sid, version, action,
    //     updated_at, content }] }（schema 对齐 lib/tools/triage-alarm.js
    //     summarizeRuleHistory 实测口径）；
    //   - sodp_rules_list { page, page_size, keyword?, sid? } → data/items/list
    //     行数组 + pagination（部分部署列表行已带 content/rule 规则体）。
    //   - 两工具均属 ids_rule 工具域：toolDomains 未包含时 execTool 返回
    //     POLICY_REJECTED「工具不在当前工具域内」→ 配置引导卡（不静默失败）。
    //
    // 入口：告警侧「命中规则」/rule_id 字段经 RuleIdText 渲染为可点击 sid，
    // 点击回调 onLookupRule 由 ConsoleWorkbench 注入（弹出 RuleLookupModal 并自动载入）。
    // ======================================================================

    /** 规则 sid 候选提取：告警字段值里 ≥3 位连续数字视为 sid（Snort/Suricata sid 纯数字）。 */
    function extractRuleSids(value) {
      const text = String(value ?? '').trim();
      if (!text || text === '—' || text === '-') return [];
      const seen = new Set();
      for (const match of text.matchAll(/\d{3,}/g)) seen.add(match[0]);
      return [...seen];
    }

    /** sodp_rules_list 返回体 → 行数组 + 分页（data/items/list/rules 均可，data 再容一层嵌套）。 */
    function extractRuleRows(payload) {
      const body = payload && typeof payload === 'object' && !Array.isArray(payload) ? payload : {};
      const pagination = body.pagination ?? body.page_info ?? null;
      if (Array.isArray(body.data)) return { rows: body.data, pagination };
      if (Array.isArray(body.items)) return { rows: body.items, pagination };
      if (Array.isArray(body.list)) return { rows: body.list, pagination };
      if (Array.isArray(body.rules)) return { rows: body.rules, pagination };
      const inner = body.data && typeof body.data === 'object' && !Array.isArray(body.data) ? body.data : null;
      if (inner) {
        const innerRows = inner.items ?? inner.data ?? inner.list ?? inner.rules;
        if (Array.isArray(innerRows)) return { rows: innerRows, pagination: inner.pagination ?? pagination };
      }
      if (Array.isArray(payload)) return { rows: payload, pagination };
      return { rows: [], pagination };
    }

    /** sodp_rules_history 返回体 → 版本条目数组（sid/version/action/updated_at/content 宽容提取）。 */
    function extractRuleVersions(payload) {
      const body = payload && typeof payload === 'object' && !Array.isArray(payload) ? payload : {};
      const list = Array.isArray(payload) ? payload : (body.items ?? body.data ?? body.history ?? body.list);
      // 宽容三种形态：容器内再嵌 {items:[…]}、单对象按一条处理；
      // 顶层即为规则记录（{sid, rule_string/content…}）时整体视为单版本条目。
      const arr = Array.isArray(list)
        ? list
        : (list && typeof list === 'object'
          ? (Array.isArray(list.items) ? list.items : [list])
          : (body.sid !== undefined || body.rule_id !== undefined || body.rule_string !== undefined || body.content !== undefined || body.signature !== undefined ? [body] : []));
      return arr
        .filter((item) => item && typeof item === 'object')
        .map((item) => ({
          // 真机返回为 PascalCase（Sid/Rev/RuleString/UpdatedAt），兼容 snake_case 双写
          sid: item.sid ?? item.Sid ?? item.rule_id ?? item.RuleId ?? item.id ?? item.Id,
          version: item.version ?? item.Version ?? item.rev ?? item.Rev ?? item.revision ?? item.Revision,
          action: item.action ?? item.Action ?? item.status ?? item.Status,
          updatedAt: item.updated_at ?? item.UpdatedAt ?? item.update_time ?? item.create_time ?? item.created_at ?? item.CreatedAt,
          content: item.content ?? item.Content ?? item.rule_string ?? item.RuleString ?? item.rule ?? item.Rule ?? item.signature ?? item.Signature,
          raw: item,
        }));
    }

    /** 规则行/历史条目标量字段（跳过大文本与嵌套），供详情卡字段网格渲染。 */
    function ruleScalarEntries(data, skipKeys) {
      if (!data || typeof data !== 'object' || Array.isArray(data)) return [];
      const skip = new Set([...(skipKeys ?? []), 'content', 'Content', 'rule', 'Rule', 'signature', 'Signature', 'payload', 'Payload', 'rule_string', 'RuleString']);
      return Object.entries(data)
        .filter(([k, v]) => !skip.has(k) && v !== null && v !== undefined && v !== '' && typeof v !== 'object')
        .map(([k, v]) => [k, typeof v === 'boolean' ? (v ? '是' : '否') : String(v)]);
    }

    /** 规则库行 → 视图（sid/name/classtype/action/version/updatedAt/content 宽容字段名）。 */
    function ruleRowView(row) {
      const r = row && typeof row === 'object' ? row : {};
      return {
        sid: r.sid ?? r.Sid ?? r.rule_id ?? r.RuleId ?? r.rule_sid ?? r.id ?? r.Id,
        name: String(r.msg ?? r.Msg ?? r.name ?? r.Name ?? r.rule_name ?? r.RuleName ?? r.message ?? r.signature_msg ?? ''),
        classtype: String(r.classtype ?? r.Classtype ?? r.class_type ?? r.category ?? r.category_name ?? ''),
        action: String(r.action ?? r.Action ?? r.status ?? r.Status ?? r.rule_action ?? ''),
        version: r.version ?? r.Version ?? r.rev ?? r.Rev ?? r.revision ?? r.Revision,
        updatedAt: r.updated_at ?? r.UpdatedAt ?? r.update_time ?? r.create_time ?? r.created_at ?? r.CreatedAt,
        content: r.content ?? r.Content ?? r.rule_string ?? r.RuleString ?? r.rule ?? r.Rule ?? r.signature ?? r.Signature,
        raw: r,
      };
    }

    /** 含规则 sid 的文本：数字 token 渲染为可点击链接，点击经 onLookupRule 弹「检测规则」速查窗。 */
    function RuleIdText({ value, onLookupRule, style, mono }) {
      const text = String(value ?? '');
      const base = { wordBreak: 'break-all', ...(mono ? { fontFamily: 'ui-monospace, Menlo, monospace' } : null), ...(style ?? {}) };
      if (typeof onLookupRule !== 'function' || extractRuleSids(text).length === 0) {
        return h('span', { style: base }, text || '—');
      }
      return h('span', { style: base }, text.split(/(\d{3,})/).map((part, idx) =>
        /^\d{3,}$/.test(part)
          ? h('span', {
              key: `sid-${idx}`,
              title: `查看规则 sid=${part} 内容（检测规则速查）`,
              style: { color: T.accent, cursor: 'pointer', textDecoration: 'underline', textDecorationStyle: 'dotted', textUnderlineOffset: 3, fontFamily: 'ui-monospace, Menlo, monospace' },
              onClick: (event) => { event.stopPropagation(); onLookupRule(part); },
            }, part)
          : part));
    }

    /** 规则字段（rule_string/content）按平台契约为 base64：先走 decodePayloadText 探测解码，
     *  探测拒绝（UTF-8 非法/不可打印比超阈值）时强制宽容解码一次；结果仍形似 base64（双重
     *  编码）则继续解，至多 3 轮。 */
    function decodeRuleText(raw) {
      let text = String(raw ?? '');
      for (let round = 0; round < 3; round += 1) {
        const compact = text.trim().replace(/\s+/g, '');
        const shaped = compact.length >= 8 && /^[A-Za-z0-9+/_-]+={0,2}$/.test(compact)
          && compact.replace(/=+$/, '').length % 4 !== 1;
        if (!shaped) break;
        const probed = decodePayloadText(text);
        if (probed !== text) { text = probed; continue; }
        try {
          const body = compact.replace(/=+$/, '').replace(/-/g, '+').replace(/_/g, '/');
          const bin = atob(body + '='.repeat((4 - (body.length % 4)) % 4));
          text = new TextDecoder('utf-8').decode(Uint8Array.from(bin, (c) => c.charCodeAt(0)));
        } catch { break; }
      }
      return text;
    }

    /** 规则内容块：签名原文（suricata/snort 规则体）等宽展示，超长高 scroll。
     *  平台返回的 rule_string/content 为 base64 编码——经 decodeRuleText 解码，
     *  解码后与原文不同（确实是编码文本）时附「已解码」提示；明文规则原样展示。 */
    function RuleContentPre({ content }) {
      const raw = String(content ?? '').trim();
      if (!raw) return null;
      const text = decodeRuleText(raw);
      const wasEncoded = text !== raw;
      return h('div', { style: { marginTop: 6 } },
        wasEncoded
          ? h('div', { style: { fontSize: 11, color: T.ink3, marginBottom: 3 } }, '规则内容已 base64 解码展示')
          : null,
        h('pre', {
          style: {
            whiteSpace: 'pre-wrap', wordBreak: 'break-all', fontSize: 11.5, color: T.ink2,
            background: T.card, border: `1px solid ${T.border}`, borderRadius: 6,
            padding: '8px 10px', maxHeight: 240, overflow: 'auto', margin: 0,
            fontFamily: 'ui-monospace, Menlo, monospace',
          },
        }, text));
    }

    /**
     * 「检测规则」速查弹窗：sid 精确速查（sodp_rules_history 版本+内容；历史为空回退
     * sodp_rules_list 按 sid 过滤取现行规则体）。由告警侧规则 id 点击（onLookupRule）触发，
     * 不占用独立 Tab 页。
     * @param {{ ctx:object, lookup?:{sid:string, at:number}, onClose:Function }} props
     */
    function RuleDetailBody({ detail }) {
      return h('div', null,
        detail.matched
          ? h('div', { style: { marginBottom: 10 } },
            h('div', { style: { display: 'flex', gap: 6, flexWrap: 'wrap', marginBottom: 6 } },
              h(Tag, { tone: 'info' }, '现行规则（sodp_rules_list）'),
              detail.matched.classtype ? h(Tag, { tone: 'dim' }, detail.matched.classtype) : null,
              detail.matched.action ? h(Tag, { tone: 'dim' }, detail.matched.action) : null),
            detail.matched.name
              ? h('div', { style: { fontSize: 12.5, color: T.ink1, marginBottom: 4 } }, h('b', null, detail.matched.name))
              : null,
            (() => {
              const scalars = ruleScalarEntries(detail.matched.raw);
              return scalars.length > 0
                ? h('div', { style: { display: 'grid', gridTemplateColumns: 'max-content 1fr', gap: '3px 14px', fontSize: 12, alignItems: 'baseline', background: T.cardAlt, border: `1px solid ${T.border}`, borderRadius: 6, padding: '8px 10px' } },
                  scalars.flatMap(([k, v]) => [
                    h('span', { key: `${k}-k`, style: { color: T.ink3, whiteSpace: 'nowrap' } }, k),
                    h('span', { key: `${k}-v`, style: { color: T.ink2, wordBreak: 'break-all' } }, v),
                  ]))
                : null;
            })(),
            h(RuleContentPre, { content: detail.matched.content }))
          : null,
        (() => {
          // 只展示最新版本规则：按 version 降序（退回 updatedAt 字典序）取首条，历史版本不渲染。
          const sorted = detail.versions.slice().sort((a, b) => {
            const va = Number(a.version), vb = Number(b.version);
            if (Number.isFinite(va) && Number.isFinite(vb) && va !== vb) return vb - va;
            return String(b.updatedAt ?? '').localeCompare(String(a.updatedAt ?? ''));
          });
          const latest = sorted[0];
          return !latest ? null : h('div', {
            key: `${latest.sid ?? detail.sid}-${latest.version ?? 0}`,
            style: { marginTop: detail.matched ? 10 : 0, borderTop: detail.matched ? `1px dashed ${T.borderSubtle}` : 'none', paddingTop: detail.matched ? 10 : 0 },
          },
            h('div', { style: { display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center', fontSize: 12 } },
              h(Tag, { tone: 'info' }, `v${latest.version ?? '?'}`),
              h(Tag, { tone: 'dim' }, '最新版本'),
              latest.action ? h(Tag, { tone: 'dim' }, String(latest.action)) : null,
              h('span', { style: { color: T.ink3 } }, latest.updatedAt ? String(latest.updatedAt) : '时间未返回')),
            h(RuleContentPre, { content: latest.content }),
            (() => {
              const scalars = ruleScalarEntries(latest.raw, ['sid', 'Sid', 'version', 'Version', 'rev', 'Rev', 'revision', 'Revision', 'action', 'Action', 'status', 'Status', 'updated_at', 'UpdatedAt', 'update_time', 'create_time', 'created_at', 'CreatedAt']);
              return scalars.length > 0
                ? h('details', { style: { marginTop: 6 } },
                  h('summary', { style: { fontSize: 11.5, color: T.ink3, cursor: 'pointer' } }, `更多字段（${scalars.length} 项）`),
                  h('div', { style: { display: 'grid', gridTemplateColumns: 'max-content 1fr', gap: '3px 14px', fontSize: 11.5, alignItems: 'baseline', marginTop: 5 } },
                    scalars.flatMap(([k, v]) => [
                      h('span', { key: `${k}-k`, style: { color: T.ink3, whiteSpace: 'nowrap' } }, k),
                      h('span', { key: `${k}-v`, style: { color: T.ink2, wordBreak: 'break-all' } }, v),
                    ])))
                : null;
            })());
        })());
    }

    function RuleLookupModal({ ctx, lookup, onClose }) {
      const [input, setInput] = useState('');
      const [detail, setDetail] = useState({ phase: 'idle', sid: '', versions: [], matched: null, errorHint: null });
      const open = lookup !== null && lookup !== undefined;

      /** sid 速查：先 sodp_rules_history 取版本历史；历史为空回退按 sid 过滤规则库取现行规则体。 */
      const lookupSid = useCallback(async (sidText) => {
        const sid = String(sidText ?? '').trim();
        if (!sid) return;
        const sidArg = Number.isFinite(Number(sid)) ? Number(sid) : sid;
        setInput(sid);
        setDetail({ phase: 'loading', sid, versions: [], matched: null, errorHint: null });
        const res = await callSodp(ctx, 'sodp_rules_history', { sid: sidArg }, { timeoutMs: 20000 });
        if (!res.ok) {
          setDetail({ phase: 'error', sid, versions: [], matched: null, errorHint: res.errorHint ?? '远端执行失败' });
          return;
        }
        const versions = extractRuleVersions(res.data);
        let matched = null;
        if (versions.length === 0) {
          const listRes = await callSodp(ctx, 'sodp_rules_list', { sid: sidArg, page: 1, page_size: 50 }, { timeoutMs: 20000 });
          if (listRes.ok) {
            matched = extractRuleRows(listRes.data).rows.map(ruleRowView)
              .find((row) => String(row.sid) === sid) ?? null;
          }
        }
        setDetail({ phase: 'ready', sid, versions, matched, errorHint: null });
      }, [ctx]);

      // lookup.at 单调递增：同一 sid 重复点击也会重新载入；弹窗打开期间可换 sid 续查
      const lastLookupRef = useRef(0);
      useEffect(() => {
        const at = Number(lookup?.at ?? 0);
        if (!lookup?.sid || at <= lastLookupRef.current) return;
        lastLookupRef.current = at;
        void lookupSid(lookup.sid);
      }, [lookup, lookupSid]);

      if (!open) return null;
      const policyBlocked = detail.phase === 'error' && /工具域|POLICY|excluded by tool-domain/i.test(String(detail.errorHint ?? ''));
      return h('div', {
        onClick: (e) => { if (e.target === e.currentTarget) onClose?.(); },
        style: { position: 'fixed', inset: 0, background: 'rgba(5,9,15,0.68)', backdropFilter: 'blur(3px)', display: 'grid', placeItems: 'center', zIndex: 200 },
      },
        h('div', { style: { width: 'min(760px, 94vw)', maxHeight: '84vh', overflow: 'auto', background: T.elevated, border: `1px solid ${T.border}`, borderRadius: 12, boxShadow: '0 12px 32px rgba(0,0,0,0.42)', padding: '18px 20px' } },
          h('div', { style: { display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, marginBottom: 10 } },
            h('h3', { style: { fontSize: 15.5, margin: 0, color: T.ink1 } }, `检测规则${detail.sid || lookup?.sid ? ` · sid=${detail.sid || lookup?.sid}` : ''}`),
            h(Tag, { tone: 'dim' }, 'sodp_rules_history')),
          h('div', { style: { display: 'flex', gap: 8, marginBottom: 12 } },
            h(TextInput, {
              value: input, onChange: setInput, mono: true, minWidth: 220,
              placeholder: '输入规则 sid 查询检测规则内容（如 2019876）…',
              onKeyDown: (e) => { if (e.key === 'Enter') void lookupSid(input); },
            }),
            h(Btn, { sm: true, tone: 'primary', disabled: detail.phase === 'loading' || !input.trim(), onClick: () => void lookupSid(input) },
              detail.phase === 'loading' ? '查询中…' : '查询')),
          policyBlocked
            ? h('div', { style: { fontSize: 12.5, color: T.ink2, lineHeight: 1.65, background: T.cardAlt, border: '1px solid rgba(255,154,61,0.45)', borderRadius: 6, padding: '8px 10px', marginBottom: 10 } },
              h('b', { style: { color: T.high } }, '规则库工具被工具域策略拦截：'),
              'sodp_rules_* 默认属 core 域，当前 toolDomains 配置未暴露。如需查询检测规则，请在「⚙ 插件配置 → 工具域裁剪」中恢复 core（或选「全部工具」）后保存。',
              h('div', { style: { marginTop: 4, fontSize: 11.5, color: T.ink3 } }, `网关返回：${detail.errorHint}`))
            : null,
          detail.phase === 'loading'
            ? h('div', { style: { display: 'flex', alignItems: 'center', gap: 8, color: T.ink3, fontSize: 12.5, padding: '8px 0' } },
              h(Spinner, { size: 12 }), '正在拉取 sodp_rules_history …')
            : detail.phase === 'error' && !policyBlocked
              ? h('div', { style: { fontSize: 12.5, color: T.crit } }, `规则内容拉取失败：${detail.errorHint ?? '远端执行失败'}`)
              : detail.phase === 'ready'
                ? (detail.versions.length === 0 && !detail.matched
                  ? h('div', { style: { fontSize: 12.5, color: T.ink3 } }, `未找到 sid=${detail.sid} 的规则记录（可能已下线或非本规则库 sid）`)
                  : h(RuleDetailBody, { detail }))
                : h('div', { style: { fontSize: 12.5, color: T.ink3 } }, '输入规则 sid 查询检测规则内容与版本历史；告警详情「命中规则」处的 sid 可点击直达本窗口'),
          h('div', { style: { display: 'flex', justifyContent: 'flex-end', gap: 8, marginTop: 14 } },
            h(Btn, { onClick: onClose }, '关闭')),
        ));
    }

    const CONSOLE_TABS = [
      { id: 'overview', label: '态势图表总览' },
      { id: 'queue', label: '待处置告警' },
      { id: 'history', label: 'AI研判历史' },
      { id: 'hunting', label: '情报速查' },
      { id: 'config', label: '设备健康' },
    ];


    // ======================================================================
    // 卡 U3.1：写操作确认弹窗（Diff 原值 vs 拟写值；confirm 模式专用，readonly 不出现入口）。
    // 「追加到事件」：sodp_incident_append_alarms 把告警绑定到平台已有事件
    // （目标必须是事件数字 id，事件拾取器点选回填，取消则不执行任何 RPC）；
    // 绑定成功后告警进入「处置中」，本地以 markStatus=processing 快照锁定处置入口。
    // ======================================================================
    /**
     * 平台业务错误判定（SODP API 契约）：HTTP 恒 200 时业务错误经 body.status 表达
     * （10000=不存在/孤儿、1002=情报未找到、10003=终态不可逆、10006=重复绑定 等）。
     * >=1000 且 !==200 视为业务失败；200/1000 以下视为成功。
     */
    function platformBizError(data) {
      // 空响应体（HTTP 200 + null/空串）：写工具负样本（目标不存在/无权访问）实测返回 null
      if (data === null || data === undefined || data === '') return { status: 0, message: '平台返回空响应（目标可能不存在或无权访问）' }
      const status = data && typeof data === 'object' && typeof data.status === 'number' ? data.status : undefined
      if (status === undefined || status === 200 || status < 1000) return null
      return { status, message: typeof data.message === 'string' ? data.message : '平台业务错误' }
    }

    /** 平台「告警已绑定既有事件」判定：biz.status=10006，或工具抛错文本含 10006/已绑定事件/重复关联。 */
    function isAlarmBoundError(res, biz) {
      if (biz && Number(biz.status) === 10006) return true;
      return /10006|已绑定事件|重复关联|重复绑定/.test(String(res?.errorHint ?? ''));
    }

    /**
     * 平台 10006「告警已绑定既有事件」兜底：与写成功同语义——源研判记录就地标记
     * 已回写平台（writtenBackAt 徽标 + markStatus=processing 锁定处置入口），
     * toast 汇报并关窗触发列表刷新。
     */
    async function markBoundRecordDone(ctx, recordId, prefix, onDone) {
      const marked = recordId
        ? await updateHistory(ctx, String(recordId), { writtenBackAt: Date.now(), markStatus: 'processing', markStatusAt: Date.now() })
        : { ok: true };
      showToast(`${prefix}：告警已绑定平台既有事件，已标记为已回写平台（处置中）${marked.ok === false ? `；本地标记失败：${marked.errorHint ?? '未知'}` : ''}`);
      onDone?.();
    }

    /** 「追加到事件」弹窗目标脱水：归档视图/记录 → 告警 id 集 + 事件拾取器收敛键 + 预填事件 id。 */
    function extractAppendTarget(target) {
      const t = target ?? {};
      const record = t.record && typeof t.record === 'object' ? t.record : t;
      const alarmCtx = record?.alarmCtx && typeof record.alarmCtx === 'object' ? record.alarmCtx : {};
      const rawIncidentId = String(record?.incidentId ?? '');
      const hintId = /^\d+$/.test(rawIncidentId) ? rawIncidentId : '';
      const alarmIds = [...new Set([
        ...(record?.targetType === 'alarm' && record?.targetId ? [String(record.targetId)] : []),
        ...(Array.isArray(alarmCtx.alarmIds) ? alarmCtx.alarmIds.map((a) => String(a)) : []),
      ])].filter(Boolean);
      const threatName = String(alarmCtx.threatName ?? String(record?.title ?? '').split('·').pop()?.trim() ?? '');
      return {
        recordId: record?.id ?? t.id,
        alarmIds,
        sourceLabel: alarmIds.length > 0
          ? `${alarmIds.slice(0, 3).map((a) => a.slice(0, 8)).join('、')}${alarmIds.length > 3 ? ` 等 ${alarmIds.length} 条` : ''}`
          : String(record?.id ?? '-'),
        tenant: record?.tenant ?? alarmCtx.customerName ?? '-',
        sevLabel: record?.sevLabel ?? SEV_BY_KEY[record?.sev ?? record?.sevKey]?.label ?? '未定级',
        verdictLabel: record?.verdictLabel ?? HISTORY_VERDICT_LABELS[record?.verdict] ?? '待定性',
        threatName: threatName || '安全告警',
        incidentIdHint: hintId,
        // 事件拾取器 FQL 收敛键：归档视图 attacker/victim，兼容 alarmCtx 同源键
        srcIp: record?.attacker ?? alarmCtx.srcIp,
        dstIp: record?.victim ?? alarmCtx.dstIp,
      };
    }

    // ---- 平台同款「选择事件」拾取器（对齐 SODP 追加到事件交互）----
    /** FQL 预置：排除终态（已忽略/审核通过）+ 按攻击/受害 IP 收敛到同键候选。 */
    function buildIncidentPickQuery(srcIp, dstIp) {
      const base = 'status NOT IN ("已忽略", "审核通过")';
      const ips = [];
      if (srcIp && srcIp !== '-') ips.push(`attacker_ip CONTAINS "${srcIp}"`);
      if (dstIp && dstIp !== '-') ips.push(`victim_ip CONTAINS "${dstIp}"`);
      return ips.length > 0 ? `${base} AND (${ips.join(' OR ')})` : base;
    }

    /** FQL incident 行 → 拾取器视图（字段名宽容；id 仅认数字，incident_no 仅展示）。 */
    function incidentRowToView(row) {
      const r = row && typeof row === 'object' ? row : {};
      const first = (v) => (Array.isArray(v) ? v[0] : v);
      const idRaw = r.id ?? r.incident_id;
      const id = idRaw !== undefined && idRaw !== null && /^\d+$/.test(String(idRaw)) ? String(idRaw) : '';
      const levelRaw = r.incident_level ?? r.level ?? r.threat_level;
      const level = levelRaw !== undefined && levelRaw !== null && levelRaw !== '' ? String(levelRaw) : '';
      return {
        id,
        incidentNo: String(r.incident_no ?? r.no ?? r.incidentNo ?? ''),
        name: String(r.incident_name ?? r.name ?? ''),
        levelLabel: INCIDENT_LEVEL_LABELS[level] ?? (level !== '' ? `等级 ${level}` : '—'),
        statusLabel: String(r.status_label ?? r.status ?? '—'),
        srcIp: String(first(r.attacker_ip) ?? first(r.attacker_ips) ?? r.src_ip ?? '—'),
        dstIp: String(first(r.victim_ip) ?? first(r.victim_ips) ?? r.dst_ip ?? '—'),
        time: String(r.create_time ?? r.created_at ?? r.incident_time ?? ''),
      };
    }

    /**
     * 事件拾取器：打开即按预置 FQL 拉取在途事件表，点选行回填目标事件数字 id；
     * 语句可改后回车/点「查询」重检。
     * @param {{ ctx:object, srcIp?:string, dstIp?:string, pickedId?:string,
     *          onPick?:(row:object)=>void }} props
     */
    function IncidentPicker({ ctx, srcIp, dstIp, pickedId = '', onPick }) {
      const fql = useFqlResult(ctx);
      const [query, setQuery] = useState(() => buildIncidentPickQuery(srcIp, dstIp));
      const rows = useMemo(() => (fql.result?.items ?? []).map(incidentRowToView), [fql.result]);
      const loading = fql.phase === 'loading';
      const run = useCallback(() => { if (!loading) fql.run('incident', query); }, [fql, loading, query]);
      useEffect(() => { fql.run('incident', buildIncidentPickQuery(srcIp, dstIp)); }, []); // 打开即收敛候选
      return h('div', { style: { border: `1px solid ${T.border}`, borderRadius: 8, background: T.cardAlt, padding: '8px 10px' } },
        h('div', { style: { display: 'flex', gap: 8, marginBottom: 8, alignItems: 'center' } },
          h(TextInput, {
            value: query, onChange: setQuery, mono: true, width: '100%', minWidth: 0,
            onKeyDown: (e) => { if (e.key === 'Enter') run(); },
          }),
          h(Btn, { sm: true, tone: 'primary', disabled: loading, onClick: run, style: { whiteSpace: 'nowrap' } },
            loading ? '查询中…' : '查询')),
        fql.result?.validateWarning
          ? h('div', { style: { fontSize: 11.5, color: T.high, marginBottom: 6 } }, fql.result.validateWarning) : null,
        fql.phase === 'error'
          ? h('div', { style: { fontSize: 12, color: T.crit, marginBottom: 6 } }, `事件检索失败：${fql.errorHint ?? '未知'}`) : null,
        h('div', { style: { maxHeight: 176, overflow: 'auto' } },
          h('table', { style: { width: '100%', borderCollapse: 'collapse', fontSize: 12 } },
            h('thead', null, h('tr', null, ['事件ID', '事件名称', '事件等级', '处置状态', '源IP', '目的IP', '创建时间'].map((label) => h('th', {
              key: label,
              style: { textAlign: 'left', color: T.ink3, fontWeight: 500, padding: '5px 8px', borderBottom: `1px solid ${T.border}`, whiteSpace: 'nowrap', position: 'sticky', top: 0, background: T.cardAlt },
            }, label)))),
            h('tbody', null,
              rows.length === 0
                ? h('tr', null, h('td', { colSpan: 7, style: { ...tdStyle(), textAlign: 'center', color: T.ink3 } },
                  loading ? '检索中…' : (fql.phase === 'done' ? '无匹配事件' : '—')))
                : rows.map((row, i) => h('tr', {
                  key: row.id || row.incidentNo || i,
                  onClick: () => { if (row.id !== '') onPick?.(row); },
                  style: {
                    cursor: row.id !== '' ? 'pointer' : 'default',
                    background: pickedId !== '' && pickedId === row.id ? T.soft.info : undefined,
                  },
                },
                  h('td', { style: { ...tdStyle(), fontFamily: 'ui-monospace, Menlo, monospace', whiteSpace: 'nowrap' } }, row.incidentNo || `#${row.id}`),
                  h('td', { style: { ...tdStyle(), maxWidth: 200 } },
                    h('span', { title: row.name, style: { display: 'inline-block', maxWidth: '100%', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', verticalAlign: 'bottom' } }, row.name || '—')),
                  h('td', { style: { ...tdStyle(), whiteSpace: 'nowrap' } }, row.levelLabel),
                  h('td', { style: { ...tdStyle(), whiteSpace: 'nowrap' } }, row.statusLabel),
                  h('td', { style: { ...tdStyle(), fontFamily: 'ui-monospace, Menlo, monospace', whiteSpace: 'nowrap' } }, row.srcIp),
                  h('td', { style: { ...tdStyle(), fontFamily: 'ui-monospace, Menlo, monospace', whiteSpace: 'nowrap' } }, row.dstIp),
                  h('td', { style: { ...tdStyle(), whiteSpace: 'nowrap', color: T.ink3 } }, row.time || '—')))))),
      );
    }

    // ---- 平台同款「关联告警」选择器（对齐 SODP 创建事件弹窗追加告警交互）----
    /** FQL 预置：pending 未处置 + 按源 IP（缺则目的 IP）收敛同键候选；filter_classtype=1 走请求参数（非 FQL 字段），由「过滤专题告警」开关控制。 */
    function buildRelateAlarmQuery(srcIp, dstIp) {
      const base = 'disposition_status = "pending"';
      const ip = srcIp && srcIp !== '-'
        ? `src_ip IN ("${srcIp}")`
        : (dstIp && dstIp !== '-' ? `dst_ip IN ("${dstIp}")` : '');
      return ip ? `${base} AND ${ip}` : base;
    }

    /** FQL alarm 行 → 关联告警表视图（字段名宽容；alarm_id 缺失行不可勾选）。 */
    function alarmRowToPick(row) {
      const r = row && typeof row === 'object' ? row : {};
      return {
        id: String(r.alarm_id ?? r.id ?? '').trim(),
        level: r.threat_level,
        name: u27Display(r.threat_name ?? r.alarm_type),
        srcIp: u27Display(r.src_ip),
        dstIp: u27Display(r.dst_ip),
        time: u27FormatTime(r.alarm_time, true),
      };
    }

    /**
     * 关联告警选择器：打开即按预置 FQL 拉取未处置告警表（请求固定带
     * filter_classtype=1 原生告警口径），勾选行追加进建单 alarm_ids；
     * 已属来源组的行锁定为已选；每页条数可选（默认 20）。
     * @param {{ ctx:object, srcIp?:string, dstIp?:string, baseIds?:string[],
     *          picked:Set<string>, onToggle?:(id:string)=>void }} props
     */
    function RelateAlarmPicker({ ctx, srcIp, dstIp, baseIds = [], picked, onToggle }) {
      const fql = useFqlResult(ctx);
      const [query, setQuery] = useState(() => buildRelateAlarmQuery(srcIp, dstIp));
      const [pageSize, setPageSize] = useState(20);
      const rows = useMemo(() => (fql.result?.items ?? []).map(alarmRowToPick), [fql.result]);
      const loading = fql.phase === 'loading';
      const baseSet = useMemo(() => new Set(baseIds.map((v) => String(v))), [baseIds]);
      const run = useCallback((size = pageSize) => {
        if (!loading) fql.run('alarm', query, { filterClassType: 1, pageSize: size });
      }, [fql, loading, query, pageSize]);
      useEffect(() => { fql.run('alarm', buildRelateAlarmQuery(srcIp, dstIp), { filterClassType: 1, pageSize: 20 }); }, []); // 打开即收敛候选
      return h('div', { style: { border: `1px solid ${T.border}`, borderRadius: 8, background: T.cardAlt, padding: '8px 10px' } },
        h('div', { style: { display: 'flex', gap: 8, marginBottom: 8, alignItems: 'center' } },
          h('span', { style: { fontSize: 12.5, color: T.ink2, whiteSpace: 'nowrap' } }, '追加告警：'),
          h(TextInput, {
            value: query, onChange: setQuery, mono: true, width: '100%', minWidth: 0,
            onKeyDown: (e) => { if (e.key === 'Enter') run(); },
          }),
          h(SelectBox, {
            value: String(pageSize),
            onChange: (v) => { const n = Number(v) || 20; setPageSize(n); run(n); },
            options: [10, 20, 50, 100].map((n) => ({ value: String(n), label: `${n} 条/页` })),
          }),
          h(Btn, { sm: true, tone: 'primary', disabled: loading, onClick: () => run(), style: { whiteSpace: 'nowrap' } },
            loading ? '查询中…' : '查询')),
        fql.result?.validateWarning
          ? h('div', { style: { fontSize: 11.5, color: T.high, marginBottom: 6 } }, fql.result.validateWarning) : null,
        fql.phase === 'error'
          ? h('div', { style: { fontSize: 12, color: T.crit, marginBottom: 6 } }, `检索失败：${fql.errorHint ?? '未知'}`) : null,
        h('div', { style: { maxHeight: 176, overflow: 'auto' } },
          h('table', { style: { width: '100%', borderCollapse: 'collapse', fontSize: 12 } },
            h('thead', null, h('tr', null, ['', '等级', '威胁名称', '源IP', '目的IP', '告警时间', '告警ID'].map((label) => h('th', {
              key: label,
              style: { textAlign: 'left', color: T.ink3, fontWeight: 500, padding: '5px 8px', borderBottom: `1px solid ${T.border}`, whiteSpace: 'nowrap', position: 'sticky', top: 0, background: T.cardAlt },
            }, label)))),
            h('tbody', null,
              rows.length === 0
                ? h('tr', null, h('td', { colSpan: 7, style: { ...tdStyle(), textAlign: 'center', color: T.ink3 } },
                  loading ? '检索中…' : (fql.phase === 'done' ? '无匹配告警' : '—')))
                : rows.map((row, i) => {
                  const isBase = row.id !== '' && baseSet.has(row.id);
                  const checked = isBase || picked.has(row.id);
                  return h('tr', {
                    key: row.id || `row-${i}`,
                    onClick: () => { if (row.id !== '' && !isBase) onToggle?.(row.id); },
                    style: { cursor: row.id !== '' && !isBase ? 'pointer' : 'default', background: checked && !isBase ? T.soft.info : undefined },
                  },
                    h('td', { style: { ...tdStyle(), width: 24 } },
                      h('input', { type: 'checkbox', checked, disabled: true, readOnly: true, style: { pointerEvents: 'none' } })),
                    h('td', { style: { ...tdStyle(), whiteSpace: 'nowrap' } }, u27LevelTag(row.level)),
                    h('td', { style: { ...tdStyle(), maxWidth: 220 } },
                      h('span', { title: row.name, style: { display: 'inline-block', maxWidth: '100%', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', verticalAlign: 'bottom' } }, row.name)),
                    h('td', { style: { ...tdStyle(), fontFamily: 'ui-monospace, Menlo, monospace', whiteSpace: 'nowrap' } }, row.srcIp),
                    h('td', { style: { ...tdStyle(), fontFamily: 'ui-monospace, Menlo, monospace', whiteSpace: 'nowrap' } }, row.dstIp),
                    h('td', { style: { ...tdStyle(), whiteSpace: 'nowrap', color: T.ink3 } }, row.time),
                    h('td', { style: { ...tdStyle(), fontFamily: 'ui-monospace, Menlo, monospace', whiteSpace: 'nowrap', color: T.ink3 } },
                      row.id ? `${row.id.slice(0, 8)}${isBase ? '（来源）' : ''}` : '—'));
                })))),
      );
    }

    /**
     * 「追加到事件」确认弹窗（写操作审计确认）：把归档记录关联的告警绑定到平台已有事件
     * （sodp_incident_append_alarms，POST /incidents/{id}/alarms，writeMode=confirm 门禁）。
     * 事件拾取器 FQL 预置收敛（同攻击/受害 IP 优先），点选行回填目标事件数字 id；
     * 成功后源研判记录就地标记：incidentId 预填 + writtenBackAt 行徽标 +
     * markStatus=processing/markStatusAt 快照（处置中告警锁定创建/追加/标记入口）。
     */
    function AppendToIncidentModal({ target, ctx, onClose, onDone }) {
      const open = target !== null && target !== undefined;
      const [incidentId, setIncidentId] = useState('');
      const [phase, setPhase] = useState('idle');
      const [errorHint, setErrorHint] = useState(undefined);
      const view = useMemo(() => (open ? extractAppendTarget(target) : null), [open, target]);
      useEffect(() => {
        if (open) {
          setIncidentId(extractAppendTarget(target).incidentIdHint);
          setPhase('idle');
          setErrorHint(undefined);
        }
      }, [open, target]);
      if (!open || !view) return null;

      const idReady = /^\d+$/.test(incidentId.trim());
      const ready = idReady && view.alarmIds.length > 0;

      const runAppend = async () => {
        if (!ready || phase === 'running') return;
        setPhase('running');
        setErrorHint(undefined);
        const incId = incidentId.trim();
        const res = await callSodp(ctx, 'sodp_incident_append_alarms', { incident_id: Number(incId), alarm_ids: view.alarmIds }, { timeoutMs: 30000 });
        if (!res.ok) {
          setPhase('idle');
          if (isAlarmBoundError(res)) { await markBoundRecordDone(ctx, view.recordId, '追加告警到事件失败', onDone); return; }
          setErrorHint(`追加告警到事件失败：${res.errorHint ?? '远端执行失败'}`);
          return;
        }
        const biz = platformBizError(res.data);
        if (biz) {
          setPhase('idle');
          if (isAlarmBoundError(res, biz)) { await markBoundRecordDone(ctx, view.recordId, `追加告警到事件被平台拒绝（status=${biz.status}）`, onDone); return; }
          setErrorHint(`追加告警到事件被平台拒绝（status=${biz.status}）：${biz.message}`);
          return;
        }
        // 关联回写：源研判记录就地标记（incidentId 供下次预填、writtenBackAt 驱动行徽标
        // 「✓ 已回写平台」、markStatus=processing 快照使组内记录全部锁定处置操作），
        // 不产生新的写操作归档记录。
        const marked = view.recordId
          ? await updateHistory(ctx, String(view.recordId), { incidentId: incId, writtenBackAt: Date.now(), markStatus: 'processing', markStatusAt: Date.now() })
          : { ok: true };
        setPhase('idle');
        showToast(`已追加 ${view.alarmIds.length} 条告警至事件 #${incId}，告警进入「处置中」${marked.ok === false ? `（回写状态标记失败：${marked.errorHint ?? '未知'}）` : ''}`);
        onDone?.();
      };

      return h(Modal, {
        open: true,
        title: '追加告警到事件',
        badge: 'Write-Capable Tool', badgeTone: 'high',
        onClose: () => { if (phase !== 'running') onClose?.(); },
        width: 640,
      },
        h('div', { style: { background: T.card, border: `1px solid ${T.border}`, borderRadius: 8, padding: '10px 12px', fontSize: 12.5, margin: '10px 0', color: T.ink1 } },
          h('div', null, h('span', { style: { fontFamily: 'ui-monospace, Menlo, monospace' } }, view.sourceLabel), ` · ${view.threatName} · ${view.tenant} · ${view.verdictLabel}（${view.sevLabel}）`),
          h('div', { style: { marginTop: 8 } },
            h(IncidentPicker, {
              ctx, srcIp: view.srcIp, dstIp: view.dstIp, pickedId: incidentId.trim(),
              onPick: (row) => setIncidentId(row.id),
            })),
          h('hr', { style: { border: 'none', borderTop: `1px solid ${T.border}`, margin: '8px 0' } }),
          h('div', { style: { color: T.ink3, textDecoration: 'line-through' } }, `- 现状：${view.alarmIds.length} 条告警未绑定`),
          h('div', { style: { color: T.ok } }, `+ 追加 ${view.alarmIds.length} 条 → #${incidentId.trim() || '?'}`),
        ),
        errorHint ? h('div', { style: { fontSize: 12, color: T.crit, marginBottom: 8 } }, errorHint) : null,
        h('div', { style: { display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' } },
          h(Btn, { tone: 'primary', disabled: !ready || phase === 'running', onClick: runAppend },
            phase === 'running' ? '追加中…' : '确认追加'),
          view.alarmIds.length === 0
            ? h('span', { style: { fontSize: 11.5, color: T.crit } }, '缺告警 ID，无法追加')
            : (!idReady ? h('span', { style: { fontSize: 11.5, color: T.ink3 } }, '请选择目标事件') : null),
        ),
      );
    }

    // ======================================================================
    // 卡 U3.5：「创建事件」确认弹窗（告警转事件，按 INCIDENT_CREATE_STANDARD 契约）。
    // 数据源：归档研判记录（record）+ 值班台聚合组（group，可选）→ 预填建单字段；
    // 执行经 RPC execTool → 本地编排工具 sodp_incident_create_from_alarm（直调
    // POST /api/v1/alarms/{id}/incident，writeMode=confirm 才放行）。
    // ======================================================================
    /** 定性标签（名称第三段）：研判定性 → 标准约定标签。 */
    const INCIDENT_TAG_BY_VERDICT = { fp: '误报', blocked: '', threat: '', unknown: '' };
    const INCIDENT_TAG_OPTIONS = [
      { value: '', label: '（无定性标签）' },
      { value: '误报', label: '误报' },
      { value: '忽略', label: '忽略' },
      { value: '测试', label: '测试' },
      { value: '真实攻击', label: '真实攻击' },
    ];
    const INCIDENT_LEVEL_BY_VERDICT = { fp: '4', threat: '2', blocked: '3', unknown: '0' };
    const INCIDENT_LEVEL_LABELS = { 0: '暂不确定', 1: '严重', 2: '高危', 3: '中危', 4: '低危' };

    /** 事件标题默认 = 客户名称|威胁名称（全名 ≤40，含可选定性尾段）；装不下时降格：先去「 - 」前缀，再按词界截断威胁段。 */
    function defaultIncidentTitle(threatName, customer, tag) {
      const head = String(customer || '未知客户');
      const tail = tag ? `|${tag}` : '';
      const cap = Math.max(8, 40 - head.length - tail.length - 1);
      const raw = String(threatName || '').trim();
      let threat = raw;
      if (raw.length > cap) {
        const seg = raw.split(/\s+-\s+/);
        const core = seg.length > 1 ? seg.slice(1).join(' - ').trim() : raw;
        if (core.length <= cap) threat = core;
        else {
          const cut = core.slice(0, cap);
          const idx = cut.lastIndexOf(' ');
          threat = (idx > cap * 0.5 ? cut.slice(0, idx) : cut).trim() || '安全告警';
        }
      }
      return `${head}|${threat}`;
    }

    /** 长文本预填截断：优先断在句界（；。，），避免切在半个词上。 */
    function cutAtSentence(s, max) {
      const t = String(s ?? '').trim();
      if (t.length <= max) return t;
      const cut = t.slice(0, max);
      const idx = Math.max(cut.lastIndexOf('；'), cut.lastIndexOf('。'), cut.lastIndexOf('，'));
      return idx > max * 0.5 ? cut.slice(0, idx + 1) : cut;
    }

    /** 七段式报告按段名切片（建单字段来源，INCIDENT_CREATE_STANDARD）：取「段名：」到下一换行段标题之间的正文。 */
    function sliceReportSection(report, name) {
      const re = new RegExp(`${name}\\s*[：:]\\s*([\\s\\S]*?)(?=\\n\\s*(?:${SEVEN_SECTION_HEADS.join('|')})[：:]|$)`);
      return String(report ?? '').match(re)?.[1]?.trim() ?? '';
    }

    function extractCreateTarget(target) {
      const t = target ?? {};
      const record = t.record && typeof t.record === 'object' ? t.record : t;
      const group = t.group && typeof t.group === 'object' ? t.group : undefined;
      const alarmCtx = record?.alarmCtx && typeof record.alarmCtx === 'object' ? record.alarmCtx : {};
      const dedup = (list) => [...new Set(list.map((v) => String(v ?? '').trim()).filter(Boolean))];
      const alarmIds = dedup([
        ...(Array.isArray(group?.alarmIds) ? group.alarmIds : []),
        ...(Array.isArray(alarmCtx.alarmIds) ? alarmCtx.alarmIds : []),
        ...(record?.targetType === 'alarm' && record?.targetId ? [record.targetId] : []),
        // record.id 为唯一主键（非 alarmId）；仅旧版记录缺 targetId 时兜底作告警 id
        ...(record?.id && !record?.targetId ? [record.id] : []),
      ]);
      const customer = String(group?.customerName ?? alarmCtx.customerName ?? record?.tenant ?? '').trim();
      const threatName = String(group?.threatName ?? alarmCtx.threatName ?? '').trim()
        || String(record?.title ?? '').split('·').pop()?.trim() || '安全告警';
      const levelNum = [1, 2, 3, 4].includes(Number(group?.threatLevel ?? alarmCtx.threatLevel))
        ? Number(group?.threatLevel ?? alarmCtx.threatLevel) : 3;
      return {
        record,
        recordId: record?.id,
        alarmIds,
        customer,
        threatName,
        alarmTime: group?.alarmTime ?? alarmCtx.alarmTime ?? '',
        alarmCount: Number(group?.mergedCount ?? alarmCtx.alarmCount) || undefined,
        tenantId: alarmCtx.tenantId ?? '',
        deviceName: String(group?.deviceName ?? alarmCtx.deviceName ?? ''),
        srcIp: String(group?.srcIp ?? alarmCtx.srcIp ?? record?.attacker ?? ''),
        dstIp: String(group?.dstIp ?? alarmCtx.dstIp ?? record?.victim ?? ''),
        threatLevel: levelNum,
        verdict: record?.verdict,
        verdictLabel: record?.verdictLabel ?? HISTORY_VERDICT_LABELS[record?.verdict] ?? '待定性',
        summary: String(record?.summary ?? ''),
        advice: String(record?.advice ?? ''),
        evidence: String(record?.evidence ?? ''),
        // 七段式研判报告（归档字段）：建单 description 写入报告全文，conclusion/suggestion 按段切片，
        // incidentLevel（研判定级，标准切片 incident_level ← 风险等级）优先于 verdict 映射。
        report: typeof record?.report === 'string' ? record.report : '',
        incidentLevel: Number.isInteger(record?.incidentLevel) ? record.incidentLevel : undefined,
      };
    }

    function IncidentCreateModal({ target, ctx, onClose, onDone }) {
      const open = target !== null && target !== undefined;
      const view = useMemo(() => (open ? extractCreateTarget(target) : null), [open, target]);
      const [tag, setTag] = useState('');
      const [title, setTitle] = useState('');
      const [level, setLevel] = useState('0');
      const [conclusion, setConclusion] = useState('');
      const [description, setDescription] = useState('');
      const [suggestion, setSuggestion] = useState('');
      const [markIgnored, setMarkIgnored] = useState(false);
      const [phase, setPhase] = useState('idle');
      const [errorHint, setErrorHint] = useState(undefined);
      // 「关联告警」勾选集合：追加进建单 payload 的 alarm_ids（来源组自身始终包含）
      const [extraAlarmIds, setExtraAlarmIds] = useState(() => new Set());
      useEffect(() => {
        if (!open || !view) return;
        const v = view;
        const initTag = INCIDENT_TAG_BY_VERDICT[v.verdict] ?? '';
        setTag(initTag);
        setTitle(defaultIncidentTitle(v.threatName, v.customer, initTag));
        // 标准切片：incident_level ← 研判定级（reportSource=llm/template 均含）；缺省回退 verdict 映射
        setLevel(v.incidentLevel !== undefined ? String(v.incidentLevel) : (INCIDENT_LEVEL_BY_VERDICT[v.verdict] ?? '0'));
        // 标准切片：conclusion ← 事件概况段，description ← 关联告警行 + 七段式报告全文，
        // suggestion ← 处置指引段（无报告回退旧口径）
        const repSummary = sliceReportSection(v.report, '事件概况');
        const repSuggest = sliceReportSection(v.report, '处置指引').replace(/\s*\n\s*/g, '；').replace(/；+/g, '；').replace(/^[；;]+|[；;]+$/g, '');
        const alarmHead = `关联告警 ${String(v.alarmIds[0] ?? '').slice(0, 8)}（${v.alarmTime || '-'}，${v.customer || '未知客户'}）：${v.threatName}`;
        setConclusion(cutAtSentence(`${v.verdictLabel}：${repSummary || v.summary}`, 120));
        setDescription(v.report.trim() ? `${alarmHead}\n\n${v.report.trim()}` : cutAtSentence(`${alarmHead}。${v.summary}`, 180));
        setSuggestion(cutAtSentence(String(repSuggest || v.advice || '').replace(/^建议[：:]\s*/, ''), 150));
        setMarkIgnored(v.verdict === 'fp');
        setPhase('idle');
        setErrorHint(undefined);
        setExtraAlarmIds(new Set());
      }, [open, view]);
      if (!open || !view) return null;

      const incidentName = `${title.trim()}${tag ? `|${tag}` : ''}`;
      const tenantId = String(view.tenantId ?? '').trim(); // 隐藏式携带：来自告警上下文，不在页面呈现
      const tenantReady = /^\d+$/.test(tenantId);
      // 关联告警勾选并入 alarm_ids（去重）；来源组为基底，勾选行只增不删
      const mergedAlarmIds = [...new Set([...view.alarmIds, ...extraAlarmIds])];
      const toggleRelateAlarm = (id) => setExtraAlarmIds((cur) => {
        const next = new Set(cur);
        if (next.has(id)) next.delete(id); else next.add(id);
        return next;
      });
      const ready = mergedAlarmIds.length > 0 && title.trim().length > 0 && /^\d$/.test(level) && tenantReady
        && conclusion.trim().length > 0 && description.trim().length > 0;
      const levelLabel = INCIDENT_LEVEL_LABELS[level] ?? level;
      const descMissing = description.trim().length === 0;
      const suggOut = suggestion.trim().length > 0 && (suggestion.trim().length < 60 || suggestion.trim().length > 150);

      const runCreate = async () => {
        if (!ready || phase === 'running') return;
        setPhase('running');
        setErrorHint(undefined);
        const payload = {
          alarm_ids: mergedAlarmIds,
          alarm_id: view.alarmIds[0],
          incident_name: incidentName.slice(0, 40),
          incident_level: Number(level),
          tenant_id: Number(tenantId),
          conclusion: conclusion.trim(),
          description: description.trim(),
          suggestion: suggestion.trim(),
          system_name: view.deviceName || undefined,
          attacker_ips: view.srcIp && view.srcIp !== '-' ? [view.srcIp] : undefined,
          victim_ips: view.dstIp && view.dstIp !== '-' ? [view.dstIp] : undefined,
          attack_count: view.alarmCount,
          final_status: markIgnored ? 'ignored' : undefined,
        };
        const res = await callSodp(ctx, 'sodp_incident_create_from_alarm', payload, { timeoutMs: 30000 });
        if (!res.ok) {
          setPhase('idle');
          if (isAlarmBoundError(res)) { await markBoundRecordDone(ctx, view.recordId, '创建事件失败', onDone); return; }
          setErrorHint(`创建事件失败：${res.errorHint ?? '远端执行失败'}`);
          return;
        }
        const biz = platformBizError(res.data);
        if (biz) {
          setPhase('idle');
          if (isAlarmBoundError(res, biz)) { await markBoundRecordDone(ctx, view.recordId, `创建事件被平台拒绝（status=${biz.status}）`, onDone); return; }
          setErrorHint(`创建事件被平台拒绝（status=${biz.status}）：${biz.message}`);
          return;
        }
        const created = res.data ?? {};
        const newId = created.incident_id ?? created.raw?.data?.id ?? created.raw?.id;
        const warnings = Array.isArray(created.warnings) ? created.warnings : [];
        // 关联回写：源研判记录就地标记（incidentId 供追加弹窗预填、writtenBackAt
        // 驱动行徽标「✓ 已回写平台」），不产生新的写操作归档记录。
        // markStatus 快照：告警随建单进入「处置中」（勾选误报闭环则落 ignored 终态），
        // markStatusAt=绑定时刻作组内时序基准（记录 ts 是归档时刻，早于本次写操作）。
        const marked = view.recordId
          ? await updateHistory(ctx, String(view.recordId), {
            writtenBackAt: Date.now(),
            ...(newId !== undefined && newId !== null ? { incidentId: String(newId) } : {}),
            markStatus: markIgnored ? 'ignored' : 'processing',
            markStatusAt: Date.now(),
          })
          : { ok: true };
        setPhase('idle');
        showToast([
          `已创建事件${newId ? ` #${newId}` : ''}（${incidentName.slice(0, 40)}）`,
          warnings.length > 0 ? `注意：${warnings.join('；')}` : null,
          marked.ok === false ? `回写状态标记失败：${marked.errorHint ?? '未知'}` : null,
        ].filter(Boolean).join(' '));
        onDone?.();
      };

      return h(Modal, {
        open: true,
        title: '创建事件（告警转事件）',
        badge: 'Write-Capable Tool', badgeTone: 'high',
        onClose: () => { if (phase !== 'running') onClose?.(); },
        width: 680,
      },
        // 关联告警：FQL 勾选追加进 alarm_ids（勾选行与来源组去重合并）
        h('div', { style: { marginBottom: 10, marginTop: 10 } },
          h(RelateAlarmPicker, {
            ctx, srcIp: view.srcIp, dstIp: view.dstIp,
            baseIds: view.alarmIds, picked: extraAlarmIds, onToggle: toggleRelateAlarm,
          })),
        h('div', { style: { display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '8px 14px', fontSize: 12.5 } },
          h('label', { style: { display: 'flex', flexDirection: 'column', gap: 4, gridColumn: '1 / -1' } },
            h('span', { style: { color: T.ink3 } }, '事件标题'),
            h(TextInput, { value: title, onChange: setTitle, width: '100%', placeholder: '客户名称|威胁名称' })),
          h('label', { style: { display: 'flex', flexDirection: 'column', gap: 4 } },
            h('span', { style: { color: T.ink3 } }, '定性标签（可选）'),
            h(SelectBox, { value: tag, onChange: setTag, options: INCIDENT_TAG_OPTIONS })),
          h('label', { style: { display: 'flex', flexDirection: 'column', gap: 4 } },
            h('span', { style: { color: T.ink3 } }, '事件等级'),
            h(SelectBox, {
              value: level, onChange: setLevel, options: [
                { value: '0', label: '0 暂不确定' }, { value: '1', label: '1 严重' },
                { value: '2', label: '2 高危' }, { value: '3', label: '3 中危' }, { value: '4', label: '4 低危' },
              ],
            })),
          h('label', { style: { display: 'flex', flexDirection: 'column', gap: 4, gridColumn: '1 / -1' } },
            h('span', { style: { color: T.ink3 } }, '结论'),
            h('textarea', {
              value: conclusion, onChange: (e) => setConclusion(e.target.value), rows: 2,
              style: { background: T.cardAlt, border: `1px solid ${T.border}`, borderRadius: 6, padding: '6px 10px', fontSize: 12.5, color: T.ink1, resize: 'vertical', fontFamily: 'inherit' },
            })),
          h('label', { style: { display: 'flex', flexDirection: 'column', gap: 4, gridColumn: '1 / -1' } },
            h('span', { style: { color: descMissing ? T.crit : T.ink3 } }, `描述（${description.length} 字）`),
            h('textarea', {
              value: description, onChange: (e) => setDescription(e.target.value), rows: 10,
              style: { background: T.cardAlt, border: `1px solid ${T.border}`, borderRadius: 6, padding: '6px 10px', fontSize: 12.5, color: T.ink1, resize: 'vertical', fontFamily: 'inherit' },
            })),
          h('label', { style: { display: 'flex', flexDirection: 'column', gap: 4, gridColumn: '1 / -1' } },
            h('span', { style: { color: suggOut ? T.crit : T.ink3 } }, `建议（${suggestion.length}/60~150 字${suggOut ? ' 超出' : ''}）`),
            h('textarea', {
              value: suggestion, onChange: (e) => setSuggestion(e.target.value), rows: 2,
              style: { background: T.cardAlt, border: `1px solid ${T.border}`, borderRadius: 6, padding: '6px 10px', fontSize: 12.5, color: T.ink1, resize: 'vertical', fontFamily: 'inherit' },
            })),
          h('div', { style: { display: 'flex', alignItems: 'flex-end', gap: 10 } },
            h('label', { style: { display: 'flex', alignItems: 'center', gap: 6, fontSize: 12.5, color: T.ink2, cursor: 'pointer' } },
              h('input', { type: 'checkbox', checked: markIgnored, onChange: (e) => setMarkIgnored(e.target.checked) }),
              '创建后置为已忽略')),
        ),
        h('div', { style: { background: T.card, border: `1px solid ${T.border}`, borderRadius: 8, padding: '8px 12px', fontSize: 12, color: T.ink2, marginTop: 10 } },
          h('div', { style: { color: T.ink3, textDecoration: 'line-through' } }, `- 现状：${view.alarmIds.length} 条告警未建单`),
          h('div', { style: { color: T.ok } }, `+ 新建：${incidentName}（${levelLabel} · ${mergedAlarmIds.length} 条${markIgnored ? ' · ignored' : ''}）`)),
        errorHint ? h('div', { style: { fontSize: 12, color: T.crit, margin: '8px 0' } }, errorHint) : null,
        h('div', { style: { display: 'flex', gap: 8, alignItems: 'center', marginTop: 10 } },
          h(Btn, { tone: 'primary', disabled: !ready || phase === 'running', onClick: runCreate },
            phase === 'running' ? '创建中…' : '确认创建'),
          !tenantReady ? h('span', { style: { fontSize: 11.5, color: T.crit } }, '缺 tenant_id，无法建单') : null,
          view.alarmIds.length === 0 ? h('span', { style: { fontSize: 11.5, color: T.crit } }, '缺告警 ID，无法建单') : null,
        ),
      );
    }

    /**
     * 顶部「⚙ 插件配置」按钮动作：跳转插件详情页。
     * 经 dsh-client-ui-plugin-manager 提供的跨插件导航 face（ctx.reflect.provide('pluginNavigation')），
     * openBundle 切到 Plugins 主面板并定位本插件详情（配置表单内嵌其中）。
     * 必须用 ctx.get('pluginNavigation') 宽容读取——属性访问 ctx.pluginNavigation 在未声明
     * inject 时会抛 cannot get property ... without inject（官方 entry-customization/voice-input 同款模式）。
     * 返回 true=已跳转；false=导航服务缺失（调用方降级为内嵌展开配置面板）。
     */
    function openPluginDetailPage(ctx) {
      try {
        const nav = ctx && typeof ctx.get === 'function' ? ctx.get('pluginNavigation') : undefined;
        if (nav && typeof nav.openBundle === 'function') { nav.openBundle(BUNDLE_KEY); return true; }
      } catch { /* 导航服务不可用：走降级 */ }
      return false;
    }

    function ConsoleWorkbench(props) {
      const ctx = props.ctx;
      const config = props.config;
      const [tab, setTab] = useState('overview');
      const [visitedTabs, setVisitedTabs] = useState(() => new Set(['overview']));
      const [range, setRange] = useState('24h');
      const [refreshKey, setRefreshKey] = useState(0);
      const [hunting, setHunting] = useState({ datasource: 'alarm', fql: FQL_TEMPLATES[0].expr, ioc: '45.83.192.14' });
      const [appendTarget, setAppendTarget] = useState(null); // 归档记录/研判视图 → AppendToIncidentModal
      const [createTarget, setCreateTarget] = useState(null); // 卡 U3.5：{ record, group? } → IncidentCreateModal
      // 工作台顶部「⚙ 插件配置」：点击跳转插件详情页（openPluginDetailPage）。
      // 内嵌展开面板（configOpen）仅作降级：插件详情导航 face 缺失的 profile 里兜底可用。
      // useSnapshot 是 hook，必须无条件调用（降级面板收起时也保持订阅，展开即最新快照）。
      const [configOpen, setConfigOpen] = useState(false);
      const configSnapshot = config.useSnapshot();
      const health = useConsoleHealth(ctx);
      const writeAllowed = health.phase === 'connected' && health.detail?.writeMode === 'confirm';

      const archive = useCallback(() => setRefreshKey((k) => k + 1), []);
      const switchTab = useCallback((id) => {
        setTab(id);
        setVisitedTabs((prev) => (prev.has(id) ? prev : new Set(prev).add(id)));
      }, []);
      const quickHunt = useCallback((ip, window) => {
        switchTab('hunting');
        // 态势榜点击带入榜单实际采样窗 start_time/end_time：FQL src_ip 命中数与榜单 BI 计数同口径
        const fqlStartTime = String(window?.startTime ?? '').trim() || undefined;
        const fqlEndTime = String(window?.endTime ?? '').trim() || undefined;
        setHunting((cur) => ({ ...cur, ioc: ip, fql: `src_ip = "${ip}"`, fqlStartTime, fqlEndTime }));
        showToast(`已填入 ${ip} 的 FQL 查询与威胁画像${fqlStartTime ? '（已带入榜单时间窗）' : ''}`);
      }, []);
      // 卡 U3.4：askSession/openCase 抽为模块级工厂（createAskSession/createOpenCase），便于冒烟直测；
      // askReady 供 HistoryTab 决定是否渲染「转入对话继续深挖」入口（扩展点缺失时隐藏，符合 §0.2 铁律）。
      const askSession = useCallback(createAskSession(ctx), [ctx]);

      // 卡 U4.1：检测规则速查——告警侧规则 id 点击 → 弹出 RuleLookupModal 并自动载入 sid。
      // lookup 带 at 时间戳：同一 sid 重复点击也会重新触发载入；弹窗层叠在当前页上不切 Tab。
      const [ruleLookup, setRuleLookup] = useState(null);
      const openRule = useCallback((sid) => {
        const text = String(sid ?? '').trim();
        if (!text) return;
        setRuleLookup({ sid: text, at: Date.now() });
      }, []);

      const openCase = useCallback(createOpenCase(ctx), [ctx]);
      const askReady = !!getWorkspace(ctx);
      // 「二次复查」：归档后 bump refreshKey，历史列表与研判飞轮同刷
      const recheck = useCallback(createRecheck(ctx, { onArchived: archive }), [ctx, archive]);
      // 「标记误报/标记忽略」：直改平台告警处置状态，成功后追加操作归档并 bump refreshKey
      const markStatus = useCallback(createMarkAlarmStatus(ctx, { onArchived: archive }), [ctx, archive]);

      const healthBadge = (() => {
        if (health.phase === 'loading') return { color: T.ink3, text: '检测中…' };
        if (health.phase === 'connected') return { color: T.ok, text: health.detail?.writeMode === 'confirm' ? '已连接 · 可写模式' : '已连接' };
        if (health.phase === 'unconfigured') return { color: T.ink3, text: '未配置' };
        if (health.phase === 'error') return { color: T.crit, text: '连接异常' };
        return { color: T.ink3, text: '状态未知' };
      })();

      // 保活式 Tab：首次访问才挂载，之后常驻 DOM 仅切换 display，避免每次切 Tab 重新拉数据
      const TAB_BODY = {
        overview: () => h(OverviewTab, { ctx, range, refreshKey, onQuickHunt: quickHunt }),
        queue: () => h(QueueTab, { ctx, range, refreshKey, onArchiveRecord: archive, onQuickHunt: quickHunt, onAskSession: askSession, writeAllowed, onAppendIncident: (target) => setAppendTarget(target), onCreateIncident: (target) => setCreateTarget(target), onRecheck: recheck, onMarkStatus: markStatus, onLookupRule: openRule }),
        history: () => h(HistoryTab, { ctx, refreshKey, writeAllowed, askReady, onAppendIncident: (target) => setAppendTarget(target), onOpenCase: openCase, onAskRecord: askSession, onCreateIncident: (target) => setCreateTarget(target), onRecheck: recheck, onMarkStatus: markStatus, onLookupRule: openRule }),
        hunting: () => h(HuntingTab, { hunting, setHunting, ctx }),
        config: () => h(ConfigTab, { ctx }),
      };
      return h('div', { style: { height: '100%', overflow: 'auto', width: '100%', padding: '22px 28px 56px', boxSizing: 'border-box' } },
        h('div', { style: { display: 'flex', alignItems: 'center', gap: 12, flexWrap: 'wrap', marginBottom: 14 } },
          h('h1', { style: { fontSize: 19, fontWeight: 650, margin: 0, color: T.ink1, display: 'flex', alignItems: 'center', gap: 9 } },
            'SODP 安全运营工作台',
            h(Btn, {
              sm: true, tone: configOpen ? 'primary' : 'default',
              title: '打开插件详情页（域名 / API Key / 写模式 / 工具域配置）',
              onClick: () => {
                if (openPluginDetailPage(ctx)) {
                  showToast(`已在插件页打开 ${BUNDLE_KEY} 详情与配置`);
                } else {
                  setConfigOpen((v) => !v); // 降级：插件详情导航缺失时内嵌展开
                }
              },
            }, configOpen ? '▲ 收起配置' : '⚙ 插件配置'),
            h(Btn, {
              sm: true, tone: 'default',
              title: '按 sid 查询检测规则内容与版本历史（告警详情「命中规则」亦可点击直达）',
              onClick: () => setRuleLookup({ at: Date.now() }),
            }, '🔎 检测规则'),
            h('span', {
              title: health.detail?.errorHint ?? undefined,
              style: {
                display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 11.5, fontWeight: 500,
                padding: '1px 8px', borderRadius: 999, color: healthBadge.color,
                background: T.card, border: `1px solid ${T.border}`,
              },
            }, '● ', healthBadge.text),
          ),
          h('div', { style: { marginLeft: 'auto', display: 'flex', alignItems: 'center', gap: 10, fontSize: 12 } },
            h(SelectBox, {
              value: range, onChange: setRange, options: [
                { value: '24h', label: '近 24 小时' },
                { value: '7d', label: '近 7 天' },
              ],
            }),
            h('span', { style: { fontSize: 11.5, color: T.ink3 } }, '数据最长保留 7 天'),
            h(Btn, { sm: true, onClick: () => { health.refresh(); archive(); showToast('已通过 Host RPC 同步最新 SODP 告警与历史数据'); } }, '↻ 刷新数据'),
          ),
        ),
        // 降级用内嵌插件详情配置面板：仅当 ctx.get('pluginNavigation') 不可用时才会出现
        configOpen ? h('div', { style: { marginBottom: 16 } },
          h(Card, {
            title: '插件连接与安全护栏配置（SODP-config）',
            hint: '密钥密文存储于凭据库，前端与配置文件零明文',
            right: h(Tag, { tone: health.phase === 'connected' ? 'ok' : 'dim' }, healthBadge.text),
          },
            h(ConfigFields, { snapshot: configSnapshot, mutate: config.mutate, ctx }),
          ),
        ) : null,
        h('div', { style: { display: 'flex', alignItems: 'center', gap: 4, borderBottom: `1px solid ${T.border}`, marginBottom: 18 } },
          CONSOLE_TABS.map((entry) => h('button', {
            key: entry.id, type: 'button',
            onClick: () => switchTab(entry.id),
            style: {
              border: 'none', background: 'none', color: tab === entry.id ? T.accent : T.ink2,
              padding: '9px 14px', fontSize: 13.5, cursor: 'pointer',
              borderBottom: `2px solid ${tab === entry.id ? T.accent : 'transparent'}`,
              display: 'inline-flex', alignItems: 'center', gap: 6, fontWeight: tab === entry.id ? 600 : 400,
            },
          },
            entry.label,
          )),
        ),
        CONSOLE_TABS.map((entry) => !visitedTabs.has(entry.id) ? null : h('div', {
          key: entry.id,
          style: { display: tab === entry.id ? 'block' : 'none' },
        },
          TAB_BODY[entry.id] ? TAB_BODY[entry.id]() : null,
        )),
        h(AppendToIncidentModal, { target: appendTarget, ctx, onClose: () => setAppendTarget(null), onDone: () => { setAppendTarget(null); archive(); } }),
        h(IncidentCreateModal, { target: createTarget, ctx, onClose: () => setCreateTarget(null), onDone: () => { setCreateTarget(null); archive(); } }),
        h(RuleLookupModal, { ctx, lookup: ruleLookup, onClose: () => setRuleLookup(null) }),
        h(ToastHost),
      );
    }

    /** 注册全局控制台入口；任一扩展点不可用时静默跳过，绝不阻断 apply()。 */
    function tryRegisterConsole(ctx, config) {
      const registered = [];
      try {
        ctx.slots.inject('sidebar.panellist', () => ctx.slots.register({
          name: 'sidebar.panellist', id: CONSOLE_ID, order: 90, label: 'SODP 运营台',
        }, ConsolePanelIcon));
        registered.push('sidebar.panellist');
      } catch (error) {
        console.warn('[sodp-operation] sidebar.panellist 注册失败，入口降级隐藏：', error);
      }
      try {
        ctx.slots.inject('main', () => ctx.slots.register({
          name: 'main', key: CONSOLE_ID,
          inject: () => ({ ctx, config }),
        }, (slotProps) => ConsoleWorkbench({ ...slotProps, ctx, config })));
        registered.push('main');
      } catch (error) {
        console.warn('[sodp-operation] main 面板注册失败，控制台降级隐藏：', error);
      }
      return registered;
    }

    return {
      // remote：凭据掩码走 ctx.remote.credentials（dsh-api-remotes 挂载的命名空间——必须按点路径
      // 声明 inject，否则运行时取属性报 cannot get property "remote.credentials" without inject）。
      // sodp 控制台通道不走 ctx.remote.sodp：命名空间由本插件自挂载，无法声明进同一插件的
      // inject（必需注入未满足会阻止插件激活→死锁），因此统一经 connection.rpc.call 直连网关
      // （callSodp/appendHistory/listHistory/useTestConnection/useConsoleHealth 同款）。
      inject: ['slots', 'configForms', 'remote', 'remote.credentials', 'connection'],
      async apply(ctx) {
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
        // 卡 U0.2/U2.1：左侧栏「SODP 运营台」入口 + 全宽控制台工作台（扩展点缺失时静默降级）。
        tryRegisterConsole(ctx, config);
        // 卡 U1.1：sodp/* 网关端点由宿主侧注册（lib/remote-service.js tryRegisterRemoteService），
        // 客户端一律经 connection.rpc.call('/api', 'sodp/<method>') 直调；客户端不再挂载 typert
        // 贡献（曾导致 ctx.remote.sodp 点路径读取抛 cannot get property "remote.sodp" 白屏）。
      },
    };
  },
});
