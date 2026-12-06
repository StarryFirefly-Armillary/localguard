(() => {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const PAGE_SIZE = 200;
  const ISSUE_PAGE_SIZE = 50;
  const MAX_HISTORY = 12;
  const HISTORY_BUDGET = 16000;
  const SCANNERS = ['patterns', 'semgrep', 'gitleaks', 'gosec', 'cppcheck', 'pip-audit', 'grype'];
  const TERMINAL = new Set(['completed', 'complete', 'done', 'finished', 'succeeded', 'success', 'failed', 'error', 'cancelled', 'canceled']);
  const FAILED = new Set(['failed', 'error', 'cancelled', 'canceled']);
  let compareCopyTimer = null;
  const SEVERITIES = { critical: '严重', high: '高危', medium: '中危', low: '低危', info: '提示', unknown: '未分级' };
  const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info', 'unknown'];
  const CATEGORIES = { credential_leak: '凭据泄漏', injection: '注入风险', backdoor: '可疑后门', dependency_cve: '依赖漏洞', misconfig: '配置风险', other: '其他风险' };
  const DECISIONS = { confirmed: '已确认', false_positive: '误报', unreviewed: '待复核' };
  const TRIAGE_FILTER_VALUES = ['likely_true', 'likely_false', 'uncertain', 'abstained', 'none'];
  const TRIAGE_FILTER_LABELS = {
    likely_true: '可能是真的', likely_false: '可能误报', uncertain: '不确定',
    abstained: '模型未判定', none: '未分诊'
  };
  const REVIEW_FILTER_VALUES = ['unreviewed', 'confirmed', 'false_positive'];
  const state = {
    ready: false, bootstrapped: false, csrf: '', sessionId: '', mode: 'form',
    submitting: false, chatBusy: false, imageBusy: false, exporting: false, exportingCsv: false,
    audit: null, lastArguments: null, pollEpoch: 0, pollTimer: null,
    severityCountsSeq: 0,
    logSince: 0, logPaused: false, logTimer: null, logTails: 0,
    severity: 'all', unreviewedOnly: false, selectedIssue: '', issueSignature: '', expandedIssues: new Set(),
    reviews: new Map(), reviewNotes: new Map(), reviewMeta: new Map(), noteDrafts: new Map(),
    reviewHistory: new Map(), reviewHistoryLoading: new Set(),
    reviewSummary: null, reviewSummarySeq: 0, reviewView: 'rule',
    auditReviewHistory: null, auditReviewHistorySeq: 0,
    auditReviewHistoryLoading: false, auditReviewHistoryError: '',
    exportingReviewHistory: false, exportingFilteredCsv: false,
    reviewPending: new Set(), reviewErrors: new Map(),
    selectedIssues: new Set(), batchReviewing: false, batchDecision: null, batchNote: '',
    issueSort: 'risk', issueGroupMode: 'flat', issueCollapsedGroups: new Set(),
    groupSummaryText: '',
    ruleFilterLabels: new Map(), scannerFilterLabels: new Map(),
    triageFilterLabels: new Map(Object.entries(TRIAGE_FILTER_LABELS)),
    reviewFilterLabels: new Map(Object.entries(DECISIONS)),
    issueRenderLimit: ISSUE_PAGE_SIZE, issuePageSignature: '',
    compareAudits: [], comparison: null, compareGroup: 'added', comparing: false,
    compareFilter: '', compareSeverity: 'all', compareReviewStatus: 'all',
    compareScanner: 'all', compareRule: 'all', compareStatusChangedOnly: false,
    compareGroupMode: 'flat', compareCollapsedGroups: new Set(),
    compareFocusIndex: -1,
    exportingFilteredCompareCsv: false,
    exportingCompareCsv: false,
    environmentWarnings: [],
    treeRoot: '', treeEntries: [], treeEpoch: 0, treeBusy: false, collapsedFolders: new Set(),
    preview: null, previewEpoch: 0, previewBusy: false, fileHashes: new Map(), changedFiles: new Set(),
    history: [], chatEpoch: 0, imageFile: null, imageUrl: '',
    diagnostics: null,
  };

  function node(tag, className, text) {
    const element = document.createElement(tag);
    if (className) element.className = className;
    if (text !== undefined && text !== null) element.textContent = String(text);
    return element;
  }

  function text(value, fallback = '') {
    if (typeof value === 'string') return value;
    if (typeof value === 'number' || typeof value === 'boolean') return String(value);
    return fallback;
  }

  function readable(value, fallback = '本地服务未返回错误详情') {
    if (typeof value === 'string') return value.slice(0, 2500);
    if (value && typeof value === 'object') {
      const message = value.message || value.error || value.detail || value.reason || value.data?.error || value.data?.message;
      if (typeof message === 'string') return message.slice(0, 2500);
      if (Array.isArray(message)) return message.map((item) => text(item.msg, text(item))).filter(Boolean).join('；').slice(0, 2500) || fallback;
    }
    return fallback;
  }

  function announce(message) { $('announcement').textContent = message; }

  function diagnosticsElements() {
    return {
      dataDir: $('diag-data-dir'), database: $('diag-database'), model: $('diag-model'),
      scanners: $('diag-scanners'), hint: $('diag-hint'), probe: $('diag-probe'),
    };
  }

  function diagnosticsViewModel(report) {
    const db = report?.database || {};
    const model = report?.model || {};
    const scanners = report?.scanners || {};
    const entries = Object.entries(scanners);
    const available = entries.filter(([, item]) => item && item.exists && item.executable).map(([name]) => name);
    const unavailable = entries.filter(([, item]) => !item || !item.exists || !item.executable).map(([name]) => name);
    const integrity = db.integrity_check || {};
    const integrityScope = integrity.scope === 'base_file_only' ? '（仅基础文件）' : '';
    const walNote = integrity.wal_note ? ` · ${integrity.wal_note}` : '';
    const writeStatus = ['unknown', 'verified_writable', 'verified_unwritable'].includes(report?.write_status)
      ? report.write_status : 'unknown';
    let hint = '';
    if (writeStatus === 'unknown') {
      hint = `尚未验证写入权限；如果测试失败，请使用系统临时工作库。${text(report?.writable_hint, '')}`;
    } else if (writeStatus === 'verified_unwritable') {
      hint = text(report?.writable_hint || report?.hint, '');
    } else {
      hint = '写入权限已通过显式探针验证。';
    }
    return {
      dataDir: text(report?.data_dir?.configured_path, '未知'),
      database: `${text(db.path, '未知')} · ${db.readonly?.exists ? '存在' : '不存在'} · integrity=${text(integrity.result, 'N/A')}${integrityScope}${walNote}`,
      model: `${text(model.tier, '未知')} · ${text(model.status, '未知')} · started=false`,
      scanners: `可用 ${available.join('、') || '无'}；不可用 ${unavailable.join('、') || '无'}`,
      writeStatus,
      hint,
    };
  }

  function applyDiagnostics(report, elements) {
    const view = diagnosticsViewModel(report);
    elements.dataDir.textContent = view.dataDir;
    elements.database.textContent = view.database;
    elements.model.textContent = view.model;
    elements.scanners.textContent = view.scanners;
    elements.hint.textContent = view.hint;
    elements.hint.hidden = !view.hint;
    if (elements.probe) elements.probe.disabled = false;
    return view;
  }

  async function loadDiagnostics() {
    if (!$('diag-data-dir')) return;
    const elements = diagnosticsElements();
    elements.probe.disabled = true;
    try {
      const report = await request('/api/diagnostics');
      state.diagnostics = report;
      applyDiagnostics(report, elements);
    } catch (error) {
      elements.dataDir.textContent = '诊断不可用';
      elements.database.textContent = '—';
      elements.model.textContent = '—';
      elements.scanners.textContent = '—';
      elements.hint.textContent = readable(error);
      elements.hint.hidden = false;
    }
  }

  async function probeDiagnostics() {
    const result = $('diag-probe-result');
    const button = $('diag-probe');
    if (!result || !button || button.disabled) return;
    button.disabled = true;
    result.hidden = false;
    result.textContent = '正在测试写入权限…';
    try {
      const response = await request('/api/diagnostics/probe-write', { method: 'POST', body: {}, timeout: 15000 });
      if (state.diagnostics) {
        state.diagnostics.write_status = response.write_status;
        if (response.hint) state.diagnostics.writable_hint = response.hint;
        applyDiagnostics(state.diagnostics, diagnosticsElements());
      }
      if (response.ok) {
        result.textContent = `写入测试通过，临时文件已清理：${text(response.created_and_removed, '未知路径')}`;
      } else {
        const residual = response.residual_path ? `residual_path：${response.residual_path}` : 'residual_path：无残留文件';
        result.textContent = `写入测试失败：${text(response.error, '未知错误')}；${residual}。${text(response.hint, '')}`;
      }
    } catch (error) {
      const message = readable(error);
      if (state.diagnostics) {
        state.diagnostics.write_status = 'verified_unwritable';
        state.diagnostics.writable_hint = message;
        applyDiagnostics(state.diagnostics, diagnosticsElements());
      }
      result.textContent = `写入测试失败：${message}`;
    } finally {
      button.disabled = false;
      announce(result.textContent);
    }
  }

  function alertIn(id, message, action, label = '重试') {
    const container = $(id);
    container.replaceChildren();
    container.hidden = !message;
    if (!message) return;
    container.append(node('p', '', message));
    if (action) {
      const button = node('button', 'text-button', label);
      button.type = 'button';
      button.addEventListener('click', () => {
        button.disabled = true;
        Promise.resolve().then(action).catch((error) => announce(readable(error))).finally(() => {
          if (button.isConnected) button.disabled = false;
        });
      });
      container.append(button);
    }
  }

  function setConnection(connected, message) {
    $('connection-status').className = `connection-status ${connected ? 'connected' : 'disconnected'}`;
    $('connection-text').textContent = message || (connected ? '本地服务已连接' : '本地服务未连接');
  }

  class ApiError extends Error {
    constructor(message, status = 0, result = null) { super(message); this.name = 'ApiError'; this.status = status; this.result = result; }
  }

  async function request(path, { method = 'GET', body, timeout = 30000, blob = false } = {}) {
    if (!path.startsWith('/api/') || path.startsWith('//')) throw new ApiError('拒绝非本地 API 请求。');
    if (method === 'POST' && !state.csrf) throw new ApiError('本地会话尚未就绪，请先重新连接。', 403);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeout);
    try {
      const headers = { Accept: blob ? '*/*' : 'application/json' };
      if (method === 'POST') {
        headers['Content-Type'] = 'application/json';
        headers['X-CSRF-Token'] = state.csrf;
      }
      const response = await fetch(path, {
        method, headers, credentials: 'same-origin', cache: 'no-store', mode: 'same-origin', redirect: 'error',
        signal: controller.signal, ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      });
      if (response.ok && response.status === 204) { setConnection(true); return {}; }
      if (blob && response.ok && !response.headers.get('content-type')?.includes('text/html')) {
        setConnection(true);
        return { blob: await response.blob(), headers: response.headers };
      }
      let result;
      try { result = await response.json(); } catch { throw new ApiError(`服务返回了无法解析的响应（HTTP ${response.status}）。`, response.status); }
      if (!response.ok || result?.isError === true) {
        if (response.status === 401 || response.status === 403) {
          state.ready = false;
          state.csrf = '';
          setConnection(false, '会话需要重新连接');
          alertIn('connection-alert', '会话已失效或请求被拒绝。请重新连接后手动重试；不会自动重复提交任务。', bootstrap, '重新连接');
          updateControls();
        }
        throw new ApiError(readable(result, `请求失败（HTTP ${response.status}）`), response.status, result);
      }
      setConnection(true);
      return result;
    } catch (error) {
      if (error instanceof ApiError) throw error;
      setConnection(false, '本地连接中断');
      if (error.name === 'AbortError') throw new ApiError('本地服务响应超时。任务可能仍在执行，请先检查状态再重试。');
      throw new ApiError('无法连接本地服务。请检查服务进程与访问地址，然后重试。');
    } finally { clearTimeout(timer); }
  }

  async function tool(name, args, timeout = 30000) {
    const result = await request(`/api/tools/${encodeURIComponent(name)}`, { method: 'POST', body: args, timeout });
    if (!result || !result.data || typeof result.data !== 'object' || Array.isArray(result.data)) {
      throw new ApiError(`工具 ${name} 未返回有效的结构化数据。`);
    }
    return result.data;
  }

  function isActive() {
    return Boolean(state.audit?.audit_id && !TERMINAL.has(String(state.audit.status || '').toLowerCase()));
  }

  function updateControls() {
    const busy = state.submitting || state.chatBusy || state.imageBusy;
    $('start-audit').disabled = !state.ready || busy || isActive();
    $('start-audit-label').textContent = !state.ready ? '等待本地服务连接' : state.submitting ? '正在提交…' : isActive() ? '审查进行中…' : state.audit ? '开始新的审查' : '开始安全审查';
    const stop = $('stop-audit');
    stop.hidden = !isActive();
    stop.disabled = !state.ready || state.stopping;
    stop.textContent = state.stopping ? '停止中…' : '停止审查';
    $('send-chat').disabled = !state.ready || busy || isActive();
    $('send-chat').textContent = state.chatBusy ? '本地助手处理中…' : '发送给本地助手';
    $('chat-busy-note').hidden = !isActive();
    $('clear-chat').disabled = state.chatBusy;
    $('analyze-image').disabled = !state.ready || busy || isActive() || !state.imageFile;
    $('analyze-image').textContent = state.imageBusy ? '图片解读中…' : '解读图片';
    $('image-file').disabled = state.imageBusy;
    $('remove-image').disabled = state.imageBusy;
    $('export-report').disabled = !state.ready || !state.audit?.audit_id || isActive() || state.exporting;
    $('export-csv').disabled = !state.ready || !state.audit?.audit_id || isActive() || state.exportingCsv;
    $('export-filtered-csv').disabled = !state.ready || !state.audit?.audit_id || isActive()
      || state.exportingFilteredCsv || !state.visibleIssueIds?.length;
    $('export-review-history').disabled = !state.ready || !state.audit?.audit_id || isActive() || state.exportingReviewHistory;
    $('export-group-summary').disabled = exportGroupSummaryDisabled();
    $('export-group-summary-text').disabled = exportGroupSummaryTextDisabled();
    $('export-queue-list').disabled = exportQueueListDisabled();
    $('export-queue-progress').disabled = exportQueueProgressDisabled();
    renderJumpNextUnreviewedButton();
    $('export-severity-progress').disabled = exportSeverityProgressDisabled();
    $('export-review-notes').disabled = exportReviewNotesDisabled();
    $('include-collapsed-groups').checked = state.includeCollapsedGroupsInCsv === true;
    $('include-collapsed-groups').disabled = groupSummaryExportModeDisabled();
    $('refresh-tree').disabled = !state.ready || !state.treeRoot || state.treeBusy;
    const selectedVisibleCount = selectedVisibleIssueIds().length;
    const batchReady = state.ready && !isActive() && !state.batchReviewing && selectedVisibleCount > 0;
    $('batch-confirm').disabled = !batchReady;
    $('batch-false-positive').disabled = !batchReady;
    const groupModeSelect = $('issue-group-mode');
    if (groupModeSelect) groupModeSelect.value = issueGroupMode();
    $('select-all-issues').disabled = !state.ready || isActive() || state.batchReviewing || !state.visibleIssueIds?.length;
    $('selected-count').textContent = String(selectedVisibleIssueIds().length);
    document.querySelectorAll('.review-button').forEach((button) => {
      button.disabled = !state.ready || !button.dataset.issueId || state.reviewPending.has(button.dataset.issueId);
    });
  }

  function configureScanners(configured) {
    const entries = new Map();
    const restricted = Array.isArray(configured) || (configured && typeof configured === 'object');
    if (Array.isArray(configured)) {
      configured.forEach((item) => {
        if (typeof item === 'string') entries.set(item, {});
        else if (item?.name || item?.scanner) entries.set(item.name || item.scanner, item);
      });
    } else if (configured && typeof configured === 'object') {
      Object.entries(configured).forEach(([name, settings]) => entries.set(name, typeof settings === 'object' && settings ? settings : { enabled: settings !== false }));
    }
    state.environmentWarnings = [];
    document.querySelectorAll('.scanner-option').forEach((label) => {
      const name = label.dataset.scanner;
      const settings = entries.get(name) || {};
      const allowed = (!restricted || entries.has(name)) && settings.enabled !== false;
      const input = label.querySelector('input');
      input.dataset.allowed = String(allowed);
      if (!allowed) input.checked = false;
      const status = label.querySelector('.scanner-state');
      status.classList.toggle('unavailable', settings.available === false);
      status.textContent = !allowed ? '未启用' : settings.available === false ? '不可用' : settings.available === true ? '已就绪' : name === 'patterns' ? '内置规则' : '';
      if (allowed && settings.available === false) state.environmentWarnings.push(`${name} 不可用，无法提供该项扫描覆盖。`);
    });
    syncScannerControls();
  }

  function syncScannerControls() {
    let selected = 0;
    document.querySelectorAll('.scanner-option').forEach((label) => {
      const input = label.querySelector('input');
      const dependency = ['pip-audit', 'grype'].includes(input.value);
      input.disabled = input.dataset.allowed === 'false' || (dependency && !$('include-dependencies').checked);
      label.classList.toggle('disabled', input.disabled);
      if (!input.disabled && input.checked) selected += 1;
    });
    $('scanner-count').textContent = `${selected} 项已选`;
  }

  let bootstrapPromise = null;
  function bootstrap() {
    if (!bootstrapPromise) bootstrapPromise = connectSession().finally(() => { bootstrapPromise = null; });
    return bootstrapPromise;
  }

  async function connectSession() {
    stopPolling();
    state.ready = false;
    updateControls();
    setConnection(false, '连接本地服务中');
    alertIn('connection-alert', '正在建立本地会话…');
    try {
      const data = await request('/api/bootstrap');
      if (!data?.session_id || typeof data.csrf_token !== 'string' || !data.csrf_token) throw new ApiError('会话初始化响应不完整，缺少 session_id 或 CSRF 令牌。');
      state.csrf = data.csrf_token;
      state.sessionId = data.session_id;
      state.ready = true;
      const config = data.config || {};
      if (!state.bootstrapped && ['rules', '4gb', '8gb'].includes(config.model_tier)) $('model-tier').value = config.model_tier;
      configureScanners(config.scanners);
      const roots = Array.isArray(config.allowed_roots) ? config.allowed_roots : [];
      $('allowed-roots').replaceChildren(...(roots.length ? roots.map((root) => node('li', '', text(root))) : [node('li', '', '服务未配置可访问的根目录')]));
      $('tool-count').textContent = `${Array.isArray(data.tools) ? data.tools.length : 0} 个注册工具`;
      $('runtime-note').textContent = [...state.environmentWarnings, '扫描器不可用、超时或覆盖受限，不等于扫描通过。配置由服务端管理。'].join(' ');
      loadDiagnostics();
      state.bootstrapped = true;
      setConnection(true);
      alertIn('connection-alert', '');
      // Advisory: model triage agreement with past human reviews.
      fetch('/api/feedback-stats').then((r) => r.ok ? r.json() : null).then((stats) => {
        const el = $('triage-accuracy');
        if (stats && typeof stats.accuracy === 'number' && stats.decided > 0) {
          el.textContent = `分诊一致率 ${stats.accuracy}% (${stats.decided} 项复核)`;
          el.hidden = false;
        }
      }).catch(() => {});
      renderCoverage();
      if (isActive()) schedulePoll(0);
      // Reconnect to recent/in-flight audits after a reload (best-effort).
      loadRecentAudits({ autoResume: true });
      announce('本地服务已连接，可以开始审查。');
    } catch (error) {
      state.ready = false;
      state.csrf = '';
      setConnection(false);
      alertIn('connection-alert', readable(error), bootstrap, '重新连接');
    } finally { updateControls(); }
  }

  function switchMode(mode) {
    state.mode = mode;
    ['form', 'chat'].forEach((name) => {
      const active = mode === name;
      $(`${name}-tab`).setAttribute('aria-selected', String(active));
      $(`${name}-tab`).tabIndex = active ? 0 : -1;
      $(`${name}-panel`).hidden = !active;
    });
    $('chat-transcript').hidden = mode !== 'chat';
    schedulePills();
  }

  function context() {
    if (!$('target').reportValidity()) return null;
    const target = $('target').value.trim();
    if (!target) { $('target').setCustomValidity('请输入目标仓库或目录路径。'); $('target').reportValidity(); return null; }
    const args = { target, model_tier: $('model-tier').value,
                   auto_exclude: $('auto-exclude').checked,
                   model_triage: $('model-triage').checked };
    const maxExp = Number.parseInt($('max-explanations').value, 10);
    if (Number.isInteger(maxExp) && maxExp >= 0) args.max_explanations = Math.min(500, maxExp);
    const excluded = $('exclude-paths').value.split(',').map((s) => s.trim()).filter(Boolean);
    if (excluded.length) args.exclude_paths = excluded;
    return args;
  }

  function formArguments() {
    const shared = context();
    if (!shared) return null;
    const scanners = [...document.querySelectorAll('input[name="scanners"]:checked')].filter((input) => !input.disabled).map((input) => input.value).filter((name) => SCANNERS.includes(name));
    if (!scanners.length) { alertIn('submit-alert', '请至少选择一个已启用的扫描器。'); return null; }
    const incremental = $('incremental').checked;
    if (incremental && (!$('base').reportValidity() || !$('head').reportValidity())) return null;
    const base = $('base').value.trim();
    const head = $('head').value.trim();
    if (incremental && (!base || !head)) { alertIn('submit-alert', '增量审查需要填写 Base 与 Head 引用。'); return null; }
    return { ...shared, depth: document.querySelector('input[name="depth"]:checked').value, scanners, include_dependencies: $('include-dependencies').checked, incremental, base: incremental ? base : 'HEAD~1', head: incremental ? head : 'HEAD' };
  }

  function confirmClone(url) {
    return new Promise((resolve) => {
      const dialog = $('clone-dialog');
      $('clone-dialog-url').textContent = url;
      dialog.hidden = false;
      const finish = (value) => {
        dialog.hidden = true;
        $('clone-confirm').removeEventListener('click', accept);
        $('clone-cancel').removeEventListener('click', decline);
        resolve(value);
      };
      const accept = () => finish(true);
      const decline = () => finish(false);
      $('clone-confirm').addEventListener('click', accept);
      $('clone-cancel').addEventListener('click', decline);
      $('clone-confirm').focus();
    });
  }

  async function submitAudit(args) {
    if (!args || !state.ready || state.submitting || isActive() || state.chatBusy || state.imageBusy) return;
    state.submitting = true;
    updateControls();
    alertIn('submit-alert', '');
    try {
      let target = args.target;
      if (/^https:\/\//i.test(target)) {
        const ok = await confirmClone(target);
        if (!ok) { announce('已取消克隆，未创建审查任务。'); return; }
        alertIn('submit-alert', '正在克隆远程仓库到本地，请稍候…');
        let cloned;
        try {
          cloned = await tool('clone_repository', { url: target }, 180000);
        } catch (error) {
          throw new ApiError(`克隆失败：${readable(error)} 仓库未更改，可重试或改用本地路径。`);
        }
        target = cloned.path;
        $('target').value = target;
        alertIn('submit-alert', '');
      }
      const data = await tool('audit_repository', { ...args, target });
      if (!data.audit_id) throw new ApiError('服务未返回任务编号；请检查服务状态，重试可能创建新任务。');
      adoptAudit({ ...data, target: data.target || target }, { ...args, target });
      announce('审查任务已提交，正在同步工具执行进度。');
    } catch (error) {
      alertIn('submit-alert', readable(error), () => submitAudit(args), '重新提交');
    } finally { state.submitting = false; updateControls(); }
  }

  function stopPolling() {
    clearTimeout(state.pollTimer);
    state.pollTimer = null;
    state.pollEpoch += 1;
    state.severityCountsSeq += 1;
  }

  async function stopAudit() {
    const auditId = state.audit?.audit_id;
    if (!auditId || !isActive() || !state.ready || state.stopping) return;
    state.stopping = true;
    updateControls();
    try {
      const data = await tool('cancel_audit', { audit_id: auditId }, 20000);
      state.audit = { ...state.audit, ...data, audit_id: auditId };
      alertIn('poll-alert', '');
      renderAudit();
      announce('已请求停止审查。');
    } catch (error) {
      alertIn('poll-alert', `停止请求失败：${readable(error)}`, () => stopAudit(), '重试停止');
    } finally {
      state.stopping = false;
      updateControls();
      if (state.audit?.audit_id) pollAudit(state.pollEpoch);
    }
  }

  function recentAuditProgress(item) {
    const total = Number(item?.review_total);
    const reviewed = Number(item?.reviewed);
    if (!Number.isInteger(total) || total < 0 || !Number.isInteger(reviewed) || reviewed < 0) return '';
    return `已复核 ${reviewed}/${total}`;
  }

  function recentAuditLabel(item) {
    const parts = [
      text(item?.status, '任务'),
      text(item?.target, '').split(/[\\/]/).pop() || '目标',
      text(item?.audit_id).slice(0, 8),
    ];
    const progress = recentAuditProgress(item);
    if (progress) parts.push(progress);
    return parts.join(' · ');
  }

  function renderRecentAudits(audits) {
    const select = $('resume-select');
    const rows = Array.isArray(audits) ? audits : [];
    const previousResume = select.value;
    const previousBase = $('compare-base')?.value;
    const previousCurrent = $('compare-current')?.value;
    select.replaceChildren(...rows.map((item) => {
      const option = document.createElement('option');
      option.value = text(item.audit_id);
      option.textContent = recentAuditLabel(item);
      return option;
    }));
    $('resume-row').hidden = rows.length === 0;
    if (rows.some((item) => text(item.audit_id) === previousResume)) select.value = previousResume;
    state.compareAudits = rows;
    const base = $('compare-base');
    const current = $('compare-current');
    if (!base || !current) return;
    const options = rows.map((item) => {
      const option = document.createElement('option');
      option.value = text(item.audit_id);
      option.textContent = recentAuditLabel(item);
      return option;
    });
    base.replaceChildren(...options.map((option) => option.cloneNode(true)));
    current.replaceChildren(...options.map((option) => option.cloneNode(true)));
    const ids = rows.map((item) => text(item.audit_id));
    const nextBase = ids.includes(previousBase) ? previousBase : (ids[1] || '');
    const nextCurrent = ids.includes(previousCurrent) ? previousCurrent : (ids[0] || '');
    base.value = nextBase;
    current.value = nextCurrent;
    if ((previousBase || '') !== nextBase || (previousCurrent || '') !== nextCurrent) {
      resetCompareFilters();
    }
    $('compare-run').disabled = rows.length < 2 || !state.ready;
  }

  async function loadRecentAudits({ autoResume = true } = {}) {
    if (!state.ready) return;
    try {
      const data = await tool('list_audits', { limit: 20 }, 20000);
      const audits = data.audits || [];
      renderRecentAudits(audits);
      // After a page reload the in-memory state.audit is null. Auto-restore
      // the most recent in-flight audit so its progress stays visible.
      if (autoResume && !state.audit && audits.length) {
        const active = audits.find((a) => !TERMINAL.has(String(a.status || '').toLowerCase())) || audits[0];
        if (active?.audit_id) {
          adoptAudit({ audit_id: active.audit_id, status: active.status, target: active.target });
        }
      }
    } catch (error) {
      // Non-fatal: reconnecting to history is best-effort.
      $('resume-row').hidden = true;
    }
  }

  function renderReviewSummary() {
    const summary = state.reviewSummary;
    const panel = $('review-summary');
    if (!panel) return;
    panel.hidden = !summary;
    if (!summary) return;
    const overall = summary.overall || {};
    const percent = reviewSummaryPercent(summary);
    $('review-progress').value = percent;
    $('review-progress-label').textContent = `${Number(overall.reviewed || 0)}/${Number(overall.total || 0)} · ${percent}%`;
    $('review-view-rule').setAttribute('aria-pressed', String(state.reviewView !== 'scanner'));
    $('review-view-scanner').setAttribute('aria-pressed', String(state.reviewView === 'scanner'));
    const rows = state.reviewView === 'scanner'
      ? reviewSummaryScannerRows(summary) : reviewSummaryRuleRows(summary);
    $('review-summary-rules').replaceChildren(...rows.map((row) =>
      node('li', '', reviewSummaryRowText(row))));
  }

  function setReviewView(view) {
    if (view !== 'rule' && view !== 'scanner') return;
    state.reviewView = view;
    renderReviewSummary();
  }

  async function loadReviewSummary() {
    if (!state.ready || !state.audit?.audit_id) return;
    const auditId = state.audit.audit_id;
    const seq = ++state.reviewSummarySeq;
    try {
      const result = await request(`/api/audits/${encodeURIComponent(auditId)}/review-summary`);
      if (!shouldApplyReviewSummary(auditId, seq)) return;
      state.reviewSummary = result;
      renderReviewSummary();
    } catch {
      if (!shouldApplyReviewSummary(auditId, seq)) return;
      state.reviewSummary = null;
      renderReviewSummary();
    }
  }

  function reviewActivityRows(entries) {
    return (entries || []).filter((entry) => entry && typeof entry === 'object')
      .sort((left, right) => String(right.time || '').localeCompare(String(left.time || '')));
  }

  function reviewActivityStatusText() {
    if (!state.audit?.audit_id || isActive()) return '等待审查完成…';
    if (state.auditReviewHistoryLoading) return '正在加载复核动态…';
    if (state.auditReviewHistoryError) return state.auditReviewHistoryError;
    if (!state.auditReviewHistory) return '尚未加载复核动态。';
    if (!state.auditReviewHistory.length) return '暂无复核记录。';
    return `最近 ${state.auditReviewHistory.length} 条复核记录`;
  }

  function renderAuditReviewHistory() {
    const panel = $('review-activity');
    if (!panel) return;
    const terminal = Boolean(state.audit?.audit_id) && !isActive();
    panel.hidden = !terminal;
    if (!terminal) return;
    $('review-activity-status').textContent = reviewActivityStatusText();
    const rows = reviewActivityRows(state.auditReviewHistory);
    $('review-activity-count').textContent = state.auditReviewHistory
      ? `${rows.length} 条` : '—';
    $('review-activity-list').replaceChildren(...rows.map((entry) =>
      node('li', '', reviewHistoryLine(entry))));
  }

  async function loadAuditReviewHistory() {
    if (!state.ready || !state.audit?.audit_id || isActive()) {
      state.auditReviewHistory = null;
      state.auditReviewHistoryError = '';
      renderAuditReviewHistory();
      return;
    }
    const auditId = state.audit.audit_id;
    const seq = ++state.auditReviewHistorySeq;
    state.auditReviewHistoryLoading = true;
    renderAuditReviewHistory();
    try {
      const result = await request(`/api/audits/${encodeURIComponent(auditId)}/review-history?limit=200&latest=1`);
      if (seq !== state.auditReviewHistorySeq || state.audit?.audit_id !== auditId) return;
      state.auditReviewHistory = Array.isArray(result?.history) ? result.history : [];
      state.auditReviewHistoryError = '';
    } catch (error) {
      if (seq !== state.auditReviewHistorySeq || state.audit?.audit_id !== auditId) return;
      state.auditReviewHistory = null;
      state.auditReviewHistoryError = `复核动态加载失败：${readable(error)}`;
    } finally {
      if (seq === state.auditReviewHistorySeq && state.audit?.audit_id === auditId) {
        state.auditReviewHistoryLoading = false;
        renderAuditReviewHistory();
      }
    }
  }

  async function loadReviewHistory(issueId) {
    if (!state.ready || !state.audit?.audit_id || !issueId) return;
    if (state.reviewHistory.has(issueId) || state.reviewHistoryLoading.has(issueId)) return;
    const auditId = state.audit.audit_id;
    state.reviewHistoryLoading.add(issueId);
    renderIssues();
    try {
      const result = await request(`/api/audits/${encodeURIComponent(auditId)}/review-history?issue_id=${encodeURIComponent(issueId)}`);
      if (state.audit?.audit_id === auditId) {
        state.reviewHistory.set(issueId, Array.isArray(result.history) ? result.history : []);
      }
    } catch {
      if (state.audit?.audit_id === auditId) state.reviewHistory.set(issueId, []);
    } finally {
      state.reviewHistoryLoading.delete(issueId);
      if (state.audit?.audit_id === auditId) renderIssues();
    }
  }

  function renderComparison({ focusFirst = false } = {}) {
    const result = state.comparison;
    const summary = $('compare-summary');
    const list = $('compare-list');
    const filters = $('compare-filters');
    if (!result || !summary || !list || !filters) return;
    summary.hidden = false;
    summary.querySelectorAll('[data-compare-group]').forEach((button) => {
      const group = button.dataset.compareGroup;
      const badge = button.querySelector('.count-badge');
      if (badge) badge.textContent = String(Number(result[group]?.count || 0));
      button.setAttribute('aria-pressed', String(group === state.compareGroup));
    });
    const reviewChanges = $('compare-review-changes');
    if (reviewChanges) {
      reviewChanges.textContent = `复核变化 ${compareReviewChangedCount(result)}`;
    }
    filters.hidden = false;
    $('compare-status-change-label').hidden = state.compareGroup !== 'unchanged';
    syncCompareRuleOptions(result);
    syncCompareFilterControls();
    const all = compareItems(result, state.compareGroup);
    const severityItems = filteredCompareItems(result, state.compareGroup,
      '', false, state.compareSeverity);
    const reviewStatusItems = filteredCompareItems(result, state.compareGroup,
      '', false, 'all', state.compareReviewStatus);
    const scannerItems = filteredCompareItems(result, state.compareGroup,
      '', false, 'all', 'all', state.compareScanner);
    const ruleItems = filteredCompareItems(result, state.compareGroup,
      '', false, 'all', 'all', 'all', state.compareRule);
    const filteredItems = visibleCompareItems();
    const items = displayCompareItems();
    $('compare-filter-count').textContent = compareFilterCount(
      all.length, severityItems.length, reviewStatusItems.length,
      scannerItems.length, ruleItems.length, items.length);
    updateCompareFilterExport();
    const focusWasInList = typeof list.contains === 'function'
      && document.activeElement && list.contains(document.activeElement);
    const nodes = [];
    let itemIndex = 0;
    const appendItemNode = (item) => {
      const index = itemIndex;
      itemIndex += 1;
      const itemNode = node('li', 'mono');
      itemNode.append(node('span', '', compareFindingLine(item)));
      const copyButton = node('button', 'text-button compare-copy-location', '复制定位');
      copyButton.type = 'button';
      copyButton.dataset.compareIndex = String(index);
      copyButton.disabled = !compareLocationText(item);
      copyButton.addEventListener('click', () => copyCompareLocation(item, index));
      itemNode.append(copyButton);
      itemNode.dataset.compareIndex = String(index);
      itemNode.tabIndex = index === 0 ? 0 : -1;
      if (index === 0) itemNode.setAttribute('aria-current', 'true');
      nodes.push(itemNode);
    };
    const mode = compareGroupMode();
    if (mode !== 'flat' && filteredItems.length) {
      groupCompareItemsBy(filteredItems, mode).forEach((group) => {
        const key = compareGroupKey(mode, group.name);
        const heading = node('li', 'compare-path-group');
        const toggle = node('button', 'text-button compare-path-toggle',
          compareGroupLabel(group.name, group.items.length));
        toggle.type = 'button';
        toggle.dataset.compareGroupKey = key;
        toggle.setAttribute('aria-expanded', String(!isCompareGroupCollapsed(key)));
        toggle.addEventListener('click', () => toggleCompareGroup(mode, group.name));
        heading.append(toggle);
        nodes.push(heading);
        if (!isCompareGroupCollapsed(key)) group.items.forEach(appendItemNode);
      });
    } else {
      items.forEach(appendItemNode);
    }
    list.replaceChildren(...nodes);
    if (!all.length) list.append(node('li', 'muted', '当前分组为空。'));
    else if (!items.length) list.append(node('li', 'muted', '没有匹配的对比结果。'));
    list.hidden = false;
    state.compareFocusIndex = items.length ? 0 : -1;
    if (items.length && (focusFirst || focusWasInList)) setCompareFocus(0);
  }

  async function runAuditComparison() {
    if (!state.ready || state.comparing) return;
    const base = text($('compare-base')?.value);
    const current = text($('compare-current')?.value);
    if (!base || !current) { alertIn('compare-alert', '请选择基准审计和当前审计。'); return; }
    if (base === current) { alertIn('compare-alert', '基准审计与当前审计不能相同。'); return; }
    state.comparing = true;
    $('compare-run').disabled = true;
    updateCompareFilterExport();
    alertIn('compare-alert', '');
    try {
      const result = await request(`/api/audits/compare?base=${encodeURIComponent(base)}&current=${encodeURIComponent(current)}`);
      state.comparison = result;
      state.compareCollapsedGroups.clear();
      state.issueCollapsedGroups.clear();
      state.compareGroup = 'added';
      resetCompareFilters(false);
      renderComparison({ focusFirst: true });
      announce(`审计对比完成：${compareSummaryText(result)}。`);
    } catch (error) {
      alertIn('compare-alert', readable(error));
    } finally {
      state.comparing = false;
      $('compare-run').disabled = state.compareAudits.length < 2;
      updateCompareFilterExport();
    }
  }

  async function exportComparisonCsv() {
    if (!state.ready || state.exportingCompareCsv || state.comparing) return;
    const base = text($('compare-base')?.value);
    const current = text($('compare-current')?.value);
    if (!base || !current) { alertIn('compare-alert', '请选择基准审计和当前审计。'); return; }
    if (base === current) { alertIn('compare-alert', '基准审计与当前审计不能相同。'); return; }
    state.exportingCompareCsv = true;
    $('compare-export').disabled = true;
    alertIn('compare-alert', '');
    try {
      const result = await request(`/api/audits/compare/export?base=${encodeURIComponent(base)}&current=${encodeURIComponent(current)}`,
                                   { blob: true });
      if (!result.blob) throw new ApiError('对比 CSV 接口未返回可下载的文件。');
      const url = URL.createObjectURL(result.blob);
      const anchor = node('a');
      anchor.href = url;
      anchor.download = compareExportFilename(base, current);
      document.body.append(anchor);
      anchor.click();
      anchor.remove();
      setTimeout(() => URL.revokeObjectURL(url), 60000);
      alertIn('compare-alert', '对比 CSV 已交给浏览器下载。');
      announce('对比 CSV 已开始下载。');
    } catch (error) {
      alertIn('compare-alert', readable(error), exportComparisonCsv, '重试对比 CSV 导出');
    } finally {
      state.exportingCompareCsv = false;
      $('compare-export').disabled = false;
    }
  }

  async function exportFilteredComparisonCsv() {
    if (!state.ready || state.exportingFilteredCompareCsv || state.exportingCompareCsv || state.comparing) return;
    const items = displayCompareItems();
    if (!items.length) return;
    const base = text($('compare-base')?.value);
    const current = text($('compare-current')?.value);
    if (!base || !current) { alertIn('compare-alert', '请选择基准审计和当前审计。'); return; }
    if (base === current) { alertIn('compare-alert', '基准审计与当前审计不能相同。'); return; }
    if (!compareSelectionMatches()) {
      alertIn('compare-alert', '审计选择已变化，请重新对比');
      return;
    }
    state.exportingFilteredCompareCsv = true;
    updateCompareFilterExport();
    alertIn('compare-alert', '');
    try {
      const result = await request('/api/audits/compare/export', {
        method: 'POST',
        body: {
          base_audit_id: base,
          current_audit_id: current,
          issue_ids: items.map((item) => item.issue_id),
        },
        blob: true,
      });
      if (!result.blob) throw new ApiError('筛选对比 CSV 接口未返回可下载的文件。');
      const url = URL.createObjectURL(result.blob);
      const anchor = node('a');
      anchor.href = url;
      anchor.download = compareFilteredExportFilename(base, current);
      document.body.append(anchor);
      anchor.click();
      anchor.remove();
      setTimeout(() => URL.revokeObjectURL(url), 60000);
      alertIn('compare-alert', '筛选对比 CSV 已交给浏览器下载。');
      announce('筛选对比 CSV 已开始下载。');
    } catch (error) {
      alertIn('compare-alert', readable(error), exportFilteredComparisonCsv, '重试筛选对比 CSV 导出');
    } finally {
      state.exportingFilteredCompareCsv = false;
      updateCompareFilterExport();
    }
  }

  async function exportReviewHistoryCsv() {
    if (!state.ready || !state.audit?.audit_id || isActive() || state.exportingReviewHistory) return;
    const auditId = state.audit.audit_id;
    state.exportingReviewHistory = true;
    updateControls();
    alertIn('review-history-alert', '');
    try {
      const result = await request(`/api/audits/${encodeURIComponent(auditId)}/review-history/export.csv`,
                                   { blob: true });
      if (!result.blob) throw new ApiError('复核历史 CSV 接口未返回可下载的文件。');
      const url = URL.createObjectURL(result.blob);
      const anchor = node('a');
      anchor.href = url;
      anchor.download = reviewHistoryExportFilename(auditId);
      document.body.append(anchor);
      anchor.click();
      anchor.remove();
      setTimeout(() => URL.revokeObjectURL(url), 60000);
      alertIn('review-history-alert', '复核历史 CSV 已交给浏览器下载。');
      announce('复核历史 CSV 已开始下载。');
    } catch (error) {
      alertIn('review-history-alert', readable(error), exportReviewHistoryCsv, '重试复核历史导出');
    } finally {
      state.exportingReviewHistory = false;
      updateControls();
    }
  }

  function adoptAudit(data, args = null) {
    stopPolling();
    const previousAuditId = state.audit?.audit_id;
    const nextAuditId = data?.audit_id || '';
    if (previousAuditId && previousAuditId !== nextAuditId) {
      clearIssueFilterState(previousAuditId);
    }
    state.audit = { issues: [], warnings: [], completed_modules: [], status: 'queued', ...data };
    state.lastArguments = args;
    state.selectedIssue = '';
    state.expandedIssues.clear();
    state.issueCollapsedGroups.clear();
    const savedGroupState = loadIssueGroupState(nextAuditId);
    const savedFilterState = loadIssueFilterState(nextAuditId);
    state.issueGroupMode = savedGroupState ? savedGroupState.mode
      : savedFilterState ? savedFilterState.mode : 'flat';
    if (savedGroupState) state.issueCollapsedGroups = new Set(savedGroupState.collapsed);
    setUnreviewedOnly(false);
    restoreIssueFilterState(savedFilterState);
    state.reviews.clear();
    state.reviewNotes.clear();
    state.reviewMeta.clear();
    state.reviewHistory.clear();
    state.reviewHistoryLoading.clear();
    state.reviewSummary = null;
    state.reviewView = 'rule';
    state.reviewSummarySeq += 1;
    state.auditReviewHistory = null;
    state.auditReviewHistorySeq += 1;
    state.auditReviewHistoryLoading = false;
    state.auditReviewHistoryError = '';
    state.noteDrafts.clear();
    state.selectedIssues.clear();
    state.batchDecision = null;
    state.batchNote = '';
    state.reviewPending.clear();
    state.reviewErrors.clear();
    state.issueSignature = '';
    state.issueRenderLimit = ISSUE_PAGE_SIZE;
    state.issuePageSignature = '';
    resetJumpSkipCount();
    state.treeEpoch += 1;
    state.treeRoot = '';
    state.treeEntries = [];
    state.collapsedFolders.clear();
    state.fileHashes.clear();
    state.changedFiles.clear();
    $('file-tree').replaceChildren(node('p', 'tree-placeholder', '等待审查任务返回根目录…'));
    resetPreview();
    alertIn('poll-alert', '');
    alertIn('audit-error', '');
    alertIn('export-alert', '');
    renderAudit();
    renderAuditReviewHistory();
    resetLogs();
    startLogPolling();
    // Always obtain an authoritative status snapshot, including the server-resolved root.
    if (isActive()) schedulePoll(0);
    else pollAudit(state.pollEpoch);
    loadReviewSummary();
  }

  function schedulePoll(delay = 900) {
    clearTimeout(state.pollTimer);
    if (!state.ready || !isActive()) return;
    const epoch = state.pollEpoch;
    state.pollTimer = setTimeout(() => pollAudit(epoch), delay);
  }

  async function pollAudit(epoch) {
    if (epoch !== state.pollEpoch || !state.audit?.audit_id || !state.ready) return;
    const severitySeq = ++state.severityCountsSeq;
    const auditId = state.audit.audit_id;
    try {
      const data = await tool('get_audit_status', { audit_id: auditId, wait_seconds: 1 }, 20000);
      if (epoch !== state.pollEpoch || state.audit?.audit_id !== auditId) return;
      if (severitySeq !== state.severityCountsSeq) return;
      if (TERMINAL.has(data.status)) {
        const collected = [...(data.issues || [])];
        let offset = data.next_offset;
        while (data.truncated && Number.isInteger(offset) && offset > 0) {
          const page = await tool('get_audit_status', { audit_id: auditId, offset, limit: 200 }, 20000);
          if (epoch !== state.pollEpoch || state.audit?.audit_id !== auditId) return;
          if (severitySeq !== state.severityCountsSeq) return;
          collected.push(...(page.issues || []));
          if (!page.truncated) { data.truncated = false; break; }
          if (!Number.isInteger(page.next_offset) || page.next_offset <= offset) break;
          offset = page.next_offset;
        }
        data.issues = collected;
      }
      if (data.audit_id && data.audit_id !== auditId) throw new ApiError('服务返回的任务编号不匹配，已停止更新。');
      const previousStatus = state.audit.status;
      state.audit = { ...state.audit, ...data, audit_id: auditId };
      alertIn('poll-alert', '');
      renderAudit();
      if (severitySeq === state.severityCountsSeq) {
        renderSeverityFilterCounts();
        renderIssueQueueProgress();
        if (typeof document !== 'undefined') {
          const exportQueueProgressButton = $('export-queue-progress');
          if (exportQueueProgressButton) exportQueueProgressButton.disabled = exportQueueProgressDisabled();
        }
        const groupMode = issueGroupMode();
        updateIssueGroupBulkButtons(groupMode === 'flat' ? [] : groupIssuesBy(visibleIssues(), groupMode));
      }
      if (TERMINAL.has(String(state.audit.status).toLowerCase())) {
        loadReviewSummary();
        loadAuditReviewHistory();
      }
      if (isActive()) schedulePoll();
      else if (previousStatus !== state.audit.status) announce(FAILED.has(state.audit.status) ? '审查未完成，请查看错误与覆盖说明。' : `审查已结束，返回 ${issues().length} 个问题，请人工复核。`);
    } catch (error) {
      if (epoch !== state.pollEpoch) return;
      alertIn('poll-alert', `进度同步已暂停，后台任务可能仍在执行。${readable(error)}`, () => {
        if (!state.ready) return bootstrap();
        stopPolling();
        return pollAudit(state.pollEpoch);
      }, '重新获取状态');
      updateControls();
    }
  }

  // ---- Live audit log console -------------------------------------------
  function resetLogs() {
    clearTimeout(state.logTimer);
    state.logTimer = null;
    state.logSince = 0;
    state.logTails = 0;
    const list = $('log-list');
    if (list) {
      list.replaceChildren(node('li', 'log-empty', '等待审查任务，开始后实时显示后台事件。'));
      $('log-count').textContent = '0 条';
    }
  }

  function appendLogs(entries) {
    const list = $('log-list');
    if (!list || !entries || !entries.length) return;
    if (list.querySelector('.log-empty')) list.replaceChildren();
    const atBottom = list.scrollTop + list.clientHeight >= list.scrollHeight - 24;
    for (const entry of entries) {
      if (!Number.isInteger(entry.id) || entry.id <= state.logSince) continue;
      state.logSince = entry.id;
      const li = node('li', `log-entry level-${text(entry.level, 'info')}`);
      const t = new Date(entry.time * 1000);
      const stamp = Number.isFinite(t.getTime()) ? t.toLocaleTimeString('zh-CN', { hour12: false }) : '--:--:--';
      li.append(node('time', '', stamp), node('span', 'log-msg', text(entry.message, entry.event)));
      list.append(li);
    }
    while (list.children.length > 400) list.removeChild(list.firstChild);
    $('log-count').textContent = `${list.children.length} 条`;
    if (atBottom) list.scrollTop = list.scrollHeight;
  }

  async function pollLogs() {
    clearTimeout(state.logTimer);
    state.logTimer = null;
    if (state.logPaused || !state.ready || !state.audit?.audit_id) return;
    const auditId = state.audit.audit_id;
    try {
      const data = await request(`/api/audits/${encodeURIComponent(auditId)}/logs?since=${state.logSince}&limit=100`);
      if (state.audit?.audit_id !== auditId || state.logPaused) return;
      appendLogs(data.logs || []);
    } catch (error) {
      // Advisory console: a failed poll must never disturb the audit.
      $('log-count').title = `日志读取暂停：${readable(error)}`;
    } finally {
      // Keep polling while running; after completion drain a few tail polls
      // so final validation events arrive, then stop.
      if (state.audit?.audit_id === auditId && !state.logPaused) {
        if (isActive()) {
          state.logTails = 0;
          state.logTimer = setTimeout(() => pollLogs(), 1200);
        } else if (state.logTails < 3) {
          // Drain a few tail polls after completion, then stop.
          state.logTails += 1;
          state.logTimer = setTimeout(() => pollLogs(), 1200);
        }
      }
    }
  }

  function startLogPolling() {
    clearTimeout(state.logTimer);
    if (state.logPaused || !state.ready || !state.audit?.audit_id) return;
    state.logTails = 0;
    state.logTimer = setTimeout(() => pollLogs(), 300);
  }

  function issues() { return Array.isArray(state.audit?.issues) ? state.audit.issues.filter((issue) => issue && typeof issue === 'object') : []; }
  function severity(issue) { const value = String(issue.severity || '').toLowerCase(); return SEVERITIES[value] ? value : 'unknown'; }
  function reviewOf(issue) {
    const value = state.reviews.get(String(issue.id)) || issue.review_status || issue.review_decision || issue.review?.decision || issue.review || issue.decision;
    return Object.hasOwn(DECISIONS, value) ? value : 'unreviewed';
  }
  function reviewNoteOf(issue) {
    const id = String(issue?.id || '');
    if (state.reviewNotes.has(id)) return state.reviewNotes.get(id);
    return text(issue?.review_note, '');
  }
  function displayReviewMeta(value) { return text(value, '') || '未知'; }
  function reviewHistoryLine(entry) {
    const value = (key) => displayReviewMeta(entry?.[key]);
    return `${value('time')} · ${value('reviewer')} · ${value('decision')} · ${value('rule_id')} · ${value('path')}:${value('line')}`;
  }
  function reviewSummaryPercent(summary) {
    const overall = summary?.overall;
    if (!overall || !Number(overall.total)) return 0;
    return Math.round(Number(overall.reviewed || 0) / Number(overall.total) * 100);
  }
  function reviewSummaryRows(summary, view = 'rule') {
    const byScanner = view === 'scanner';
    const groups = byScanner ? summary?.by_scanner : summary?.by_rule;
    const key = byScanner ? 'scanner' : 'rule';
    return Object.entries(groups || {})
      .sort(([left], [right]) => left.localeCompare(right))
      .map(([name, counts]) => ({ [key]: name, ...counts }));
  }
  function reviewSummaryRuleRows(summary) { return reviewSummaryRows(summary, 'rule'); }
  function reviewSummaryScannerRows(summary) { return reviewSummaryRows(summary, 'scanner'); }
  function reviewSummaryRowText(row) {
    const name = row.scanner ?? row.rule ?? '未知';
    return `${name} · ${row.reviewed}/${row.total} · 确认 ${row.confirmed} · 误报 ${row.false_positive}`;
  }
  function filteredCsvFilename(auditId) {
    const safe = text(auditId, '').replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 80) || 'audit';
    return `localguard-${safe}-filtered.csv`;
  }
  function safeCsvToken(value, fallback) {
    return text(value, '').replace(/[^a-zA-Z0-9_\-\u4e00-\u9fff.]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 80) || fallback;
  }
  function csvCell(value) {
    const raw = value === null || value === undefined ? '' : String(value);
    return raw && ['=', '+', '-', '@', '\t', '\r', '\n'].includes(raw.charAt(0)) ? `'${raw}` : raw;
  }
  function csvLine(values) {
    return values.map((value) => {
      const cell = csvCell(value);
      return /[",\r\n]/.test(cell) ? `"${cell.replace(/"/g, '""')}"` : cell;
    }).join(',') + '\r\n';
  }
  function groupSummaryCsvFilename(auditId, mode) {
    return `localguard-group-summary-${safeCsvToken(auditId, 'audit')}-${safeCsvToken(mode, 'group')}.csv`;
  }
  function issueGroupSeverityCounts(items) {
    const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0, unknown: 0 };
    items.forEach((issue) => {
      const level = severity(issue);
      if (Object.prototype.hasOwnProperty.call(counts, level)) counts[level] += 1;
    });
    return counts;
  }
  function issueGroupSummaryCsvRows(includeCollapsed = false) {
    const mode = issueGroupMode();
    if (mode === 'flat') return [];
    const auditId = state.audit?.audit_id || '';
    const rows = [['分组', '分组模式', '审计ID', '总数', '已复核', '未复核', '确认', '误报', '严重', '高危', '中危', '低危', '提示', '未分级']];
    groupIssuesBy(visibleIssues(), mode).forEach((group) => {
      if (!includeCollapsed && isIssueGroupCollapsed(issueGroupKey(mode, group.name))) return;
      const items = group.items;
      const progress = issueGroupReviewProgress(items);
      const unreviewed = items.filter((issue) => reviewOf(issue) === 'unreviewed').length;
      const decisions = issueGroupDecisionCounts(items);
      const counts = issueGroupSeverityCounts(items);
      rows.push([
        group.name, mode, auditId, progress.total, progress.reviewed, unreviewed,
        decisions.confirmed, decisions.falsePositive,
        counts.critical, counts.high, counts.medium, counts.low, counts.info, counts.unknown
      ]);
    });
    return rows;
  }
  function issueGroupSummaryCsv(includeCollapsed = false) {
    return '\ufeff' + issueGroupSummaryCsvRows(includeCollapsed).map(csvLine).join('');
  }
  function groupSummaryExportModeDisabled() {
    return !state.ready || !state.audit?.audit_id || isActive() || issueGroupMode() === 'flat';
  }
  function exportGroupSummaryDisabled() {
    if (groupSummaryExportModeDisabled()) return true;
    return !issueDisplayItems().length && !(state.includeCollapsedGroupsInCsv === true && visibleIssues().length);
  }
  function downloadGroupSummaryCsv() {
    if (exportGroupSummaryDisabled()) return;
    const auditId = state.audit.audit_id;
    const mode = issueGroupMode();
    const blob = new Blob([issueGroupSummaryCsv(state.includeCollapsedGroupsInCsv === true)],
      { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const anchor = node('a');
    anchor.href = url;
    anchor.download = groupSummaryCsvFilename(auditId, mode);
    document.body.append(anchor);
    anchor.click();
    anchor.remove();
    setTimeout(() => URL.revokeObjectURL(url), 60000);
    announce('分组摘要 CSV 已交给浏览器下载。');
  }
  function groupCollapseStateCsvFilename(auditId) {
    return `localguard-${safeCsvToken(auditId, 'audit')}-group-collapse-state.csv`;
  }
  function groupCollapseStateCsvRows(mode = issueGroupMode()) {
    if (mode === 'flat') return [];
    const groups = groupIssuesBy(visibleIssues(), mode)
      .slice()
      .sort((left, right) => String(left.name).localeCompare(String(right.name), 'zh-CN'));
    const rows = [['group_name', 'group_mode', 'count', 'reviewed', 'unreviewed', 'collapsed', 'percent']];
    groups.forEach((group) => {
      const count = group.items.length;
      const reviewed = group.items.filter((issue) => reviewOf(issue) !== 'unreviewed').length;
      rows.push([
        group.name, mode, count, reviewed, count - reviewed,
        isIssueGroupCollapsed(issueGroupKey(mode, group.name)),
        count ? Math.round(reviewed / count * 100) : 0
      ]);
    });
    return rows;
  }
  function groupCollapseStateCsv() {
    return '\ufeff' + groupCollapseStateCsvRows().map(csvLine).join('');
  }
  function exportGroupCollapseStateDisabled() {
    return groupSummaryExportModeDisabled() || !visibleIssues().length;
  }
  function downloadGroupCollapseStateCsv(button) {
    if (exportGroupCollapseStateDisabled()) return;
    const blob = new Blob([groupCollapseStateCsv()], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const anchor = node('a');
    anchor.href = url;
    anchor.download = groupCollapseStateCsvFilename(state.audit.audit_id);
    document.body.append(anchor);
    anchor.click();
    anchor.remove();
    setTimeout(() => URL.revokeObjectURL(url), 60000);
    announce('分组折叠状态 CSV 已交给浏览器下载。');
    if (button?.focus) button.focus({ preventScroll: true });
  }
  function groupSummaryTextCsvFilename(auditId = state.audit?.audit_id) {
    return `localguard-${safeCsvToken(auditId, 'audit')}-group-summary.csv`;
  }
  function groupSummaryTextCsvRows() {
    return [['summary'], [state.groupSummaryText]];
  }
  function groupSummaryTextCsv() {
    return '\ufeff' + groupSummaryTextCsvRows().map(csvLine).join('');
  }
  function exportGroupSummaryTextDisabled() {
    return !state.ready || !state.audit?.audit_id || isActive()
      || !text(state.groupSummaryText).trim();
  }
  function downloadGroupSummaryTextCsv(button) {
    if (exportGroupSummaryTextDisabled()) return;
    const blob = new Blob([groupSummaryTextCsv()], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const anchor = node('a');
    anchor.href = url;
    anchor.download = groupSummaryTextCsvFilename(state.audit?.audit_id);
    document.body.append(anchor);
    anchor.click();
    anchor.remove();
    setTimeout(() => URL.revokeObjectURL(url), 60000);
    announce('分组摘要文本 CSV 已交给浏览器下载。');
    if (button?.focus) button.focus({ preventScroll: true });
  }
  function queueListCsvFilename(auditId) {
    return `localguard-${safeCsvToken(auditId, 'audit')}-queue.csv`;
  }
  function queueListCsvRows(items = visibleIssues()) {
    const rows = [['issue_id', 'rule_id', 'scanner', 'path', 'line', 'severity', 'review_status', 'triage_status']];
    items.forEach((issue) => {
      const identity = issueIdentity(issue);
      const location = firstValidIssueLocation(issue) || {};
      const triageStatus = typeof window !== 'undefined' && window.TriageStatus
        ? window.TriageStatus.statusOf(issue.triage) : '';
      rows.push([
        issue.id, identity.rule_id, identity.scanner || identity.engine,
        location.path, location.line, severity(issue), reviewOf(issue), triageStatus
      ]);
    });
    return rows;
  }
  function queueListCsv(items = visibleIssues()) {
    return '\ufeff' + queueListCsvRows(items).map(csvLine).join('');
  }
  function exportQueueListDisabled() {
    return !state.ready || !state.audit?.audit_id || isActive() || !visibleIssues().length;
  }
  function downloadQueueListCsv(button) {
    if (exportQueueListDisabled()) return;
    const blob = new Blob([queueListCsv()], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const anchor = node('a');
    anchor.href = url;
    anchor.download = queueListCsvFilename(state.audit.audit_id);
    document.body.append(anchor);
    anchor.click();
    anchor.remove();
    setTimeout(() => URL.revokeObjectURL(url), 60000);
    announce('队列清单 CSV 已交给浏览器下载。');
    if (button?.focus) button.focus({ preventScroll: true });
  }
  function groupCsvFilename(auditId, mode, name) {
    const safeAudit = safeCsvToken(auditId, 'audit');
    const safeMode = safeCsvToken(mode, 'group');
    const safeName = safeCsvToken(name, 'group');
    return `localguard-${safeAudit}-group-${safeMode}-${safeName}.csv`;
  }
  function issueGroupHasValidLocation(group) {
    return group.items.some((issue) => Boolean(issueCopyLocationText(issue)));
  }
  function issueGroupExportIds(group) {
    return group.items.map((issue) => issue.id).filter(Boolean);
  }
  function issueGroupExportDisabled(group, key) {
    return !state.ready || isActive() || state.exportingFilteredCsv
      || isIssueGroupCollapsed(key) || !issueGroupHasValidLocation(group);
  }
  function issueGroupSelectAllDisabled(group, key) {
    return !state.ready || isActive() || isIssueGroupCollapsed(key) || !group.items.length;
  }
  function selectAllIssuesInGroup(group) {
    group.items.forEach((issue) => { if (issue.id) state.selectedIssues.add(issue.id); });
    renderIssues();
    updateControls();
  }
  function issueGroupSelectionState(group) {
    const selected = group.items.filter((issue) => issue.id && state.selectedIssues.has(issue.id)).length;
    const total = group.items.length;
    return { selected, total, all: total > 0 && selected === total, some: selected > 0 && selected < total };
  }
  function setIssueGroupSelected(group, selected) {
    if (selected) {
      selectAllIssuesInGroup(group);
      return;
    }
    group.items.forEach((issue) => { if (issue.id) state.selectedIssues.delete(issue.id); });
    renderIssues();
    updateControls();
  }
  function reviewHistoryExportFilename(auditId) {
    const safe = text(auditId, '').replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 80) || 'audit';
    return `localguard-review-history-${safe}.csv`;
  }
  function shouldApplyReviewSummary(auditId, seq,
                                    currentAuditId = state.audit?.audit_id,
                                    currentSeq = state.reviewSummarySeq) {
    return seq === currentSeq && Boolean(auditId) && auditId === currentAuditId;
  }
  function reviewMetaOf(issue) {
    const id = String(issue?.id || '');
    if (state.reviewMeta.has(id)) return state.reviewMeta.get(id);
    return { reviewed_at: text(issue?.reviewed_at, ''), reviewer: text(issue?.reviewer, '') };
  }
  function compareSummaryText(result) {
    return `新增 ${Number(result?.added?.count || 0)} · 已解决 ${Number(result?.removed?.count || 0)} · 持续 ${Number(result?.unchanged?.count || 0)}`;
  }
  function reviewStatusLabel(value, fallback = '待复核') {
    const labels = {unreviewed: '待复核', confirmed: '已确认', false_positive: '误报'};
    return labels[value] || fallback;
  }
  function compareFindingLine(item) {
    const location = item?.path ? `${text(item.path)}:${text(item.line, '?')}` : '无定位';
    const current = item?.current_review_status || item?.review_status;
    const base = item?.base_review_status;
    const status = base && base !== current
      ? `${reviewStatusLabel(base)} → ${reviewStatusLabel(current)}`
      : reviewStatusLabel(current);
    return [text(item?.issue_id, '未知 ID'), text(item?.rule_id, '无规则'),
      text(item?.scanner, '无扫描器'), location, text(item?.severity, '未知严重度'),
      status].join(' · ');
  }
  function compareItems(result, group) {
    const values = result?.[group]?.issues;
    return Array.isArray(values) ? values : [];
  }
  function compareReviewChanged(item) {
    const base = item?.base_review_status;
    const current = item?.current_review_status;
    return Boolean(base && current && base !== current);
  }
  function compareReviewChangedCount(result) {
    return compareItems(result, 'unchanged').filter(compareReviewChanged).length;
  }
  function compareSeverityMatches(item, severity) {
    return !severity || severity === 'all'
      || text(item?.severity).toLowerCase() === severity;
  }
  function compareReviewStatusMatches(item, reviewStatus) {
    if (!reviewStatus || reviewStatus === 'all') return true;
    return text(item?.review_status).toLowerCase() === reviewStatus;
  }
  function compareScannerMatches(item, scanner) {
    return !scanner || scanner === 'all'
      || text(item?.scanner).toLowerCase() === scanner;
  }
  function compareRuleOptions(result, group) {
    const rules = compareItems(result, group)
      .map((item) => text(item?.rule_id).trim())
      .filter(Boolean);
    return Array.from(new Set(rules)).sort((left, right) => left.localeCompare(right));
  }
  function compareRuleMatches(item, rule) {
    return !rule || rule === 'all' || text(item?.rule_id) === rule;
  }
  function filteredCompareItems(result, group, query = '', changedOnly = false,
    severity = 'all', reviewStatus = 'all', scanner = 'all', rule = 'all') {
    const needle = text(query).trim().toLowerCase();
    return compareItems(result, group).filter((item) => {
      if (!compareSeverityMatches(item, severity)) return false;
      if (!compareReviewStatusMatches(item, reviewStatus)) return false;
      if (!compareScannerMatches(item, scanner)) return false;
      if (!compareRuleMatches(item, rule)) return false;
      if (group === 'unchanged' && changedOnly && !compareReviewChanged(item)) return false;
      if (!needle) return true;
      return ['issue_id', 'rule_id', 'scanner', 'path']
        .some((field) => text(item?.[field]).toLowerCase().includes(needle));
    });
  }
  function visibleCompareItems() {
    return filteredCompareItems(state.comparison, state.compareGroup,
      state.compareFilter, state.compareStatusChangedOnly,
      state.compareSeverity, state.compareReviewStatus,
      state.compareScanner, state.compareRule);
  }
  function compareItemPath(item) {
    return text(item?.path).trim() || '无定位';
  }
  function compareItemRule(item) {
    return text(item?.rule_id).trim() || '无规则';
  }
  function compareGroupKey(mode, name) {
    return `${mode}:${name}`;
  }
  function compareGroupModeFromValue(value) {
    return value === 'path' || value === 'rule' ? value : 'flat';
  }
  function compareGroupMode() {
    return compareGroupModeFromValue(state.compareGroupMode);
  }
  function groupCompareItemsBy(items, mode) {
    const groups = new Map();
    items.forEach((item) => {
      const name = mode === 'rule' ? compareItemRule(item) : compareItemPath(item);
      if (!groups.has(name)) groups.set(name, []);
      groups.get(name).push(item);
    });
    return Array.from(groups, ([name, groupItems]) => ({name, items: groupItems}))
      .sort((left, right) => left.name.localeCompare(right.name));
  }
  function groupCompareItemsByPath(items) {
    return groupCompareItemsBy(items, 'path');
  }
  function groupCompareItemsByRule(items) {
    return groupCompareItemsBy(items, 'rule');
  }
  function compareGroupLabel(name, count) {
    return `${name} · ${count} 条`;
  }
  function isCompareGroupCollapsed(key) {
    return state.compareCollapsedGroups.has(key);
  }
  function toggleCompareGroupCollapsed(key) {
    if (state.compareCollapsedGroups.has(key)) state.compareCollapsedGroups.delete(key);
    else state.compareCollapsedGroups.add(key);
  }
  function displayCompareItems() {
    const items = visibleCompareItems();
    const mode = compareGroupMode();
    if (mode === 'flat') return items;
    return groupCompareItemsBy(items, mode)
      .filter((group) => !isCompareGroupCollapsed(compareGroupKey(mode, group.name)))
      .reduce((all, group) => all.concat(group.items), []);
  }
  function compareSelectionMatches() {
    const base = text($('compare-base')?.value);
    const current = text($('compare-current')?.value);
    return Boolean(state.comparison && base && current
      && base === text(state.comparison.base_audit_id)
      && current === text(state.comparison.current_audit_id));
  }
  function updateCompareFilterExport() {
    const button = $('compare-filter-export');
    if (!button) return;
    button.disabled = !state.comparison || !state.ready || state.comparing
      || state.exportingCompareCsv || state.exportingFilteredCompareCsv
      || !compareSelectionMatches() || visibleCompareItems().length === 0;
  }
  function compareFilterCount(total, severityMatches, reviewStatusMatches,
    scannerMatches, ruleMatches, shown) {
    return `总数 ${total} / 严重度 ${severityMatches} / 复核状态 ${reviewStatusMatches} / 扫描器 ${scannerMatches} / 规则 ${ruleMatches} / 可见 ${shown}`;
  }
  function compareLocationText(item) {
    const path = text(item?.path).trim();
    const line = text(item?.line).trim();
    if (!path) return '';
    return line ? `${path}:${line}` : path;
  }
  function setCompareCopyStatus(message, failed = false) {
    const status = $('compare-copy-status');
    if (!status) return;
    status.textContent = message;
    status.classList.toggle('error', failed);
    announce(message);
    if (compareCopyTimer) clearTimeout(compareCopyTimer);
    compareCopyTimer = setTimeout(() => {
      if (status.textContent !== message) return;
      status.textContent = '';
      status.classList.remove('error');
    }, 3000);
  }
  async function copyCompareLocation(item, index) {
    const location = compareLocationText(item);
    if (!location) {
      setCompareCopyStatus('当前结果没有可复制的定位。', true);
      setCompareFocus(index);
      return;
    }
    try {
      if (!navigator?.clipboard?.writeText) {
        throw new Error('当前浏览器不支持剪贴板写入。');
      }
      await navigator.clipboard.writeText(location);
      setCompareCopyStatus(`已复制 ${location}`);
    } catch (error) {
      setCompareCopyStatus(`复制失败：${readable(error)}`, true);
    } finally {
      setCompareFocus(index);
    }
  }
  function compareFocusIndexFor(key, current, total) {
    if (total <= 0) return -1;
    const from = current >= 0 && current < total ? current : 0;
    if (key === 'Home') return 0;
    if (key === 'End') return total - 1;
    if (key === 'ArrowDown') return Math.min(total - 1, from + 1);
    if (key === 'ArrowUp') return Math.max(0, from - 1);
    return from;
  }
  function compareListNodes() {
    const list = $('compare-list');
    if (!list || typeof list.querySelectorAll !== 'function') return [];
    return Array.from(list.querySelectorAll('li[data-compare-index]'));
  }
  function setCompareFocus(index, focus = true) {
    const nodes = compareListNodes();
    if (!nodes.length) {
      state.compareFocusIndex = -1;
      return -1;
    }
    const next = index >= 0 && index < nodes.length ? index : 0;
    state.compareFocusIndex = next;
    nodes.forEach((item, itemIndex) => {
      if (itemIndex === next) {
        item.tabIndex = 0;
        item.setAttribute('aria-current', 'true');
        if (focus && typeof item.focus === 'function') item.focus();
      } else {
        item.tabIndex = -1;
        item.removeAttribute('aria-current');
      }
    });
    return next;
  }
  function compareItemGroupKey(mode, item) {
    return compareGroupKey(mode, mode === 'rule' ? compareItemRule(item) : compareItemPath(item));
  }
  function toggleCompareGroup(mode, name) {
    const key = compareGroupKey(mode, name);
    const beforeItems = displayCompareItems();
    const collapsing = !isCompareGroupCollapsed(key);
    const focusedIndex = state.compareFocusIndex;
    const focusedItem = focusedIndex >= 0 ? beforeItems[focusedIndex] : null;
    const groupIndex = beforeItems.findIndex((item) => compareItemGroupKey(mode, item) === key);
    const anchorIndex = focusedItem && compareItemGroupKey(mode, focusedItem) === key
      ? focusedIndex : groupIndex;
    toggleCompareGroupCollapsed(key);
    renderComparison();
    const afterItems = displayCompareItems();
    if (!afterItems.length) return;
    if (!collapsing) {
      const expandedIndex = afterItems.findIndex((item) => compareItemGroupKey(mode, item) === key);
      setCompareFocus(expandedIndex >= 0 ? expandedIndex : 0);
      return;
    }
    let next = -1;
    for (let index = anchorIndex + 1; index < beforeItems.length; index += 1) {
      const item = beforeItems[index];
      if (isCompareGroupCollapsed(compareItemGroupKey(mode, item))) continue;
      next = afterItems.indexOf(item);
      if (next >= 0) break;
    }
    if (next < 0) {
      const lastVisible = beforeItems.slice().reverse()
        .find((item) => !isCompareGroupCollapsed(compareItemGroupKey(mode, item)));
      next = lastVisible ? afterItems.indexOf(lastVisible) : -1;
    }
    if (next >= 0) setCompareFocus(next);
  }
  function handleCompareListKeydown(event) {
    if (!['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(event.key)) return;
    const nodes = compareListNodes();
    if (!nodes.length) return;
    event.preventDefault();
    const fromNode = Number(event.target?.dataset?.compareIndex);
    const current = Number.isInteger(fromNode) && fromNode >= 0
      ? fromNode : state.compareFocusIndex;
    setCompareFocus(compareFocusIndexFor(event.key, current, nodes.length));
  }
  function syncCompareRuleOptions(result) {
    const select = $('compare-rule-filter');
    if (!select) return;
    const rules = compareRuleOptions(result, state.compareGroup);
    if (state.compareRule !== 'all' && !rules.includes(state.compareRule)) {
      state.compareRule = 'all';
    }
    const allOption = node('option', '', '全部规则');
    allOption.value = 'all';
    const ruleOptions = rules.map((rule) => {
      const option = node('option', '', rule);
      option.value = rule;
      return option;
    });
    select.replaceChildren(allOption, ...ruleOptions);
  }
  function syncCompareFilterControls() {
    const input = $('compare-filter');
    const severity = $('compare-severity-filter');
    const reviewStatus = $('compare-review-status-filter');
    const scanner = $('compare-scanner-filter');
    const rule = $('compare-rule-filter');
    const groupMode = $('compare-group-mode');
    const checkbox = $('compare-status-change');
    if (input) input.value = state.compareFilter;
    if (severity) severity.value = state.compareSeverity;
    if (reviewStatus) reviewStatus.value = state.compareReviewStatus;
    if (scanner) scanner.value = state.compareScanner;
    if (rule) rule.value = state.compareRule;
    if (groupMode) groupMode.value = compareGroupMode();
    if (checkbox) checkbox.checked = state.compareStatusChangedOnly;
  }
  function resetCompareFilters(render = true, focusFirst = false) {
    state.compareFilter = '';
    state.compareSeverity = 'all';
    state.compareReviewStatus = 'all';
    state.compareScanner = 'all';
    state.compareRule = 'all';
    state.compareStatusChangedOnly = false;
    syncCompareFilterControls();
    if (render) renderComparison({ focusFirst });
  }
  function compareExportFilename(base, current) {
    const safe = (value) => text(value, '').replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 8) || 'audit';
    return `localguard-compare-${safe(base)}-${safe(current)}.csv`;
  }
  function compareFilteredExportFilename(base, current) {
    return compareExportFilename(base, current).replace(/\.csv$/, '-filtered.csv');
  }

  function moduleItems() {
    const modules = state.audit?.completed_modules;
    if (Array.isArray(modules)) return modules;
    if (modules && typeof modules === 'object') return Object.entries(modules).map(([name, value]) => ({ name, ...(typeof value === 'object' ? value : { status: value }) }));
    return [];
  }

  function renderAudit() {
    const audit = state.audit;
    if (!audit) return;
    const status = String(audit.status || 'queued').toLowerCase();
    const active = isActive();
    const failed = FAILED.has(status);
    const queued = status === 'queued' || status === 'pending';
    const statusText = queued ? '排队中' : failed ? '未完成' : active ? '执行中' : '已完成';
    $('activity-title').textContent = queued ? '任务已进入本地队列' : failed ? '审查未完整完成' : active ? '正在执行确定性审查' : '审查已完成，等待人工决策';
    $('audit-status').textContent = statusText;
    $('audit-status').className = `badge ${failed ? 'warning' : active ? 'cyan' : 'success'}`;
    $('activity-indicator').className = `activity-indicator ${failed ? 'failed' : active ? 'running' : 'complete'}`;
    $('audit-id').textContent = `ID ${text(audit.audit_id)}`;
    $('audit-id').title = text(audit.audit_id);
    $('audit-target').textContent = text(audit.target, text(audit.root, '等待本地目标解析…'));
    const progress = Number.isFinite(audit.progress) ? Math.max(0, Math.min(100, audit.progress)) : 0;
    $('audit-progress').value = progress;
    $('progress-label').textContent = `${Math.round(progress)}%`;
    $('pipeline-queue').className = queued ? 'active' : 'done';
    $('pipeline-scan').className = !queued && active ? 'active' : !active && !failed ? 'done' : '';
    $('pipeline-report').className = !active && !failed ? 'done' : '';
    $('queue-label').textContent = queued ? Number.isFinite(audit.queue_position) && audit.queue_position > 0 ? `队列第 ${audit.queue_position} 位` : '等待资源调度' : failed ? '已保留返回的初步证据' : active ? '扫描器按本地资源调度' : '结果以实际覆盖范围为限';
    const modules = moduleItems();
    $('completed-modules').hidden = !modules.length;
    $('completed-modules').replaceChildren(...modules.map((item) => node('span', 'module-chip', typeof item === 'string' ? item : [text(item.name, text(item.scanner, text(item.module, '模块'))), text(item.status)].filter(Boolean).join(' · '))));
    $('stat-modules').textContent = String(modules.length);
    if (audit.error) alertIn('audit-error', readable(audit.error, '审查执行失败，请检查本地服务日志。'), !active && state.lastArguments ? () => submitAudit(state.lastArguments) : null, '按原配置重新审查');
    else alertIn('audit-error', '');
    renderStats();
    renderCoverage();
    const signature = JSON.stringify([audit.root, audit.issues, audit.status, audit.truncated]);
    if (signature !== state.issueSignature) {
      state.issueSignature = signature;
      renderIssues();
    }
    if (audit.root && audit.root !== state.treeRoot) {
      state.treeRoot = audit.root;
      loadTree();
    }
    updateControls();
  }

  function renderStats() {
    if (!state.audit) return;
    const list = issues();
    const unreviewed = list.filter((issue) => reviewOf(issue) === 'unreviewed').length;
    $('stat-total').textContent = String(list.length);
    $('stat-high').textContent = String(list.filter((issue) => ['high', 'critical'].includes(severity(issue))).length);
    $('stat-unreviewed').textContent = String(unreviewed);
    const baseline = state.audit?.baseline;
    $('stat-total-note').textContent = baseline
      ? `对比上次：新增 ${baseline.added.length} · 消失 ${baseline.resolved.length}`
      : state.audit.truncated ? '返回结果已截断' : isActive() ? '持续接收初步发现' : '当前范围内的工具发现';
    $('stat-review-note').textContent = `${list.length - unreviewed} 项已人工标记`;
  }

  function renderCoverage() {
    const warnings = [...state.environmentWarnings];
    const returned = state.audit?.warnings;
    if (Array.isArray(returned)) returned.forEach((warning) => {
      if (typeof warning === 'string') warnings.push(warning);
      else if (warning && typeof warning === 'object') warnings.push([text(warning.scanner, text(warning.module)), readable(warning, text(warning.status, '存在未覆盖的检查，请查看本地日志。'))].filter(Boolean).join('：'));
    });
    else if (returned) warnings.push(readable(returned));
    if (state.audit?.truncated) warnings.push('服务端已截断结果。当前列表可能不完整，请结合导出报告与本地日志复核。');
    $('coverage-panel').hidden = !warnings.length;
    const explanations = state.audit?.warning_explanations || {};
    $('coverage-warnings').replaceChildren(...[...new Set(warnings)].map((warning) => {
      const li = node('li', 'coverage-item');
      const zh = explanations[warning];
      if (zh && zh !== warning) {
        li.append(node('span', 'coverage-zh', text(zh)));
        const details = node('details', 'coverage-raw');
        details.append(node('summary', '', '查看原文'), node('span', 'mono', text(warning)));
        li.append(details);
      } else {
        li.append(node('span', '', text(warning)));
      }
      return li;
    }));
  }

  function locationsOf(issue) { return Array.isArray(issue.locations) ? issue.locations.filter((location) => location && typeof location === 'object') : []; }
  function firstValidIssueLocation(issue) {
    return locationsOf(issue).find((entry) => {
      const line = Number(text(entry.line).trim());
      return text(entry.path).trim() && Number.isInteger(line) && line > 0;
    });
  }
  function issueCopyLocationText(issue) {
    const location = firstValidIssueLocation(issue);
    if (!location) return '';
    return `${text(location.path).trim()}:${Number(text(location.line).trim())}`;
  }
  let issueCopyTimer = null;
  function setIssueCopyStatus(message, failed = false, visuallyHidden = false) {
    const status = $('issue-copy-status');
    if (!status) return;
    const queueStatus = visuallyHidden ? $('issue-queue-progress-status') : null;
    status.textContent = message;
    status.classList.toggle('error', failed);
    status.classList.toggle('visually-hidden', visuallyHidden);
    if (queueStatus) queueStatus.textContent = message;
    announce(message);
    if (issueCopyTimer) clearTimeout(issueCopyTimer);
    issueCopyTimer = setTimeout(() => {
      if (status.textContent !== message) return;
      status.textContent = '';
      status.classList.remove('error');
      status.classList.remove('visually-hidden');
      if (queueStatus && queueStatus.textContent === message) queueStatus.textContent = '';
    }, 3000);
  }
  async function copyIssueLocation(issue, button) {
    const location = issueCopyLocationText(issue);
    if (!location) {
      setIssueCopyStatus('当前问题没有可复制的有效定位。', true);
      button.focus({ preventScroll: true });
      return;
    }
    try {
      if (!navigator?.clipboard?.writeText) throw new Error('clipboard unavailable');
      await navigator.clipboard.writeText(location);
      setIssueCopyStatus(`已复制 ${location}`);
    } catch {
      setIssueCopyStatus('复制失败，请检查浏览器剪贴板权限。', true);
    } finally {
      button.focus({ preventScroll: true });
    }
  }
  function isStale(location) { const path = resolvePath(state.audit?.root, location.path); return Boolean(location.stale || (path && state.changedFiles.has(path))); }

  function issueIdentity(issue) {
    const entry = issue && typeof issue === 'object' ? issue : {};
    const evidence = Array.isArray(entry.evidence)
      ? entry.evidence.find((item) => item && typeof item === 'object') || {} : {};
    const evidenceRule = typeof evidence.raw_ref === 'string' && !evidence.raw_ref.startsWith('#/')
      ? evidence.raw_ref : '';
    const ruleId = text(entry.rule_id || evidence.rule_id || evidenceRule, 'N/A');
    const scanner = text(entry.scanner || evidence.tool || entry.engine, 'N/A');
    const engine = text(entry.engine, 'N/A');
    return { rule_id: ruleId, scanner, engine };
  }

  function issueSortModeFromValue(value) {
    return ['risk', 'file', 'severity', 'review_status', 'rule'].includes(value) ? value : 'risk';
  }
  function issueSortMode() {
    return issueSortModeFromValue(state.issueSort);
  }
  function sortIssuesByMode(items, mode = issueSortMode()) {
    const modeValue = issueSortModeFromValue(mode);
    if (modeValue === 'risk') return items.slice();
    const reviewOrder = ['unreviewed', 'confirmed', 'false_positive'];
    const lineOf = (issue) => Number(firstValidIssueLocation(issue)?.line) || 0;
    const keyOf = (issue) => {
      if (modeValue === 'file') return [issueGroupPath(issue), lineOf(issue)];
      if (modeValue === 'severity') return [SEVERITY_ORDER.indexOf(severity(issue))];
      if (modeValue === 'review_status') return [reviewOrder.indexOf(reviewOf(issue))];
      return [issueIdentity(issue).rule_id];
    };
    return items.map((issue, index) => ({issue, index, key: keyOf(issue)}))
      .sort((left, right) => {
        const keys = left.key.map((value, position) => {
          const other = right.key[position];
          if (typeof value === 'number' && typeof other === 'number') return value - other;
          return String(value).localeCompare(String(other), 'zh-CN');
        });
        return (keys.find((result) => result !== 0) || 0) || left.index - right.index;
      })
      .map((entry) => entry.issue);
  }
  function issueGroupModeFromValue(value) {
    return value === 'file' || value === 'rule' || value === 'review_status' ? value : 'flat';
  }
  function issueGroupMode() {
    return issueGroupModeFromValue(state.issueGroupMode);
  }
  function issueGroupPath(issue) {
    return text(firstValidIssueLocation(issue)?.path).trim() || '无定位';
  }
  function issueGroupRule(issue) {
    return issueIdentity(issue).rule_id || '无规则';
  }
  function issueReviewStatusGroup(issue) {
    const value = reviewOf(issue);
    return value === 'confirmed' ? '已确认'
      : value === 'false_positive' ? '误报' : '未复核';
  }
  function issueGroupKey(mode, name) {
    return `${mode}:${name}`;
  }
  function isIssueGroupCollapsed(key) {
    return state.issueCollapsedGroups.has(key);
  }
  function toggleIssueGroupCollapsed(key) {
    if (state.issueCollapsedGroups.has(key)) state.issueCollapsedGroups.delete(key);
    else state.issueCollapsedGroups.add(key);
  }
  function issueGroupStateKey(auditId) {
    return `localguard.issueGroupState.v1:${auditId}`;
  }
  function loadIssueGroupState(auditId) {
    if (!auditId || typeof localStorage === 'undefined') return null;
    try {
      const raw = localStorage.getItem(issueGroupStateKey(auditId));
      if (!raw) return null;
      const parsed = JSON.parse(raw);
      if (!parsed || typeof parsed !== 'object') return null;
      return {
        mode: issueGroupModeFromValue(parsed.mode),
        collapsed: new Set(Array.isArray(parsed.collapsed)
          ? parsed.collapsed.filter((key) => typeof key === 'string' && key)
          : [])
      };
    } catch {
      return null;
    }
  }
  function saveIssueGroupState() {
    const auditId = state.audit?.audit_id;
    if (!auditId || typeof localStorage === 'undefined') return;
    try {
      localStorage.setItem(issueGroupStateKey(auditId), JSON.stringify({
        mode: issueGroupMode(),
        collapsed: [...state.issueCollapsedGroups]
      }));
    } catch {
      // localStorage may be disabled; grouping continues in memory only.
    }
  }
  function clearIssueGroupState(auditId) {
    if (!auditId || typeof localStorage === 'undefined') return;
    try { localStorage.removeItem(issueGroupStateKey(auditId)); } catch { /* ignore */ }
  }
  function issueFilterStateKey(auditId) {
    return `localguard.issueFilterState.v1:${auditId}`;
  }
  function loadIssueFilterState(auditId) {
    if (!auditId || typeof localStorage === 'undefined') return null;
    try {
      const raw = localStorage.getItem(issueFilterStateKey(auditId));
      if (!raw) return null;
      const parsed = JSON.parse(raw);
      if (!parsed || typeof parsed !== 'object') return null;
      const value = (key) => typeof parsed[key] === 'string' ? parsed[key] : '';
      return {
        severity: ['all', 'critical', 'high', 'medium', 'low', 'info', 'unknown'].includes(parsed.severity)
          ? parsed.severity : 'all',
        review: value('review') || 'all',
        triage: value('triage') || 'all',
        rule_id: value('rule_id') || 'all',
        scanner: value('scanner') || 'all',
        search: value('search'),
        groupSummary: value('groupSummary'),
        mode: issueGroupModeFromValue(parsed.mode),
        sort: issueSortModeFromValue(parsed.sort),
        unreviewedOnly: parsed.unreviewedOnly === true
      };
    } catch {
      return null;
    }
  }
  function saveIssueFilterState() {
    const auditId = state.audit?.audit_id;
    if (!auditId || typeof localStorage === 'undefined') return;
    try {
      const filters = issueFilters();
      localStorage.setItem(issueFilterStateKey(auditId), JSON.stringify({
        severity: filters.severity, review: filters.review, triage: filters.triage,
        rule_id: filters.rule_id, scanner: filters.scanner,
        search: combinedIssueSearchValue(), groupSummary: state.groupSummaryText,
        mode: issueGroupMode(), sort: issueSortMode(),
        unreviewedOnly: state.unreviewedOnly === true
      }));
    } catch {
      // localStorage may be disabled; filters continue in memory only.
    }
  }
  function clearIssueFilterState(auditId) {
    if (!auditId || typeof localStorage === 'undefined') return;
    try { localStorage.removeItem(issueFilterStateKey(auditId)); } catch { /* ignore */ }
  }
  function setFilterSelectValue(id, value) {
    const control = $(id);
    if (!control) return;
    const tag = String(control.tagName || control.tag || '').toLowerCase();
    const searchable = ['rule-filter', 'scanner-filter', 'triage-filter', 'review-filter'].includes(id);
    const isSearchInput = searchable && (tag === 'input' || Boolean(control.getAttribute?.('list')));
    const isSelect = !isSearchInput;
    if (searchable && !isSelect) {
      control.value = value === 'all' || !value ? '' : searchFilterLabelFor(id, value);
      return;
    }
    const valid = [...(control.options || [])].some((option) => option.value === value);
    control.value = valid ? value : 'all';
  }
  function setUnreviewedOnly(value) {
    state.unreviewedOnly = value === true;
    resetJumpSkipCount();
    const control = $('unreviewed-only');
    if (control) control.checked = state.unreviewedOnly;
  }
  function applyPendingFilterState() {
    const pending = state.pendingFilterState;
    if (!pending) return;
    state.severity = pending.severity;
    setFilterSelectValue('review-filter', pending.review);
    setFilterSelectValue('triage-filter', pending.triage);
    setFilterSelectValue('rule-filter', pending.rule_id);
    setFilterSelectValue('scanner-filter', pending.scanner);
    setFilterSelectValue('issue-sort', pending.sort);
    state.issueSort = pending.sort;
    applyIssueSearchValue(pending.search);
    setIssueGroupSummaryText(pending.groupSummary);
    state.pendingFilterState = null;
  }
  function restoreIssueFilterState(saved) {
    if (!saved) {
      state.pendingFilterState = null;
      state.severity = 'all';
      setFilterSelectValue('review-filter', 'all');
      setFilterSelectValue('triage-filter', 'all');
      setFilterSelectValue('rule-filter', 'all');
      setFilterSelectValue('scanner-filter', 'all');
      setFilterSelectValue('issue-sort', 'risk');
      state.issueSort = 'risk';
      applyIssueSearchValue('');
      setIssueGroupSummaryText('');
      setUnreviewedOnly(false);
      renderSeverityFilterButtons();
      return;
    }
    state.severity = saved.severity;
    setUnreviewedOnly(saved.unreviewedOnly);
    state.pendingFilterState = { ...saved };
    setFilterSelectValue('review-filter', saved.review);
    setFilterSelectValue('triage-filter', saved.triage);
    setFilterSelectValue('rule-filter', saved.rule_id);
    setFilterSelectValue('scanner-filter', saved.scanner);
    setFilterSelectValue('issue-sort', saved.sort);
    state.issueSort = saved.sort;
    applyIssueSearchValue(saved.search);
    setIssueGroupSummaryText(saved.groupSummary);
    renderSeverityFilterButtons();
  }
  function clearIssueFilters() {
    state.severity = 'all';
    setUnreviewedOnly(false);
    renderSeverityFilterButtons();
    ['issue-search', 'review-filter', 'triage-filter', 'rule-filter', 'scanner-filter'].forEach((id) => {
      const control = $(id);
      if (!control) return;
      if (control.tagName === 'SELECT') control.value = 'all';
      else control.value = '';
    });
    setIssueGroupSummaryText('');
    schedulePills();
    renderIssues();
    setIssueGroupSummaryText('');
    saveIssueFilterState();
    announce('筛选条件已清除。');
  }
  function groupIssuesBy(items, mode) {
    const groups = new Map();
    items.forEach((issue) => {
      const name = mode === 'rule' ? issueGroupRule(issue)
        : mode === 'review_status' ? issueReviewStatusGroup(issue)
          : issueGroupPath(issue);
      if (!groups.has(name)) groups.set(name, []);
      groups.get(name).push(issue);
    });
    const statusOrder = ['未复核', '已确认', '误报'];
    return Array.from(groups, ([name, groupItems]) => ({name, items: groupItems}))
      .sort((left, right) => mode === 'review_status'
        ? statusOrder.indexOf(left.name) - statusOrder.indexOf(right.name)
        : left.name.localeCompare(right.name));
  }
  function issueGroupReviewProgress(items) {
    const total = items.length;
    const reviewed = items.filter((issue) => reviewOf(issue) !== 'unreviewed').length;
    return { reviewed, total };
  }
  function issueGroupDecisionCounts(items) {
    const counts = { confirmed: 0, falsePositive: 0 };
    items.forEach((issue) => {
      const review = reviewOf(issue);
      if (review === 'confirmed') counts.confirmed += 1;
      else if (review === 'false_positive') counts.falsePositive += 1;
    });
    return counts;
  }
  function issueGroupSeverityDistribution(items) {
    const counts = {};
    SEVERITY_ORDER.forEach((level) => { counts[level] = 0; });
    items.forEach((issue) => {
      const level = severity(issue);
      if (Object.hasOwn(counts, level)) counts[level] += 1;
    });
    return SEVERITY_ORDER
      .filter((level) => counts[level] > 0)
      .map((level) => `${SEVERITIES[level]} ${counts[level]}`)
      .join(' · ');
  }
  function issueGroupSeverityStats(items) {
    return issueGroupSeverityDistribution(items);
  }
  function issueGroupLabel(name, items) {
    const progress = issueGroupReviewProgress(items);
    const decisions = issueGroupDecisionCounts(items);
    const stats = issueGroupSeverityStats(items);
    return `${name} · ${progress.total} 条${stats ? ` · ${stats}` : ''} · 确认 ${decisions.confirmed} · 误报 ${decisions.falsePositive} · 已复核 ${progress.reviewed}/${progress.total}`;
  }
  function issueGroupCollapsedCount(groups, mode = issueGroupMode()) {
    return groups.filter((group) => isIssueGroupCollapsed(issueGroupKey(mode, group.name))).length;
  }
  function issueGroupSummaryText() {
    if (issueGroupMode() === 'flat') return '';
    const mode = issueGroupMode();
    const groups = groupIssuesBy(visibleIssues(), mode);
    const collapsed = issueGroupCollapsedCount(groups, mode);
    const visible = issueDisplayItems();
    const reviewed = visible.filter((issue) => reviewOf(issue) !== 'unreviewed').length;
    const unreviewed = visible.filter((issue) => reviewOf(issue) === 'unreviewed').length;
    const decisions = issueGroupDecisionCounts(visible);
    const stats = issueGroupSeverityStats(visible);
    return `分组 ${groups.length}${collapsed ? ` · 折叠 ${collapsed}` : ''} · 可见 ${visible.length} · 已复核 ${reviewed} · 未复核 ${unreviewed} · 确认 ${decisions.confirmed} · 误报 ${decisions.falsePositive}${stats ? ` · ${stats}` : ''}`;
  }
  function setIssueGroupSummaryText(value) {
    state.groupSummaryText = text(value, '');
    const summary = $('issue-group-summary');
    const exportTextButton = $('export-group-summary-text');
    if (exportTextButton) exportTextButton.disabled = exportGroupSummaryTextDisabled();
    if (!summary) return;
    summary.textContent = state.groupSummaryText;
    summary.hidden = !state.groupSummaryText;
  }
  function updateIssueGroupSummary() {
    const summary = $('issue-group-summary');
    const exportButton = $('export-group-summary');
    const includeCollapsed = $('include-collapsed-groups');
    if (includeCollapsed) {
      includeCollapsed.checked = state.includeCollapsedGroupsInCsv === true;
      includeCollapsed.disabled = groupSummaryExportModeDisabled();
    }
    if (exportButton) exportButton.disabled = exportGroupSummaryDisabled();
    const collapseStateButton = $('export-group-collapse-state');
    if (collapseStateButton) collapseStateButton.disabled = exportGroupCollapseStateDisabled();
    if (!summary) return;
    setIssueGroupSummaryText(issueGroupSummaryText());
  }
  function issueDisplayItems() {
    const items = visibleIssues();
    const mode = issueGroupMode();
    if (mode === 'flat') return items;
    return groupIssuesBy(items, mode)
      .filter((group) => !isIssueGroupCollapsed(issueGroupKey(mode, group.name)))
      .reduce((all, group) => all.concat(group.items), []);
  }
  function selectedVisibleIssueIds() {
    const visible = new Set(state.visibleIssueIds || []);
    return [...state.selectedIssues].filter((id) => visible.has(id));
  }
  function renderBatchSelectionBar() {
    const bar = $('batch-selection-bar');
    const count = selectedVisibleIssueIds().length;
    if (bar) bar.hidden = count === 0;
    const countLabel = $('batch-selection-count');
    if (countLabel) countLabel.textContent = `已选 ${count} 项`;
    const ready = state.ready && !isActive() && !state.batchReviewing && count > 0;
    ['batch-confirm-selected', 'batch-false-positive-selected', 'clear-issue-selection'].forEach((id) => {
      const button = $(id);
      if (button) button.disabled = !ready;
    });
  }
  function batchSelectedReview(decision) {
    if (!selectedVisibleIssueIds().length) return;
    showBatchConfirm(decision);
  }
  function clearIssueSelection() {
    state.selectedIssues.clear();
    renderIssues();
    announce('已取消选择。');
  }
  function setAllIssueGroupsCollapsedAndSave(collapsed) {
    setAllIssueGroupsCollapsed(collapsed);
    saveIssueGroupState();
    renderIssues();
  }
  function setAllIssueGroupsCollapsed(collapsed) {
    const mode = issueGroupMode();
    if (mode === 'flat') return;
    if (collapsed) {
      groupIssuesBy(visibleIssues(), mode)
        .forEach((group) => state.issueCollapsedGroups.add(issueGroupKey(mode, group.name)));
      return;
    }
    const prefix = `${mode}:`;
    [...state.issueCollapsedGroups].forEach((key) => {
      if (key.startsWith(prefix)) state.issueCollapsedGroups.delete(key);
    });
  }
  function issueGroupShortcutFromEvent(event) {
    if (!event || !event.ctrlKey || !event.shiftKey || event.altKey || event.metaKey) return '';
    if (event.key === 'ArrowLeft' || event.key === 'Left') return 'collapse';
    if (event.key === 'ArrowRight' || event.key === 'Right') return 'expand';
    return '';
  }
  function issuePanelKeyboardTarget() {
    const active = document.activeElement;
    if (!active || typeof active.closest !== 'function' || !active.closest('.findings-panel')) return false;
    const tag = String(active.tagName || '').toLowerCase();
    return !['input', 'textarea', 'select'].includes(tag) && !active.isContentEditable;
  }
  function handleIssueGroupShortcut(event) {
    const action = issueGroupShortcutFromEvent(event);
    if (!action || !issuePanelKeyboardTarget() || issueGroupMode() === 'flat') return false;
    event.preventDefault();
    setAllIssueGroupsCollapsed(action === 'collapse');
    renderIssues({ skipPersist: true });
    announce(action === 'collapse' ? '已折叠全部分组。' : '已展开全部分组。');
    return true;
  }
  function groupSummaryShortcutFromEvent(event) {
    if (!event || !event.ctrlKey || !event.shiftKey || event.altKey || event.metaKey) return false;
    return String(event.key || '').toLowerCase() === 's';
  }
  function handleIssueGroupSummaryShortcut(event) {
    if (!groupSummaryShortcutFromEvent(event) || !issuePanelKeyboardTarget()) return false;
    if (exportGroupSummaryTextDisabled()) return false;
    event.preventDefault();
    const button = $('export-group-summary-text');
    downloadGroupSummaryTextCsv(button || undefined);
    return true;
  }
  function queueProgressShortcutFromEvent(event) {
    if (!event || !event.ctrlKey || !event.shiftKey || event.altKey || event.metaKey) return false;
    return String(event.key || '').toLowerCase() === 'q';
  }
  function handleIssueQueueProgressShortcut(event) {
    if (!queueProgressShortcutFromEvent(event) || !issuePanelKeyboardTarget()) return false;
    if (exportQueueProgressDisabled()) return false;
    event.preventDefault();
    const button = $('export-queue-progress');
    downloadQueueProgressCsv(button || undefined);
    return true;
  }
  function jumpNextUnreviewedShortcutFromEvent(event) {
    if (!event || !event.ctrlKey || !event.shiftKey || event.altKey || event.metaKey) return false;
    return String(event.key || '').toLowerCase() === 'n';
  }
  function handleJumpNextUnreviewedShortcut(event) {
    if (!jumpNextUnreviewedShortcutFromEvent(event) || !issuePanelKeyboardTarget()) return false;
    if (jumpNextUnreviewedDisabled()) return false;
    event.preventDefault();
    return jumpToNextUnreviewed();
  }
  function issueCollapsedGroupBadgeState(groups = [], mode = issueGroupMode()) {
    const total = groups.length;
    const collapsed = mode === 'flat' ? 0
      : groups.filter((group) => isIssueGroupCollapsed(issueGroupKey(mode, group.name))).length;
    return {
      total, collapsed, hidden: mode === 'flat' || total === 0,
      label: `折叠 ${collapsed}/${total} 组`,
      action: total > 0 && collapsed === total ? 'expand' : 'collapse'
    };
  }
  function updateIssueGroupBulkButtons(groups = []) {
    const mode = issueGroupMode();
    const active = mode !== 'flat';
    const collapse = $('issue-collapse-all');
    const expand = $('issue-expand-all');
    if (collapse) collapse.disabled = !active;
    if (expand) expand.disabled = !active;
    const badge = $('issue-collapsed-badge');
    if (badge) {
      const state = issueCollapsedGroupBadgeState(groups, mode);
      badge.hidden = state.hidden;
      badge.textContent = state.label;
      if (badge.dataset) badge.dataset.action = state.action;
      if (badge.setAttribute) badge.setAttribute('aria-label', state.action === 'expand' ? '展开全部组' : '折叠全部组');
    }
  }

  function ruleNameOf(issue) {
    return text(issue?.rule_name || issue?.rule_title || issue?.rule?.name || issue?.rule?.title, '');
  }
  function findingsFilterOptions(list) {
    const rules = new Set();
    const ruleLabels = {};
    const scanners = new Set();
    const scannerLabels = {};
    (Array.isArray(list) ? list : []).filter((issue) => issue && typeof issue === 'object').forEach((issue) => {
      const identity = issueIdentity(issue);
      const ruleId = identity.rule_id;
      rules.add(ruleId);
      const ruleName = ruleNameOf(issue);
      if (ruleName && !ruleLabels[ruleId]) ruleLabels[ruleId] = ruleName;
      scanners.add(identity.scanner);
      scanners.add(identity.engine);
      const scannerName = text(issue?.scanner_name || issue?.engine_name || issue?.scanner?.name || issue?.engine?.name, '');
      const engineName = identity.scanner !== identity.engine && identity.engine !== 'N/A' ? identity.engine : '';
      const label = scannerName || engineName;
      if (label && !scannerLabels[identity.scanner]) scannerLabels[identity.scanner] = label;
    });
    return {
      rule_ids: [...rules].sort((a, b) => a.localeCompare(b, 'zh-CN')),
      rule_labels: ruleLabels,
      scanners: [...scanners].sort((a, b) => a.localeCompare(b, 'zh-CN')),
      scanner_labels: scannerLabels,
    };
  }
  function searchFilterLabels(controlId) {
    if (controlId === 'scanner-filter') return state.scannerFilterLabels;
    if (controlId === 'triage-filter') return state.triageFilterLabels;
    if (controlId === 'review-filter') return state.reviewFilterLabels;
    return state.ruleFilterLabels;
  }
  function searchFilterLabelFor(controlId, value) {
    const id = text(value, '');
    const name = searchFilterLabels(controlId)?.get(id);
    return name ? `${id} · ${name}` : id;
  }
  function searchFilterValueFromInput(controlId, value) {
    const raw = text(value, '').trim();
    if (!raw || raw === 'all') return 'all';
    const labels = searchFilterLabels(controlId);
    if (labels) {
      for (const [id] of labels) {
        if (raw === id || raw === searchFilterLabelFor(controlId, id)) return id;
      }
    }
    return raw.split(' · ')[0].trim() || 'all';
  }
  function renderSearchFilterOptions(controlId, query = '') {
    const list = $(`${controlId}-options`);
    if (!list) return;
    const needle = text(query, '').trim().toLocaleLowerCase();
    [...(list.options || [])].forEach((option) => {
      option.hidden = !text(option.value, '').toLocaleLowerCase().includes(needle);
    });
  }
  function ruleFilterLabelFor(value) { return searchFilterLabelFor('rule-filter', value); }
  function ruleFilterValueFromInput(value) { return searchFilterValueFromInput('rule-filter', value); }
  function renderRuleFilterOptions(query = '') { renderSearchFilterOptions('rule-filter', query); }
  function scannerFilterLabelFor(value) { return searchFilterLabelFor('scanner-filter', value); }
  function scannerFilterValueFromInput(value) { return searchFilterValueFromInput('scanner-filter', value); }
  function renderScannerFilterOptions(query = '') { renderSearchFilterOptions('scanner-filter', query); }
  function triageFilterLabelFor(value) { return searchFilterLabelFor('triage-filter', value); }
  function triageFilterValueFromInput(value) { return searchFilterValueFromInput('triage-filter', value); }
  function renderTriageFilterOptions(query = '') { renderSearchFilterOptions('triage-filter', query); }
  function reviewFilterLabelFor(value) { return searchFilterLabelFor('review-filter', value); }
  function reviewFilterValueFromInput(value) { return searchFilterValueFromInput('review-filter', value); }
  function renderReviewFilterOptions(query = '') { renderSearchFilterOptions('review-filter', query); }

  function filteredFindings(list, filters = {}) {
    const search = text(filters.search).trim().toLocaleLowerCase();
    const titleSearch = text(filters.title_search).trim().toLocaleLowerCase();
    return (Array.isArray(list) ? list : []).filter((issue) => {
      if (!issue || typeof issue !== 'object') return false;
      const identity = issueIdentity(issue);
      const searchable = [issue.title, issue.id, issue.cwe, issue.category, identity.rule_id,
        ...locationsOf(issue).map((location) => location.path)].join(' ').toLocaleLowerCase();
      const titleSearchable = [issue.title, identity.rule_id].join(' ').toLocaleLowerCase();
      return (filters.severity === undefined || filters.severity === 'all' || severity(issue) === filters.severity)
        && (filters.review === undefined || filters.review === 'all' || reviewOf(issue) === filters.review)
        && (filters.triage === undefined || filters.triage === 'all'
            || (typeof window !== 'undefined' && window.TriageStatus
                && window.TriageStatus.filterKeyOf(issue.triage) === filters.triage))
        && (filters.rule_id === undefined || filters.rule_id === 'all' || identity.rule_id === filters.rule_id)
        && (filters.scanner === undefined || filters.scanner === 'all'
            || identity.scanner === filters.scanner || identity.engine === filters.scanner)
        && (!search || searchable.includes(search))
        && (!titleSearch || titleSearchable.includes(titleSearch));
    });
  }

  function encodeIssueSearch(pathQuery, titleQuery) {
    return JSON.stringify({ path: text(pathQuery, ''), title: text(titleQuery, '') });
  }
  function decodeIssueSearch(value) {
    const raw = text(value, '');
    if (!raw) return { path: '', title: '' };
    if (raw.startsWith('{')) {
      try {
        const parsed = JSON.parse(raw);
        return { path: text(parsed?.path, ''), title: text(parsed?.title, '') };
      } catch { /* fall through to legacy plain query */ }
    }
    return { path: raw, title: '' };
  }
  function cleanSearchInput(value) {
    const cleaned = text(value, '');
    return cleaned === 'all' ? '' : cleaned;
  }
  function combinedIssueSearchValue() {
    return encodeIssueSearch(cleanSearchInput($('issue-search')?.value), cleanSearchInput($('issue-title-search')?.value));
  }
  function applyIssueSearchValue(value) {
    const queries = decodeIssueSearch(value);
    const pathInput = $('issue-search');
    if (pathInput) pathInput.value = queries.path;
    const titleInput = $('issue-title-search');
    if (titleInput) titleInput.value = queries.title;
  }
  function issueFilters() {
    return {
      severity: state.severity,
      review: searchFilterValueFromInput('review-filter', $('review-filter')?.value),
      triage: searchFilterValueFromInput('triage-filter', $('triage-filter')?.value),
      rule_id: ruleFilterValueFromInput($('rule-filter')?.value),
      scanner: searchFilterValueFromInput('scanner-filter', $('scanner-filter')?.value),
      search: cleanSearchInput($('issue-search')?.value),
      title_search: cleanSearchInput($('issue-title-search')?.value),
    };
  }
  function severityFilterCountIssues() {
    const filters = { ...issueFilters(), severity: 'all' };
    const items = filteredFindings(issues(), filters);
    const mode = issueGroupMode();
    if (mode === 'flat') return items;
    return items.filter((issue) => {
      const name = mode === 'rule' ? issueGroupRule(issue)
        : mode === 'review_status' ? issueReviewStatusGroup(issue)
          : issueGroupPath(issue);
      return !isIssueGroupCollapsed(issueGroupKey(mode, name));
    });
  }
  function issueSeverityFilterCounts() {
    const counts = {};
    SEVERITY_ORDER.forEach((level) => { counts[level] = 0; });
    severityFilterCountIssues().forEach((issue) => {
      const level = severity(issue);
      if (Object.hasOwn(counts, level)) counts[level] += 1;
    });
    return counts;
  }
  function renderSeverityFilterButtons() {
    const filterGroup = $('severity-filters');
    const buttons = typeof filterGroup?.querySelectorAll === 'function'
      ? filterGroup.querySelectorAll('button[data-severity]') : [];
    buttons.forEach((button) => {
      button.setAttribute('aria-pressed', String(button.dataset.severity === state.severity));
    });
  }
  function renderSeverityFilterCounts() {
    const counts = issueSeverityFilterCounts();
    SEVERITY_ORDER.forEach((level) => {
      const badge = $(`severity-count-${level}`);
      if (badge) badge.textContent = String(counts[level]);
    });
    renderSeverityFilterButtons();
  }
  function reviewProgressIssues() {
    return filteredFindings(issues(), issueFilters());
  }
  function issueReviewProgressItems() {
    const filtered = reviewProgressIssues();
    const mode = issueGroupMode();
    if (mode === 'flat') return filtered;
    return filtered.filter((issue) => {
      const name = mode === 'rule' ? issueGroupRule(issue)
        : mode === 'review_status' ? issueReviewStatusGroup(issue)
          : issueGroupPath(issue);
      return !isIssueGroupCollapsed(issueGroupKey(mode, name));
    });
  }
  function issueReviewProgress() {
    const all = issueReviewProgressItems();
    const reviewed = all.filter((issue) => reviewOf(issue) !== 'unreviewed').length;
    const total = all.length;
    return { reviewed, total, percent: total ? Math.round(reviewed * 100 / total) : 0 };
  }
  function issueQueueProgress() {
    const all = issueReviewProgressItems();
    const decisions = issueGroupDecisionCounts(all);
    const unreviewed = all.filter((issue) => reviewOf(issue) === 'unreviewed').length;
    const total = all.length;
    const reviewed = total - unreviewed;
    return {
      unreviewed, total, reviewed,
      confirmed: decisions.confirmed, falsePositive: decisions.falsePositive,
      percent: total ? Math.round(reviewed * 100 / total) : 0
    };
  }
  let lastIssueQueueProgressAnnouncement = '';
  let jumpSkipCount = 0;
  function resetJumpSkipCount() { jumpSkipCount = 0; }
  function renderIssueQueueProgress() {
    if (typeof document === 'undefined') return;
    const progress = issueQueueProgress();
    const valueText = `待复核 ${progress.unreviewed} / 总数 ${progress.total}，已确认 ${progress.confirmed}，误报 ${progress.falsePositive}`
      + (state.unreviewedOnly ? '，仅看待复核' : '');
    const label = $('issue-queue-progress-label');
    if (label) label.textContent = valueText;
    const bar = $('issue-queue-progress');
    if (bar) {
      bar.value = progress.percent;
      if (bar.setAttribute) {
        bar.setAttribute('role', 'progressbar');
        bar.setAttribute('aria-valuemin', '0');
        bar.setAttribute('aria-valuemax', '100');
        bar.setAttribute('aria-valuenow', String(progress.percent));
        bar.setAttribute('aria-valuetext', valueText);
      }
    }
    const percent = $('issue-queue-progress-percent');
    if (percent) percent.textContent = `${progress.percent}%`;
    const status = $('issue-queue-progress-status');
    if (status) {
      const signature = `${state.audit?.audit_id || ''}|${progress.percent}|${state.unreviewedOnly ? '1' : '0'}`;
      if (signature !== lastIssueQueueProgressAnnouncement) {
        status.textContent = `复核队列进度：待复核 ${progress.unreviewed} / 总数 ${progress.total}，已确认 ${progress.confirmed}，误报 ${progress.falsePositive}`
          + (state.unreviewedOnly ? '，仅看待复核' : '');
        lastIssueQueueProgressAnnouncement = signature;
      }
    }
    renderJumpNextUnreviewedButton();
  }
  function nextUnreviewedVisibleIssue() {
    const candidates = visibleIssues().filter((issue) => reviewOf(issue) === 'unreviewed');
    if (!candidates.length) return null;
    const currentIndex = candidates.findIndex((issue) => text(issue.id) === state.selectedIssue);
    return candidates[(currentIndex + 1) % candidates.length];
  }
  function jumpNextUnreviewedDisabled() {
    return !state.ready || !state.audit?.audit_id || isActive()
      || !issues().length || !nextUnreviewedVisibleIssue();
  }
  function renderJumpNextUnreviewedButton() {
    if (typeof document === 'undefined') return;
    const button = $('jump-next-unreviewed');
    if (!button) return;
    const hasUnreviewed = Boolean(nextUnreviewedVisibleIssue());
    button.disabled = jumpNextUnreviewedDisabled();
    button.textContent = hasUnreviewed ? '下一待复核' : '无待复核';
  }
  function focusIssueByKey(focusKey) {
    const list = $('issues-list');
    if (!list?.querySelectorAll) return false;
    const target = [...list.querySelectorAll('[data-focus-key]')]
      .find((item) => item.dataset.focusKey === focusKey);
    if (!target) return false;
    if (target.scrollIntoView) target.scrollIntoView({ block: 'center', inline: 'nearest', behavior: 'auto' });
    if (target.focus) target.focus({ preventScroll: true });
    return true;
  }
  function ensureIssueGroupExpanded(issue) {
    const mode = issueGroupMode();
    if (mode === 'flat') return false;
    const group = groupIssuesBy([issue], mode)[0];
    if (!group) return false;
    return state.issueCollapsedGroups.delete(issueGroupKey(mode, group.name));
  }
  function jumpToNextUnreviewed() {
    if (jumpNextUnreviewedDisabled()) return false;
    const issue = nextUnreviewedVisibleIssue();
    if (!issue) return false;
    const id = text(issue.id);
    const hadPreviousSelection = Boolean(state.selectedIssue)
      && visibleIssues().some((item) => text(item.id) === state.selectedIssue);
    ensureIssueGroupExpanded(issue);
    state.selectedIssue = id;
    renderIssues();
    const focusKey = `select:${id}`;
    if (!focusIssueByKey(focusKey)) {
      const index = visibleIssues().findIndex((item) => text(item.id) === id);
      if (index < 0 || state.issueRenderLimit >= index + 1) return false;
      state.issueRenderLimit = index + 1;
      renderIssues();
      if (!focusIssueByKey(focusKey)) return false;
    }
    const location = issueCopyLocationText(issue);
    const details = `· ${reviewStatusLabel(reviewOf(issue))} · ${SEVERITIES[severity(issue)]}`;
    jumpSkipCount = hadPreviousSelection ? jumpSkipCount + 1 : 0;
    const skipped = jumpSkipCount > 0 ? ` · 已跳过 ${jumpSkipCount} 条` : '';
    setIssueCopyStatus(`已跳到：${text(issue.title, id)}${location ? `（${location}）${details}` : ` ${details}`}${skipped}`, false, true);
    return true;
  }
  function queueProgressCsvFilename(auditId) {
    return `localguard-${safeCsvToken(auditId, 'audit')}-queue-progress.csv`;
  }
  function queueProgressCsvRows(progress = issueQueueProgress()) {
    return [
      ['unreviewed', 'total', 'reviewed', 'confirmed', 'false_positive', 'percent'],
      [progress.unreviewed, progress.total, progress.reviewed, progress.confirmed,
        progress.falsePositive, progress.percent]
    ];
  }
  function queueProgressCsv() {
    return '\ufeff' + queueProgressCsvRows().map(csvLine).join('');
  }
  function exportQueueProgressDisabled() {
    return !state.ready || !state.audit?.audit_id || isActive() || !issues().length;
  }
  function downloadQueueProgressCsv(button) {
    if (exportQueueProgressDisabled()) return;
    const blob = new Blob([queueProgressCsv()], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const anchor = node('a');
    anchor.href = url;
    anchor.download = queueProgressCsvFilename(state.audit.audit_id);
    document.body.append(anchor);
    anchor.click();
    anchor.remove();
    setTimeout(() => URL.revokeObjectURL(url), 60000);
    announce('复核队列进度 CSV 已交给浏览器下载。');
    if (button?.focus) button.focus({ preventScroll: true });
  }
  function issueSeverityReviewProgress() {
    const all = issueReviewProgressItems();
    return SEVERITY_ORDER.map((level) => {
      const items = all.filter((issue) => severity(issue) === level);
      const reviewed = items.filter((issue) => reviewOf(issue) !== 'unreviewed').length;
      const total = items.length;
      return {
        severity: level, label: SEVERITIES[level], reviewed, total,
        percent: total ? Math.round(reviewed * 100 / total) : 0
      };
    });
  }
  function renderSeverityReviewProgress() {
    const root = $('severity-review-progress');
    if (!root) return;
    root.replaceChildren(...issueSeverityReviewProgress().map((item) => {
      const row = node('div', 'severity-review-progress-row');
      const label = node('span', 'severity-review-progress-label', `${item.label} ${item.reviewed}/${item.total}`);
      const bar = node('progress', 'severity-review-progress-bar');
      bar.max = 100;
      bar.value = item.percent;
      if (bar.setAttribute) {
        bar.setAttribute('role', 'progressbar');
        bar.setAttribute('aria-label', `${item.label}复核进度`);
        bar.setAttribute('aria-valuemin', '0');
        bar.setAttribute('aria-valuemax', '100');
        bar.setAttribute('aria-valuenow', String(item.percent));
        bar.setAttribute('aria-valuetext', `${item.label} 已复核 ${item.reviewed} / 总数 ${item.total}，${item.percent}%`);
      }
      const percent = node('span', 'severity-review-progress-percent', `${item.percent}%`);
      row.append(label, bar, percent);
      return row;
    }));
  }
  function severityProgressCsvFilename(auditId) {
    return `localguard-${safeCsvToken(auditId, 'audit')}-severity-progress.csv`;
  }
  function severityProgressCsvRows(rows = issueSeverityReviewProgress()) {
    const csvRows = [['severity', 'label', 'reviewed', 'total', 'percent']];
    rows.forEach((item) => csvRows.push([
      item.severity, item.label, item.reviewed, item.total, item.percent
    ]));
    return csvRows;
  }
  function severityProgressCsv() {
    return '\ufeff' + severityProgressCsvRows().map(csvLine).join('');
  }
  function exportSeverityProgressDisabled() {
    return !state.ready || !state.audit?.audit_id || isActive() || !issues().length;
  }
  function downloadSeverityProgressCsv(button) {
    if (exportSeverityProgressDisabled()) return;
    const blob = new Blob([severityProgressCsv()], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const anchor = node('a');
    anchor.href = url;
    anchor.download = severityProgressCsvFilename(state.audit.audit_id);
    document.body.append(anchor);
    anchor.click();
    anchor.remove();
    setTimeout(() => URL.revokeObjectURL(url), 60000);
    announce('严重度复核进度 CSV 已交给浏览器下载。');
    if (button?.focus) button.focus({ preventScroll: true });
  }
  function severityDistributionCsvFilename(auditId) {
    return `localguard-${safeCsvToken(auditId, 'audit')}-severity-distribution.csv`;
  }
  function severityDistributionCsvRows(items = visibleIssues()) {
    const buckets = {};
    SEVERITY_ORDER.forEach((level) => { buckets[level] = { count: 0, reviewed: 0 }; });
    items.forEach((issue) => {
      const bucket = buckets[severity(issue)];
      if (!bucket) return;
      bucket.count += 1;
      if (reviewOf(issue) !== 'unreviewed') bucket.reviewed += 1;
    });
    const rows = [['severity', 'label', 'count', 'reviewed', 'unreviewed', 'percent']];
    SEVERITY_ORDER.forEach((level) => {
      const bucket = buckets[level];
      rows.push([
        level, SEVERITIES[level], bucket.count, bucket.reviewed,
        bucket.count - bucket.reviewed,
        bucket.count ? Math.round(bucket.reviewed / bucket.count * 100) : 0
      ]);
    });
    return rows;
  }
  function severityDistributionCsv() {
    return '\ufeff' + severityDistributionCsvRows().map(csvLine).join('');
  }
  function downloadSeverityDistributionCsv(button) {
    if (exportSeverityProgressDisabled()) return;
    const blob = new Blob([severityDistributionCsv()], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const anchor = node('a');
    anchor.href = url;
    anchor.download = severityDistributionCsvFilename(state.audit.audit_id);
    document.body.append(anchor);
    anchor.click();
    anchor.remove();
    setTimeout(() => URL.revokeObjectURL(url), 60000);
    announce('严重度分布 CSV 已交给浏览器下载。');
    if (button?.focus) button.focus({ preventScroll: true });
  }
  function reviewNotesCsvFilename(auditId) {
    return `localguard-${safeCsvToken(auditId, 'audit')}-review-notes.csv`;
  }
  function reviewNotesCsvRows(items = visibleIssues()) {
    const rows = [['issue_id', 'rule_id', 'path', 'line', 'severity', 'review_status', 'note']];
    items.forEach((issue) => {
      const identity = issueIdentity(issue);
      const location = firstValidIssueLocation(issue) || {};
      rows.push([
        issue.id, identity.rule_id, location.path, location.line,
        severity(issue), reviewOf(issue), reviewNoteOf(issue)
      ]);
    });
    return rows;
  }
  function reviewNotesCsv() {
    return '\ufeff' + reviewNotesCsvRows().map(csvLine).join('');
  }
  function exportReviewNotesDisabled() {
    return !state.ready || !state.audit?.audit_id || isActive() || !issues().length;
  }
  function downloadReviewNotesCsv(button) {
    if (exportReviewNotesDisabled()) return;
    const blob = new Blob([reviewNotesCsv()], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const anchor = node('a');
    anchor.href = url;
    anchor.download = reviewNotesCsvFilename(state.audit.audit_id);
    document.body.append(anchor);
    anchor.click();
    anchor.remove();
    setTimeout(() => URL.revokeObjectURL(url), 60000);
    announce('复核备注 CSV 已交给浏览器下载。');
    if (button?.focus) button.focus({ preventScroll: true });
  }
  function visibleIssues() {
    const filtered = sortIssuesByMode(reviewProgressIssues());
    return state.unreviewedOnly
      ? filtered.filter((issue) => reviewOf(issue) === 'unreviewed')
      : filtered;
  }
  function visibleIssueLocations() {
    return issueDisplayItems().map(issueCopyLocationText).filter(Boolean);
  }
  function updateIssueBulkCopyButton(count = issueDisplayItems().length) {
    const button = $('issue-bulk-copy');
    if (button) button.disabled = count === 0;
  }
  async function copyVisibleIssueLocations(button) {
    const locations = visibleIssueLocations();
    if (!locations.length) {
      setIssueCopyStatus('当前没有可复制的有效定位。', true);
      button.focus({ preventScroll: true });
      return;
    }
    try {
      if (!navigator?.clipboard?.writeText) throw new Error('clipboard unavailable');
      await navigator.clipboard.writeText(locations.join('\n'));
      setIssueCopyStatus(`已复制 ${locations.length} 条定位`);
    } catch {
      setIssueCopyStatus('复制失败，请检查浏览器剪贴板权限。', true);
    } finally {
      button.focus({ preventScroll: true });
    }
  }

  function fillFilterSelect(id, values, allLabel) {
    const control = $(id);
    if (!control) return;
    const tag = String(control.tagName || control.tag || '').toLowerCase();
    const searchable = ['rule-filter', 'scanner-filter', 'triage-filter', 'review-filter'].includes(id);
    const isSearchInput = searchable && (tag === 'input' || Boolean(control.getAttribute?.('list')));
    const isSelect = !isSearchInput;
    const current = isSelect ? (control.value || 'all') : searchFilterValueFromInput(id, control.value);
    if (!isSelect) {
      const list = $(control.getAttribute?.('list'));
      if (!list) return;
      const options = values.map((value) => {
        const label = searchFilterLabelFor(id, value);
        const option = node('option', '', label);
        option.value = label;
        option.dataset.filterValue = value;
        if (option.setAttribute) option.setAttribute('data-filter-value', value);
        return option;
      });
      list.replaceChildren(...options);
      control.value = values.includes(current) ? searchFilterLabelFor(id, current) : '';
      renderSearchFilterOptions(id, control.value);
      return;
    }
    const options = [node('option', '', allLabel)];
    options[0].value = 'all';
    values.forEach((value) => {
      const option = node('option', '', value);
      option.value = value;
      options.push(option);
    });
    control.replaceChildren(...options);
    control.value = values.includes(current) ? current : 'all';
  }

  function populateFindingFilters(all) {
    const options = findingsFilterOptions(all);
    state.ruleFilterLabels = new Map(Object.entries(options.rule_labels || {}));
    state.scannerFilterLabels = new Map(Object.entries(options.scanner_labels || {}));
    fillFilterSelect('rule-filter', options.rule_ids, '全部规则');
    fillFilterSelect('scanner-filter', options.scanners, '全部扫描器/引擎');
    fillFilterSelect('triage-filter', TRIAGE_FILTER_VALUES, '全部分诊');
    fillFilterSelect('review-filter', REVIEW_FILTER_VALUES, '全部复核状态');
    applyPendingFilterState();
  }

  function issuePositionLabels(items) {
    const labels = new Map();
    items.forEach((issue, index) => {
      labels.set(issue.id, `#${index + 1} of ${items.length}`);
    });
    return labels;
  }
  function issueGroupPositionLabels(groups) {
    const labels = new Map();
    groups.forEach((group) => {
      group.items.forEach((issue, index) => {
        labels.set(issue.id, `#${index + 1} of ${group.items.length}`);
      });
    });
    return labels;
  }
  function issuePageSignature(items) {
    return items.map((issue) => issue.id).join('|');
  }
  function issueLoadMoreDisabled(visibleCount = visibleIssues().length) {
    return state.issueRenderLimit >= visibleCount;
  }
  function issuePaginationState(total = visibleIssues().length) {
    const totalPages = Math.max(1, Math.ceil(total / ISSUE_PAGE_SIZE));
    const currentPage = Math.min(
      Math.max(1, Math.ceil(state.issueRenderLimit / ISSUE_PAGE_SIZE)),
      totalPages
    );
    return {
      total, totalPages, currentPage, hasPagination: total > ISSUE_PAGE_SIZE,
      prevDisabled: currentPage <= 1, nextDisabled: currentPage >= totalPages
    };
  }
  function renderIssuePaginationNav(total) {
    const nav = $('issue-pagination-nav');
    const page = issuePaginationState(total);
    if (nav) nav.hidden = !page.hasPagination;
    const label = $('issue-page-label');
    if (label) label.textContent = `第 ${page.currentPage} / ${page.totalPages} 页 · 每页 ${ISSUE_PAGE_SIZE} 条`;
    const prev = $('issue-page-prev');
    if (prev) prev.disabled = page.prevDisabled;
    const next = $('issue-page-next');
    if (next) next.disabled = page.nextDisabled;
  }
  function goToIssuePage(direction, total = visibleIssues().length) {
    const page = issuePaginationState(total);
    if (!page.hasPagination) return false;
    if (direction === 'prev') {
      if (page.prevDisabled) return false;
      state.issueRenderLimit = (page.currentPage - 1) * ISSUE_PAGE_SIZE;
    } else if (direction === 'next') {
      if (page.nextDisabled) return false;
      state.issueRenderLimit = Math.min(total, (page.currentPage + 1) * ISSUE_PAGE_SIZE);
    } else return false;
    renderIssues();
    return true;
  }
  function loadMoreIssues() {
    if (issueLoadMoreDisabled()) return;
    state.issueRenderLimit += ISSUE_PAGE_SIZE;
    renderIssues();
  }
  function renderIssues(options = {}) {
    const list = $('issues-list');
    const scrollTop = list.scrollTop;
    const focus = document.activeElement;
    const focusKey = focus?.dataset?.focusKey;
    const all = issues();
    populateFindingFilters(all);
    const filtered = visibleIssues();
    const items = issueDisplayItems();
    const signature = issuePageSignature(filtered);
    if (signature !== state.issuePageSignature) {
      state.issueRenderLimit = ISSUE_PAGE_SIZE;
      state.issuePageSignature = signature;
      resetJumpSkipCount();
    }
    const pageItems = filtered.slice(0, state.issueRenderLimit);
    const pageIds = new Set(pageItems.map((issue) => issue.id));
    const groupMode = issueGroupMode();
    const groups = groupMode === 'flat' ? [] : groupIssuesBy(filtered, groupMode);
    const positionLabels = groupMode === 'flat'
      ? issuePositionLabels(filtered)
      : issueGroupPositionLabels(groups);
    const knownIds = new Set(all.map((issue) => issue.id));
    [...state.selectedIssues].forEach((id) => { if (!knownIds.has(id)) state.selectedIssues.delete(id); });
    state.visibleIssueIds = items.map((issue) => issue.id);
    const selectAll = $('select-all-issues');
    if (selectAll) {
      const selectedVisible = state.visibleIssueIds.filter((id) => state.selectedIssues.has(id)).length;
      selectAll.checked = state.visibleIssueIds.length > 0 && selectedVisible === state.visibleIssueIds.length;
      selectAll.indeterminate = selectedVisible > 0 && selectedVisible < state.visibleIssueIds.length;
    }
    $('issue-count').textContent = String(all.length);
    $('filtered-count').textContent = String(items.length);
    const loadMoreButton = $('load-more-issues');
    if (loadMoreButton) {
      const noMore = issueLoadMoreDisabled(filtered.length);
      loadMoreButton.disabled = noMore;
      loadMoreButton.textContent = noMore ? '已全部加载' : '加载更多';
    }
    renderIssuePaginationNav(filtered.length);
    const reviewProgress = issueReviewProgress();
    $('issue-review-progress-label').textContent = `已复核 ${reviewProgress.reviewed} / 总数 ${reviewProgress.total}`;
    const progressBar = $('issue-review-progress');
    if (progressBar) {
      progressBar.value = reviewProgress.percent;
      progressBar.setAttribute('aria-valuenow', String(reviewProgress.percent));
      progressBar.setAttribute('aria-valuetext', `${reviewProgress.percent}%`);
    }
    $('issue-review-progress-percent').textContent = `${reviewProgress.percent}%`;
    renderSeverityReviewProgress();
    renderIssueQueueProgress();
    $('selected-count').textContent = String(selectedVisibleIssueIds().length);
    renderBatchSelectionBar();
    updateIssueBulkCopyButton(items.length);
    const exportQueueButton = $('export-queue-list');
    if (exportQueueButton) exportQueueButton.disabled = exportQueueListDisabled();
    const exportQueueProgressButton = $('export-queue-progress');
    if (exportQueueProgressButton) exportQueueProgressButton.disabled = exportQueueProgressDisabled();
    const exportSeverityProgressButton = $('export-severity-progress');
    if (exportSeverityProgressButton) exportSeverityProgressButton.disabled = exportSeverityProgressDisabled();
    const exportDistributionButton = $('export-severity-distribution');
    if (exportDistributionButton) exportDistributionButton.disabled = exportSeverityProgressDisabled();
    const exportReviewNotesButton = $('export-review-notes');
    if (exportReviewNotesButton) exportReviewNotesButton.disabled = exportReviewNotesDisabled();
    updateIssueGroupBulkButtons(groups);
    const unreviewedOnly = $('unreviewed-only');
    if (unreviewedOnly) unreviewedOnly.checked = state.unreviewedOnly;
    const sortSelect = $('issue-sort');
    if (sortSelect) sortSelect.value = issueSortMode();
    updateIssueGroupSummary();
    // renderIssues is synchronous: no asynchronous gap exists between the filter/sort
    // state reads and this count refresh, so async audit responses cannot interleave here.
    renderSeverityFilterCounts();
    if (!options.skipPersist) {
      saveIssueGroupState();
      saveIssueFilterState();
    }
    $('results-note').textContent = state.audit ? `显示 ${items.length} / ${all.length} 项${isActive() ? ' · 初步结果，仍在更新' : ''}${state.audit.truncated ? ' · 已截断' : ''}` : '按风险等级、置信度与文件排序';
    list.replaceChildren();
    if (!filtered.length) {
      const empty = node('div', 'empty-state');
      let title = '让每个结论都有据可查';
      let description = '从左侧发起审查，问题定位只使用工具返回的真实证据。';
      if (all.length) { title = '没有符合筛选条件的问题'; description = '尝试切换严重程度、复核状态或清空搜索。'; }
      else if (state.audit && isActive()) { title = '正在等待工具返回发现'; description = '任务尚未结束。没有初步问题，不代表扫描通过。'; }
      else if (state.audit && FAILED.has(String(state.audit.status).toLowerCase())) { title = '尚无可展示的发现'; description = '审查未完整完成，请先检查上方错误与覆盖提醒。'; }
      else if (state.audit) { title = '当前范围内未报告问题'; description = '这不代表项目不存在风险。请检查扫描器覆盖、不可用项和截断提示。'; }
      empty.append(node('div', 'code-symbol', all.length ? '∅' : '{ }'), node('h4', '', title), node('p', '', description));
      list.append(empty);
    } else if (groupMode !== 'flat') {
      const mode = groupMode;
      groups.forEach((group) => {
        const pageGroupItems = group.items.filter((issue) => pageIds.has(issue.id));
        if (!pageGroupItems.length) return;
        const key = issueGroupKey(mode, group.name);
        const section = node('section', 'issue-group');
        const toggle = node('button', 'button text-button issue-group-toggle',
          issueGroupLabel(group.name, group.items));
        toggle.type = 'button';
        toggle.dataset.focusKey = `issue-group:${key}`;
        toggle.dataset.issueGroupKey = key;
        toggle.setAttribute('aria-expanded', String(!isIssueGroupCollapsed(key)));
        toggle.addEventListener('click', () => {
          toggleIssueGroupCollapsed(key);
          renderIssues();
        });
        const exportButton = node('button', 'button text-button issue-group-export', '导出本组');
        exportButton.type = 'button';
        exportButton.dataset.focusKey = `issue-group-export:${key}`;
        exportButton.dataset.groupMode = mode;
        exportButton.dataset.groupName = group.name;
        exportButton.disabled = issueGroupExportDisabled(group, key);
        exportButton.addEventListener('click', () => {
          exportGroupCsv(state.audit?.audit_id, mode, group.name, issueGroupExportIds(group), exportButton);
        });
        const selectAllButton = node('button', 'button text-button issue-group-select-all', '全选本组');
        selectAllButton.type = 'button';
        selectAllButton.dataset.focusKey = `issue-group-select-all:${key}`;
        selectAllButton.dataset.groupMode = mode;
        selectAllButton.dataset.groupName = group.name;
        selectAllButton.disabled = issueGroupSelectAllDisabled(group, key);
        selectAllButton.addEventListener('click', () => selectAllIssuesInGroup(group));
        section.append(toggle, exportButton, selectAllButton);
        if (!isIssueGroupCollapsed(key)) {
          const selection = issueGroupSelectionState(group);
          const selectAllLabel = node('label', 'select-all-label');
          const selectAllCheckbox = node('input');
          selectAllCheckbox.type = 'checkbox';
          selectAllCheckbox.checked = selection.all;
          selectAllCheckbox.indeterminate = selection.some;
          if (selectAllCheckbox.setAttribute) {
            selectAllCheckbox.setAttribute('aria-label', `全选本组：${group.name}`);
          }
          selectAllCheckbox.addEventListener('change', () => setIssueGroupSelected(group, selectAllCheckbox.checked));
          selectAllLabel.append(selectAllCheckbox, node('span', '', '全选本组'));
          section.append(selectAllLabel);
          pageGroupItems.forEach((issue) => section.append(issueCard(issue, positionLabels.get(issue.id))));
        }
        list.append(section);
      });
    } else if (!items.length) {
      const empty = node('div', 'empty-state');
      empty.append(node('div', 'code-symbol', '∅'), node('h4', '', '没有可见问题'),
                   node('p', '', '所有分组均已折叠，或当前筛选没有匹配项。'));
      list.append(empty);
    } else pageItems.forEach((issue) => list.append(issueCard(issue, positionLabels.get(issue.id))));
    list.scrollTop = scrollTop;
    if (focusKey && list.contains(focus) === false) {
      [...list.querySelectorAll('[data-focus-key]')].find((item) => item.dataset.focusKey === focusKey)?.focus({ preventScroll: true });
    }
    renderJumpNextUnreviewedButton();
  }

  function locationButton(location, issueId, label) {
    const line = Number(location.line);
    const path = resolvePath(state.audit?.root, location.path);
    const button = node('button', 'location-button');
    button.type = 'button';
    button.append(node('span', '', label || `${text(location.path, '未知文件')}:${Number.isInteger(line) && line > 0 ? line : '?'}`));
    button.disabled = !path || !Number.isInteger(line) || line < 1;
    button.title = button.disabled ? '等待有效审查根目录及工具验证的定位' : `读取本地文件并定位到第 ${line} 行`;
    button.dataset.focusKey = `location:${issueId}:${text(location.path)}:${line}:${label || ''}`;
    button.addEventListener('click', async () => {
      state.selectedIssue = issueId;
      // Deep-link must feel instant. Only a still-running audit needs a
      // fresh snapshot; for a completed one state.audit is already current,
      // and awaiting get_audit_status (which re-checks every location's hash)
      // delays the file preview by ~0.8s for no benefit.
      if (isActive() && state.audit?.audit_id) await pollAudit(state.pollEpoch);
      const currentIssue = issues().find((issue) => issue.id === issueId);
      const currentLocation = locationsOf(currentIssue || {}).find((item) => item.path === location.path && item.line === line);
      // Update selection highlight without blocking preview; openFile issues
      // its own single view_file call immediately.
      openFile(path, line, currentLocation || location);
      renderIssues();
    });
    return button;
  }

  function issueQuickReviewDisabled(issue, decision) {
    const issueId = text(issue?.id);
    return !state.ready || !issueId || isActive() || state.batchReviewing
      || state.reviewPending.has(issueId) || reviewOf(issue) === decision;
  }
  function issueCard(issue, positionLabel = '') {
    const id = text(issue.id);
    const level = severity(issue);
    const decision = reviewOf(issue);
    const card = node('article', `issue-card severity-${level}${state.selectedIssue === id ? ' selected' : ''}${decision === 'false_positive' ? ' false-positive' : ''}`);
    const top = node('div', 'issue-topline');
    const select = node('input', 'issue-select');
    select.type = 'checkbox';
    select.checked = state.selectedIssues.has(id);
    select.disabled = !state.ready || state.batchReviewing || !id;
    select.setAttribute('aria-label', `选择问题：${text(issue.title, id)}`);
    select.dataset.focusKey = `select:${id}`;
    select.addEventListener('change', () => {
      if (select.checked) state.selectedIssues.add(id);
      else state.selectedIssues.delete(id);
      updateControls();
      renderIssues();
    });
    top.append(select, node('span', `badge severity-${level}`, SEVERITIES[level]), node('span', 'issue-category', CATEGORIES[issue.category] || text(issue.category, '未分类')));
    const copyLocationButton = node('button', 'button text-button issue-copy-location', '复制定位');
    copyLocationButton.type = 'button';
    copyLocationButton.disabled = !issueCopyLocationText(issue);
    copyLocationButton.setAttribute('aria-label', `复制定位：${text(issue.title, id)}`);
    copyLocationButton.dataset.focusKey = `copy:${id}`;
    copyLocationButton.addEventListener('click', () => copyIssueLocation(issue, copyLocationButton));
    top.append(copyLocationButton);
    const triage = issue.triage;
    if (triage) {
      const badge = window.TriageStatus.badgeOf(triage);
      const nodeBadge = node('span', `badge triage-${badge.key}${triage.overridden ? ' triage-overridden' : ''}`,
                             badge.label + (triage.overridden ? ' · 已人工推翻' : ''));
      nodeBadge.title = badge.status === 'abstained'
        ? (triage.abstain_reason === 'placeholder' ? '模型未返回该条结论（占位），需人工复核' : '模型未返回有效结论，需人工复核')
        : text(triage.reason, '');
      top.append(nodeBadge);
    }
    if (issue.ai_explanation === 'skipped_budget') {
      const badge = node('span', 'badge ai-skipped', '未做 AI 解释');
      badge.title = '超过 AI 解释条数上限：此发现保留完整确定性证据与定位，但没有 AI 文字解说。证据与严重度不受影响。';
      top.append(badge);
    }
    const feedback = issue.feedback;
    if (feedback && (feedback.rule_confirmed || feedback.rule_false_positive)) {
      const fb = node('span', 'badge feedback-badge',
                      `历史复核：确认 ${feedback.rule_confirmed} · 误报 ${feedback.rule_false_positive}`);
      fb.title = '基于同一规则的过往人工复核，仅供参考，不自动判定';
      top.append(fb);
    }
    if (typeof issue.confidence === 'number' && Number.isFinite(issue.confidence)) top.append(node('span', 'issue-confidence', `置信度 ${Math.round(Math.max(0, Math.min(1, issue.confidence)) * 100)}%`));
    const quickReview = node('div', 'issue-quick-review');
    [['confirmed', '确认'], ['false_positive', '误报']].forEach(([decision, label]) => {
      const button = node('button', 'button text-button issue-quick-review-button', label);
      button.type = 'button';
      button.disabled = issueQuickReviewDisabled(issue, decision);
      button.setAttribute('aria-label', `${label}：${text(issue.title, id)}`);
      button.dataset.focusKey = `quick-review:${id}:${decision}`;
      button.dataset.issueId = id;
      button.dataset.decision = decision;
      button.addEventListener('click', () => reviewIssue(id, decision));
      quickReview.append(button);
    });
    top.append(quickReview);
    if (positionLabel) {
      const position = node('span', 'issue-position muted', positionLabel);
      position.setAttribute('aria-label', `问题序号 ${positionLabel}`);
      top.append(position);
    }
    card.append(top, node('h4', '', text(issue.title, '未命名问题')), node('p', 'issue-id mono', [id, text(issue.cwe)].filter(Boolean).join(' / ')));
    const locations = locationsOf(issue);
    const locationList = node('div', 'issue-locations');
    locations.forEach((location) => locationList.append(locationButton(location, id)));
    if (!locations.length) locationList.append(node('p', 'muted', '服务未返回已验证的文件定位。'));
    card.append(locationList);
    if (issue.stale || locations.some(isStale)) card.append(node('p', 'stale-note', '定位已过期：文件内容可能已变化，请重新审查后确认。'));
    if (issue.explanation) card.append(node('p', 'issue-explanation', text(issue.explanation)));
    else if (issue.ai_explanation === 'skipped_budget') card.append(node('p', 'issue-explanation muted', '未做 AI 文字解释（超出条数上限）。下方证据链与精确定位完整，可据此人工判断。'));
    const details = node('details', 'issue-details');
    details.open = state.expandedIssues.has(id);
    const evidence = Array.isArray(issue.evidence) ? issue.evidence : [];
    details.append(node('summary', '', `证据来源与修复建议 · ${evidence.length} 条证据`));
    details.addEventListener('toggle', () => {
      if (details.open) { state.expandedIssues.add(id); loadReviewHistory(id); }
      else state.expandedIssues.delete(id);
    });
    const evidenceList = node('ul', 'evidence-list');
    evidence.forEach((entry) => {
      if (!entry || typeof entry !== 'object') return;
      const item = node('li');
      item.append(node('strong', 'evidence-tool', text(entry.tool, '审查工具')));
      if (entry.raw_ref !== undefined) item.append(node('p', 'evidence-ref mono', typeof entry.raw_ref === 'object' ? JSON.stringify(entry.raw_ref).slice(0, 6000) : text(entry.raw_ref)));
      if (Array.isArray(entry.range)) item.append(node('p', 'evidence-ref', `工具读取范围：${entry.range.map((value) => text(value)).join(' – ')} 行`));
      // Never turn a raw_ref or free-form explanation into a file link.
      const matching = entry.path ? locations.filter((location) => location.path === entry.path) : locations;
      matching.forEach((location) => item.append(locationButton(location, id, `查看对应证据 · ${text(location.path)}:${text(location.line)}`)));
      evidenceList.append(item);
    });
    details.append(evidenceList);
    locations.forEach((location) => {
      if (location.snippet_hash) details.append(node('p', 'evidence-ref mono', `定位快照 · ${text(location.snippet_hash)}`));
    });
    details.append(node('h5', '', '修复建议'), node('p', 'issue-remediation', text(issue.remediation, '暂无修复建议，请结合原始证据人工判断。')));
    const historyBox = node('div', 'review-history');
    historyBox.append(node('h5', '', '复核历史'));
    const historyList = node('ul', 'review-history-list');
    const history = state.reviewHistory.get(id);
    if (!history) historyList.append(node('li', 'muted', state.reviewHistoryLoading.has(id) ? '正在加载复核历史…' : '展开详情后加载复核历史。'));
    else if (!history.length) historyList.append(node('li', 'muted', '暂无复核历史。'));
    else history.forEach((entry) => historyList.append(node('li', 'mono', reviewHistoryLine(entry))));
    historyBox.append(historyList);
    details.append(historyBox);
    if (details.open) loadReviewHistory(id);
    card.append(details);
    const review = node('div', 'review-area');
    const reviewStatus = node('div', 'review-status');
    const meta = reviewMetaOf(issue);
    reviewStatus.append(
      node('span', '', `复核：${DECISIONS[decision]}`),
      node('span', '', `最后复核：${displayReviewMeta(meta.reviewed_at)} · ${displayReviewMeta(meta.reviewer)}`),
      node('span', '', issue.needs_human_review ? '需要人工确认' : '人工复核'));
    review.append(reviewStatus);
    const actions = node('div', 'review-actions');
    [['confirmed', '确认问题'], ['false_positive', '标记误报'], ['unreviewed', '待复核']].forEach(([value, label]) => {
      const button = node('button', 'review-button', label);
      button.type = 'button';
      button.setAttribute('aria-pressed', String(decision === value));
      button.setAttribute('aria-label', `${label}：${text(issue.title, id)}`);
      button.dataset.focusKey = `review:${id}:${value}`;
      button.dataset.issueId = id;
      button.disabled = !state.ready || !id || state.reviewPending.has(id);
      button.addEventListener('click', () => reviewIssue(id, value));
      actions.append(button);
    });
    review.append(actions);
    const savedNote = reviewNoteOf(issue);
    const noteBox = node('div', 'review-note-editor');
    const noteLabel = node('label', '', '复核备注');
    noteLabel.htmlFor = `review-note-${id}`;
    const noteDisplay = node('p', 'review-note-display', text(savedNote, '无备注'));
    const noteInput = node('textarea', 'review-note-input');
    noteInput.id = noteLabel.htmlFor;
    noteInput.rows = 2;
    noteInput.maxLength = 1000;
    noteInput.value = state.noteDrafts.has(id) ? state.noteDrafts.get(id) : savedNote;
    noteInput.placeholder = '记录复核依据，按纯文本保存';
    noteInput.disabled = !state.ready || !id || state.reviewPending.has(id);
    noteInput.addEventListener('input', () => state.noteDrafts.set(id, noteInput.value));
    const noteSave = node('button', 'button secondary', '保存备注');
    noteSave.type = 'button';
    noteSave.disabled = noteInput.disabled;
    noteSave.addEventListener('click', () => reviewIssue(id, decision, noteInput.value));
    noteBox.append(noteLabel, noteDisplay, noteInput, noteSave);
    review.append(noteBox);
    if (state.reviewPending.has(id)) review.append(node('p', 'review-error', '正在保存复核状态…'));
    if (state.reviewErrors.has(id)) { const error = node('p', 'review-error', state.reviewErrors.get(id)); error.setAttribute('role', 'alert'); review.append(error); }
    card.append(review);
    return card;
  }

  async function reviewIssue(issueId, decision, reviewNote = '') {
    if (!state.ready || !state.audit?.audit_id || state.reviewPending.has(issueId)) return;
    const auditId = state.audit.audit_id;
    state.reviewPending.add(issueId);
    state.reviewErrors.delete(issueId);
    renderIssues();
    try {
      const saved = await request('/api/review', { method: 'POST', body: {
        audit_id: auditId, issue_id: issueId, decision, review_note: reviewNote
      } });
      if (state.audit?.audit_id !== auditId) return;
      state.reviews.set(issueId, decision);
      state.reviewNotes.set(issueId, reviewNote);
      state.reviewMeta.set(issueId, {
        reviewed_at: text(saved?.reviewed_at, '未知'),
        reviewer: text(saved?.reviewer, '未知'),
      });
      state.noteDrafts.delete(issueId);
      state.reviewHistory.delete(issueId);
      announce(`复核状态已保存：${DECISIONS[decision]}。`);
      if (state.ready) pollLogs();  // reflect the human_review audit-log entry
      loadReviewSummary();
      loadAuditReviewHistory();
      loadRecentAudits({ autoResume: false });
    } catch (error) {
      if (state.audit?.audit_id === auditId) state.reviewErrors.set(issueId, `${readable(error)} 可再次点击复核按钮重试。`);
    } finally {
      if (state.audit?.audit_id === auditId) { state.reviewPending.delete(issueId); renderStats(); renderIssues(); }
    }
  }

  function batchReviewMessage(result) {
    const succeeded = Number(result?.success_count || 0);
    const failed = Number(result?.failure_count || 0);
    return failed
      ? `批量复核完成：成功 ${succeeded} 条，失败 ${failed} 条。失败项仍保持选中，但备注已清空，重试需重新填写。`
      : `批量复核完成：成功 ${succeeded} 条。`;
  }

  function applyBatchReviewResult(result, decision, reviewNote) {
    const succeeded = [];
    (result?.results || []).forEach((item) => {
      if (!item || !item.ok) return;
      state.reviews.set(item.issue_id, decision);
      state.reviewNotes.set(item.issue_id, reviewNote);
      state.reviewMeta.set(item.issue_id, {
        reviewed_at: text(item.reviewed_at, '未知'),
        reviewer: text(item.reviewer, '未知'),
      });
      state.noteDrafts.delete(item.issue_id);
      state.reviewHistory.delete(item.issue_id);
      state.selectedIssues.delete(item.issue_id);
      succeeded.push(item.issue_id);
    });
    return { succeeded, message: batchReviewMessage(result) };
  }

  function resetBatchNote() {
    state.batchNote = '';
    if (typeof document === 'undefined') return;
    const input = $('batch-note');
    if (input) input.value = '';
  }

  function showBatchConfirm(decision) {
    if (!state.ready || !state.audit?.audit_id || isActive() || state.batchReviewing) return;
    const selectedVisibleIds = selectedVisibleIssueIds();
    if (!selectedVisibleIds.length) { announce('请先选择要复核的问题。'); return; }
    state.batchDecision = decision;
    const label = decision === 'confirmed' ? '批量确认' : '批量标记误报';
    $('batch-confirm-message').textContent = `${label}：将对当前可见的已选 ${selectedVisibleIds.length} 条问题执行${DECISIONS[decision]}，只更新人工复核状态，不改变扫描结果。确认继续？`;
    $('batch-note').value = state.batchNote;
    $('batch-confirm-panel').hidden = false;
    $('batch-confirm-yes').focus();
    updateControls();
  }

  function hideBatchConfirm() {
    state.batchDecision = null;
    $('batch-confirm-panel').hidden = true;
    updateControls();
  }

  async function executeBatchReview() {
    const decision = state.batchDecision;
    const auditId = state.audit?.audit_id;
    const selectedVisibleIds = selectedVisibleIssueIds();
    if (!decision || !auditId || !selectedVisibleIds.length || state.batchReviewing) return;
    const issueIds = selectedVisibleIds;
    const reviewNote = state.batchNote;
    hideBatchConfirm();
    state.batchReviewing = true;
    alertIn('batch-alert', '');
    updateControls();
    renderIssues();
    try {
      const result = await request(`/api/audits/${encodeURIComponent(auditId)}/reviews/batch`,
                                   { method: 'POST', body: { issue_ids: issueIds, decision, review_note: reviewNote } });
      if (state.audit?.audit_id !== auditId) return;
      const applied = applyBatchReviewResult(result, decision, reviewNote);
      alertIn('batch-alert', applied.message);
      announce(applied.message);
      renderStats();
      renderIssues();
      if (state.ready) pollLogs();
      loadReviewSummary();
      loadAuditReviewHistory();
      loadRecentAudits({ autoResume: false });
    } catch (error) {
      if (state.audit?.audit_id === auditId) alertIn('batch-alert', readable(error));
    } finally {
      resetBatchNote();
      state.batchReviewing = false;
      if (state.audit?.audit_id === auditId) { updateControls(); renderIssues(); }
    }
  }

  // This is a display-layer boundary only. The service remains responsible for realpath/symlink validation.
  function absolutePath(value) {
    if (typeof value !== 'string' || !value || value.includes('\0')) return null;
    const path = value.replace(/\\/g, '/');
    if (!/^(?:[A-Za-z]:\/|\/)/.test(path)) return null;
    const prefix = /^[A-Za-z]:\//.test(path) ? path.slice(0, 3) : path.startsWith('//') ? '//' : '/';
    const parts = path.slice(prefix.length).split('/').filter((part) => part && part !== '.');
    if (parts.includes('..')) return null;
    return prefix + parts.join('/');
  }

  function resolvePath(root, value) {
    const base = absolutePath(root);
    if (!base || typeof value !== 'string' || !value || value.includes('\0')) return null;
    const relative = value.replace(/\\/g, '/');
    if (relative.split('/').includes('..')) return null;
    const path = absolutePath(relative) || absolutePath(`${base.replace(/\/$/, '')}/${relative}`);
    if (!path) return null;
    const insensitive = /^[A-Za-z]:/.test(base) || base.startsWith('//');
    const a = insensitive ? base.toLowerCase() : base;
    const b = insensitive ? path.toLowerCase() : path;
    return b === a || b.startsWith(`${a.replace(/\/$/, '')}/`) ? path : null;
  }

  function samePath(a, b) {
    if (!a || !b) return false;
    return /^[A-Za-z]:/.test(a) || a.startsWith('//') ? a.toLowerCase() === b.toLowerCase() : a === b;
  }

  function relativePath(path) {
    const root = absolutePath(state.audit?.root);
    return root && resolvePath(root, path) ? path.slice(root.length).replace(/^\//, '') || path : path;
  }

  async function loadTree() {
    const root = state.treeRoot;
    if (!root || !state.ready) return;
    const epoch = ++state.treeEpoch;
    state.treeBusy = true;
    updateControls();
    $('file-tree').replaceChildren(node('p', 'tree-placeholder', '正在读取目录…'));
    try {
      const data = await tool('list_tree', { path: root, max_depth: 4 });
      if (epoch !== state.treeEpoch || root !== state.treeRoot) return;
      state.treeEntries = Array.isArray(data.entries) ? data.entries.filter((entry) => entry && ['file', 'directory'].includes(entry.type)) : [];
      $('tree-note').textContent = data.truncated ? '目录已截断，仅显示部分条目' : '最多展开 4 层目录';
      renderTree();
    } catch (error) {
      if (epoch !== state.treeEpoch) return;
      $('file-tree').replaceChildren(node('p', 'tree-placeholder', readable(error)));
      const retry = node('button', 'text-button', '重新读取目录');
      retry.type = 'button';
      retry.addEventListener('click', () => { if (state.ready) loadTree(); else bootstrap().then(() => loadTree()); });
      $('file-tree').append(retry);
    } finally { if (epoch === state.treeEpoch) { state.treeBusy = false; updateControls(); } }
  }

  function renderTree() {
    const list = node('ul', 'tree-list');
    state.treeEntries.forEach((entry) => {
      const path = resolvePath(state.treeRoot, entry.path);
      if (!path || [...state.collapsedFolders].some((folder) => path.startsWith(`${folder}/`))) return;
      const item = node('li');
      const directory = entry.type === 'directory';
      const collapsed = state.collapsedFolders.has(path);
      const button = node('button', `tree-entry ${directory ? 'directory' : 'file'}${state.preview?.path === path ? ' active' : ''}`);
      button.type = 'button';
      button.style.setProperty('--depth', String(Math.min(10, Math.max(0, Number(entry.depth) || 0))));
      button.title = path;
      button.dataset.path = path;
      const icon = node('span', 'tree-icon', directory ? collapsed ? '▸' : '▾' : '·');
      icon.setAttribute('aria-hidden', 'true');
      button.append(icon, node('span', '', text(entry.name, relativePath(path))));
      if (directory) button.setAttribute('aria-expanded', String(!collapsed));
      button.addEventListener('click', () => {
        if (directory) {
          if (collapsed) state.collapsedFolders.delete(path); else state.collapsedFolders.add(path);
          renderTree();
          [...$('file-tree').querySelectorAll('button')].find((element) => element.dataset.path === path)?.focus({ preventScroll: true });
        } else openFile(path);  // browse without marking line 1 as a location
      });
      item.append(button);
      list.append(item);
    });
    $('file-tree').replaceChildren(list.children.length ? list : node('p', 'tree-placeholder', '没有可展示的目录条目。'));
  }

  function resetPreview() {
    state.previewEpoch += 1;
    state.previewBusy = false;
    state.preview = null;
    $('file-path').textContent = '尚未选择文件';
    $('file-path').title = '';
    $('file-meta').textContent = '只读';
    $('source-hash').textContent = '文件内容仅从本地工具读取';
    $('preview-pagination').hidden = true;
    $('preview-warning').hidden = true;
    $('code-preview').setAttribute('aria-busy', 'false');
    const empty = node('div', 'empty-state preview-empty');
    empty.append(node('div', 'code-symbol', '{ }'), node('h4', '', '回到代码，验证发现'), node('p', '', '点击工具返回的文件:行号，读取真实片段并精确定位。'));
    $('code-preview').replaceChildren(empty);
    alertIn('preview-alert', '');
  }

  async function openFile(path, targetLine = null, location = null, pageStart = null) {
    const resolved = resolvePath(state.audit?.root, path);
    // targetLine=null means plain file browsing (e.g. from the tree): no line
    // is a "location" and nothing should be highlighted. Only deep links and
    // explicit jump-to-line pass a real line number.
    if (!resolved || (targetLine !== null && (!Number.isInteger(targetLine) || targetLine < 1))) {
      alertIn('preview-alert', '文件定位无效，或目标不在当前审查根目录内。');
      return;
    }
    if (!state.ready) { alertIn('preview-alert', '本地会话未就绪，请重新连接后打开文件。', bootstrap, '重新连接'); return; }
    const epoch = ++state.previewEpoch;
    const start = pageStart === null ? Math.max(1, (targetLine ?? 1) - 40) : Math.max(1, pageStart);
    state.previewBusy = true;
    $('code-preview').setAttribute('aria-busy', 'true');
    $('file-path').textContent = relativePath(resolved);
    $('file-path').title = resolved;
    $('file-meta').textContent = '读取中';
    $('preview-pagination').hidden = true;
    $('preview-warning').hidden = true;
    $('code-preview').replaceChildren(node('p', 'tree-placeholder', `正在读取第 ${start}–${start + PAGE_SIZE - 1} 行…`));
    alertIn('preview-alert', '');
    try {
      const data = await tool('view_file', { path: resolved, start_line: start, end_line: start + PAGE_SIZE - 1 });
      if (epoch !== state.previewEpoch) return;
      if (!Array.isArray(data.lines) || !Number.isInteger(data.total_lines) || data.total_lines < 0) throw new ApiError('文件预览数据不完整，无法验证真实行号。');
      if (data.path && !samePath(resolvePath(state.audit.root, data.path), resolved)) throw new ApiError('返回文件与请求定位不匹配，已拒绝显示。');
      const previousHash = state.fileHashes.get(resolved);
      if (previousHash && data.hash && previousHash !== data.hash) state.changedFiles.add(resolved);
      if (data.hash) state.fileHashes.set(resolved, data.hash);
      state.preview = { ...data, path: resolved, targetLine, location, requestedStart: start };
      const stale = location?.stale || data.stale || state.changedFiles.has(resolved);
      const warnings = [];
      if (stale) warnings.push('定位已过期或文件自上次读取后已变化。当前显示实时内容，请重新审查以验证证据。');
      if (data.truncated) warnings.push('当前预览已截断，可通过翻页继续读取。');
      $('preview-warning').textContent = warnings.join(' ');
      $('preview-warning').hidden = !warnings.length;
      $('file-meta').textContent = `${data.total_lines} 行 · 只读`;
      $('source-hash').textContent = data.hash ? `HASH ${text(data.hash).slice(0, 16)}` : '服务未返回内容哈希';
      $('source-hash').title = text(data.hash);
      renderCode(data, targetLine, pageStart !== null);
      renderPagination();
      renderTree();
      if (stale) renderIssues();
    } catch (error) {
      if (epoch !== state.previewEpoch) return;
      state.preview = null;
      $('file-meta').textContent = '读取失败';
      $('source-hash').textContent = '未获取到文件内容';
      $('code-preview').replaceChildren(node('p', 'tree-placeholder', '无法加载此文件；没有显示缓存或推测的代码。'));
      alertIn('preview-alert', readable(error), () => openFile(resolved, targetLine, location, pageStart), '重新读取');
    } finally {
      if (epoch === state.previewEpoch) { state.previewBusy = false; $('code-preview').setAttribute('aria-busy', 'false'); renderPagination(); }
    }
  }

  function tokenClass(type) {
    const name = String(type || '').toLowerCase();
    if (/comment/.test(name)) return 'tok-comment';
    if (/string|char|escape/.test(name)) return 'tok-string';
    if (/keyword|boolean/.test(name)) return 'tok-keyword';
    if (/number|integer|float/.test(name)) return 'tok-number';
    if (/function|method/.test(name)) return 'tok-function';
    if (/type|class/.test(name)) return 'tok-type';
    if (/constant/.test(name)) return 'tok-constant';
    if (/property|field/.test(name)) return 'tok-property';
    if (/operator/.test(name)) return 'tok-operator';
    if (/attribute/.test(name)) return 'tok-attribute';
    if (/tag/.test(name)) return 'tok-tag';
    return '';
  }

  function appendTokens(element, line) {
    const source = text(line.text);
    // Offsets are character offsets, not UTF-8 bytes. Code points preserve non-BMP characters.
    const characters = Array.from(source);
    const tokens = (Array.isArray(line.tokens) ? line.tokens : []).filter((token) => token && Number.isInteger(token.start) && Number.isInteger(token.end) && token.start >= 0 && token.end > token.start && token.end <= characters.length).sort((a, b) => a.start - b.start || a.end - b.end);
    let cursor = 0;
    tokens.forEach((token) => {
      if (token.start < cursor) return;
      if (token.start > cursor) element.append(node('span', '', characters.slice(cursor, token.start).join('')));
      element.append(node('span', tokenClass(token.type), characters.slice(token.start, token.end).join('')));
      cursor = token.end;
    });
    if (cursor < characters.length || !characters.length) element.append(node('span', '', characters.slice(cursor).join('')));
  }

  function renderCode(data, targetLine, pagination) {
    const container = node('div', 'code-lines');
    let target = null;
    const seen = new Set();
    data.lines.forEach((line) => {
      if (!line || !Number.isInteger(line.line) || line.line < 1 || line.line > data.total_lines || seen.has(line.line)) return;
      seen.add(line.line);
      const row = node('div', `code-line${line.line === targetLine ? ' highlighted' : ''}`);
      row.tabIndex = -1;
      row.dataset.line = String(line.line);
      row.setAttribute('aria-label', `第 ${line.line} 行${line.line === targetLine ? '，定位行' : ''}`);
      const number = node('span', 'line-number', line.line);
      number.setAttribute('aria-hidden', 'true');
      const code = node('code', 'line-content');
      appendTokens(code, line);
      row.append(number, code);
      container.append(row);
      if (line.line === targetLine) target = row;
    });
    $('code-preview').replaceChildren(container.children.length ? container : node('p', 'tree-placeholder', data.total_lines ? '此范围没有返回代码，请调整行号或重新读取。' : '这是一个空文件。'));
    $('code-preview').scrollTop = 0;
    $('code-preview').scrollLeft = 0;
    if (targetLine !== null && !pagination && data.total_lines > 0 && !target) alertIn('preview-alert', '目标行未出现在返回片段中，定位可能已经失效。请重新审查或手动选择行号。');
    // The requested slice is rendered before any scroll/focus operation.
    const epoch = state.previewEpoch;
    requestAnimationFrame(() => {
      if (epoch !== state.previewEpoch) return;
      if (target && !pagination) {
        target.focus({ preventScroll: true });
        target.scrollIntoView({ block: 'center', inline: 'nearest', behavior: 'auto' });
        announce(`已打开 ${relativePath(state.preview.path)}，定位到第 ${targetLine} 行。`);
      } else if (!pagination) $('code-preview').focus({ preventScroll: true });
    });
  }

  function renderPagination() {
    const preview = state.preview;
    $('preview-pagination').hidden = !preview || !preview.total_lines;
    if (!preview) return;
    const start = Number(preview.start_line) || preview.requestedStart;
    const end = Number(preview.end_line) || Math.min(preview.total_lines, start + PAGE_SIZE - 1);
    $('page-range').textContent = `${start}–${end} / ${preview.total_lines}`;
    $('previous-page').disabled = state.previewBusy || start <= 1;
    $('next-page').disabled = state.previewBusy || end >= preview.total_lines;
    $('jump-line').max = String(preview.total_lines);
    $('jump-line').disabled = state.previewBusy;
    $('jump-form').querySelector('button').disabled = state.previewBusy;
  }

  function boundedHistory(messages) {
    const history = [];
    if (!Array.isArray(messages)) return history;
    const encoder = new TextEncoder();
    for (let index = messages.length - 1; index >= 0 && history.length < MAX_HISTORY; index -= 1) {
      const message = messages[index];
      if (!message || !['user', 'assistant'].includes(message.role) || typeof message.content !== 'string') continue;
      const characters = Array.from(message.content).slice(0, 4000);
      const entry = { role: message.role, content: '' };
      const fits = (length) => {
        entry.content = characters.slice(0, length).join('');
        return encoder.encode(JSON.stringify({ history: [entry, ...history] })).byteLength <= HISTORY_BUDGET;
      };
      if (!fits(0)) break;
      let low = 0;
      let high = characters.length;
      while (low < high) {
        const middle = Math.ceil((low + high) / 2);
        if (fits(middle)) low = middle;
        else high = middle - 1;
      }
      entry.content = characters.slice(0, low).join('');
      history.unshift(entry);
      if (low < characters.length) break;
    }
    return history;
  }

  function addChatMessage(role, content, pending = false) {
    $('chat-empty')?.remove();
    const message = node('div', `chat-message ${role}${pending ? ' pending' : ''}`);
    message.append(node('div', 'chat-author', role === 'user' ? '你' : '本地助手'), node('div', 'chat-body', content));
    $('chat-log').append(message);
    while ($('chat-log').children.length > 24) $('chat-log').firstElementChild.remove();
    $('chat-log').scrollTop = $('chat-log').scrollHeight;
    return message;
  }

  function appendChatTools(reply, toolCalls) {
    if (!Array.isArray(toolCalls) || !toolCalls.length) return;
    const calls = node('div', 'chat-tools');
    toolCalls.slice(0, 30).forEach((call) => {
      const name = typeof call === 'string' ? call : text(call?.name, text(call?.tool, text(call?.function?.name, '本地工具')));
      const result = call?.result?.untrusted_data || call?.result;
      const label = result?.isError === true ? `${name} · 失败：${readable(result)}` : name;
      calls.append(node('span', 'chat-tool mono', label));
    });
    reply.append(calls);
  }

  async function sendChat(payload, retryElement = null) {
    if (!state.ready || state.chatBusy || state.submitting || state.imageBusy || isActive()) return;
    state.chatBusy = true;
    const epoch = state.chatEpoch;
    if (retryElement) retryElement.remove();
    else addChatMessage('user', payload.message);
    const reply = addChatMessage('assistant', '正在调用本地助手与工具…', true);
    updateControls();
    try {
      const result = await request('/api/chat', { method: 'POST', body: payload, timeout: 120000 });
      if (epoch !== state.chatEpoch) return;
      reply.classList.remove('pending');
      const message = text(result.message, '服务没有返回解释文本。请查看工具生成的审查报告。');
      // Plain text only: no Markdown linkification, issue parsing, or model-authored location links.
      reply.querySelector('.chat-body').textContent = message;
      appendChatTools(reply, result.tool_calls);
      state.history = boundedHistory([...state.history, { role: 'user', content: payload.message }, { role: 'assistant', content: message }]);
      if (result.audit_id) {
        adoptAudit({ audit_id: result.audit_id, status: 'queued', target: payload.target });
        const link = node('button', 'text-button chat-audit-link', '查看工具审查任务');
        link.type = 'button';
        link.addEventListener('click', () => $('activity-title').scrollIntoView({ behavior: 'auto', block: 'center' }));
        reply.append(link);
      }
      announce('本地助手已返回解释。文件定位请以下方工具报告为准。');
    } catch (error) {
      if (epoch !== state.chatEpoch) return;
      reply.classList.remove('pending');
      reply.classList.add('error');
      reply.setAttribute('role', 'alert');
      reply.querySelector('.chat-author').textContent = '本地助手 · 请求失败';
      reply.querySelector('.chat-body').textContent = `${readable(error)} 请求可能已触发工具调用，重试前请确认任务状态。`;
      appendChatTools(reply, error.result?.tool_calls);
      if (error.result?.audit_id) {
        adoptAudit({ audit_id: error.result.audit_id, status: 'queued', target: payload.target });
      } else {
        const retry = node('button', 'text-button', '重试这条消息');
        retry.type = 'button';
        retry.addEventListener('click', () => sendChat(payload, reply));
        reply.append(retry);
      }
      announce('本地助手请求失败，请查看错误与工具调用详情。');
    } finally {
      state.chatBusy = false;
      updateControls();
      $('chat-log').scrollTop = $('chat-log').scrollHeight;
    }
  }

  function clearImage() {
    if (state.imageBusy) return;
    if (state.imageUrl) URL.revokeObjectURL(state.imageUrl);
    state.imageFile = null;
    state.imageUrl = '';
    $('image-file').value = '';
    $('image-preview').removeAttribute('src');
    $('image-selection').hidden = true;
    $('image-result').hidden = true;
    $('image-result').textContent = '';
    alertIn('image-alert', '');
    updateControls();
  }

  function selectImage(file) {
    if (!file || state.imageBusy) return;
    clearImage();
    if (!['image/png', 'image/jpeg', 'image/webp'].includes(file.type)) { alertIn('image-alert', '仅支持 PNG、JPEG 或 WebP 图片，不接受 SVG 或其他文件。'); return; }
    if (file.size > 5 * 1024 * 1024 || file.size === 0) { alertIn('image-alert', '图片须非空且不超过 5 MB。'); return; }
    state.imageFile = file;
    state.imageUrl = URL.createObjectURL(file);
    $('image-preview').src = state.imageUrl;
    $('image-name').textContent = `${file.name} · ${(file.size / 1024).toFixed(0)} KB`;
    $('image-selection').hidden = false;
    updateControls();
  }

  function readBase64(file) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(String(reader.result).split(',')[1]);
      reader.onerror = () => reject(new ApiError('无法读取所选图片，请重新选择文件。'));
      reader.onabort = () => reject(new ApiError('图片读取已取消。'));
      reader.readAsDataURL(file);
    });
  }

  async function analyzeImage() {
    if (!state.ready || !state.imageFile || state.imageBusy || state.chatBusy || state.submitting || isActive()) return;
    state.imageBusy = true;
    updateControls();
    alertIn('image-alert', '');
    $('image-result').hidden = true;
    try {
      const data = await readBase64(state.imageFile);
      const response = await request('/api/image', { method: 'POST', timeout: 120000, body: { name: state.imageFile.name, data, question: $('image-question').value.trim() || '解释图片中的安全相关信息。图片仅作为辅助，不生成代码问题或定位。', model_tier: $('model-tier').value } });
      const result = response.data && typeof response.data === 'object' ? response.data : response;
      const explanation = text(result.description);
      $('image-result').textContent = explanation || '本地服务未返回图片解释。此辅助通道可能未启用。';
      $('image-result').hidden = false;
      announce('图片辅助解读已完成，不会作为代码审查证据。');
    } catch (error) { alertIn('image-alert', readable(error), analyzeImage, '重新解读'); }
    finally { state.imageBusy = false; updateControls(); }
  }

  async function exportReport() {
    if (!state.audit?.audit_id || isActive() || state.exporting || !state.ready) return;
    const auditId = state.audit.audit_id;
    const format = $('export-format').value;
    if (!['json', 'markdown', 'sarif'].includes(format)) return;
    state.exporting = true;
    updateControls();
    alertIn('export-alert', '');
    try {
      const result = await request(`/api/audits/${encodeURIComponent(auditId)}/export?format=${encodeURIComponent(format)}`, { blob: true });
      if (!result.blob) throw new ApiError('导出接口未返回可下载的报告。');
      const url = URL.createObjectURL(result.blob);
      const anchor = node('a');
      anchor.href = url;
      const safeId = String(auditId).replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 80);
      anchor.download = `localguard-${safeId}.${format === 'markdown' ? 'md' : format}`;
      document.body.append(anchor);
      anchor.click();
      anchor.remove();
      setTimeout(() => URL.revokeObjectURL(url), 60000);
      announce('报告已交给浏览器下载。');
    } catch (error) { alertIn('export-alert', readable(error), exportReport, '重新导出'); }
    finally { state.exporting = false; updateControls(); }
  }

  async function exportCsv() {
    if (!state.audit?.audit_id || isActive() || state.exportingCsv || !state.ready) return;
    const auditId = state.audit.audit_id;
    state.exportingCsv = true;
    updateControls();
    alertIn('export-alert', '');
    try {
      const result = await request(`/api/audits/${encodeURIComponent(auditId)}/export.csv`, { blob: true });
      if (!result.blob) throw new ApiError('CSV 导出接口未返回可下载的文件。');
      const url = URL.createObjectURL(result.blob);
      const anchor = node('a');
      anchor.href = url;
      const safeId = String(auditId).replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 80);
      anchor.download = `localguard-${safeId}.csv`;
      document.body.append(anchor);
      anchor.click();
      anchor.remove();
      setTimeout(() => URL.revokeObjectURL(url), 60000);
      announce('CSV 已交给浏览器下载。');
    } catch (error) {
      alertIn('export-alert', readable(error), exportCsv, '重试 CSV 导出');
    } finally {
      state.exportingCsv = false;
      updateControls();
    }
  }

  async function exportFilteredCsv() {
    if (!state.ready || !state.audit?.audit_id || isActive() || state.exportingFilteredCsv
        || !state.visibleIssueIds?.length) return;
    const auditId = state.audit.audit_id;
    const issueIds = [...state.visibleIssueIds];
    state.exportingFilteredCsv = true;
    updateControls();
    alertIn('export-alert', '');
    try {
      const result = await request(`/api/audits/${encodeURIComponent(auditId)}/export.csv`, {
        method: 'POST', body: { issue_ids: issueIds }, blob: true
      });
      if (!result.blob) throw new ApiError('筛选结果 CSV 接口未返回可下载的文件。');
      const url = URL.createObjectURL(result.blob);
      const anchor = node('a');
      anchor.href = url;
      anchor.download = filteredCsvFilename(auditId);
      document.body.append(anchor);
      anchor.click();
      anchor.remove();
      setTimeout(() => URL.revokeObjectURL(url), 60000);
      announce('筛选结果 CSV 已交给浏览器下载。');
    } catch (error) {
      alertIn('export-alert', readable(error), exportFilteredCsv, '重试筛选结果导出');
    } finally {
      state.exportingFilteredCsv = false;
      updateControls();
    }
  }

  async function exportGroupCsv(auditId, mode, name, issueIds, button) {
    if (!state.ready || !auditId || isActive() || state.exportingFilteredCsv || !issueIds.length) return;
    state.exportingFilteredCsv = true;
    updateControls();
    renderIssues();
    alertIn('export-alert', '');
    try {
      const result = await request(`/api/audits/${encodeURIComponent(auditId)}/export.csv`, {
        method: 'POST', body: { issue_ids: issueIds }, blob: true
      });
      if (!result.blob) throw new ApiError('分组结果 CSV 接口未返回可下载的文件。');
      const url = URL.createObjectURL(result.blob);
      const anchor = node('a');
      anchor.href = url;
      anchor.download = groupCsvFilename(auditId, mode, name);
      document.body.append(anchor);
      anchor.click();
      anchor.remove();
      setTimeout(() => URL.revokeObjectURL(url), 60000);
      announce(`分组结果 CSV 已交给浏览器下载：${name}`);
    } catch (error) {
      alertIn('export-alert', readable(error), () => exportGroupCsv(auditId, mode, name, issueIds, button), '重试分组结果导出');
    } finally {
      state.exportingFilteredCsv = false;
      updateControls();
      renderIssues();
      button?.focus({ preventScroll: true });
    }
  }

  $('form-tab').addEventListener('click', () => switchMode('form'));
  $('chat-tab').addEventListener('click', () => switchMode('chat'));
  document.querySelector('.mode-tabs').addEventListener('keydown', (event) => {
    if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return;
    event.preventDefault();
    const mode = event.key === 'Home' ? 'form' : event.key === 'End' ? 'chat' : state.mode === 'form' ? 'chat' : 'form';
    switchMode(mode);
    $(`${mode}-tab`).focus();
  });
  $('target').addEventListener('input', () => $('target').setCustomValidity(''));
  $('include-dependencies').addEventListener('change', syncScannerControls);
  $('scanner-options').addEventListener('change', syncScannerControls);
  $('incremental').addEventListener('change', () => {
    const active = $('incremental').checked;
    $('incremental-fields').hidden = !active;
    $('incremental').setAttribute('aria-expanded', String(active));
    ['base', 'head'].forEach((id) => { $(id).disabled = !active; $(id).required = active; });
  });
  $('audit-form').addEventListener('submit', (event) => {
    event.preventDefault();
    if (state.mode === 'form') submitAudit(formArguments());
  });
  $('severity-filters').addEventListener('click', (event) => {
    const button = event.target.closest('button[data-severity]');
    if (!button) return;
    state.severity = button.dataset.severity;
    renderSeverityFilterButtons();
    schedulePills();
    renderIssues();
  });
  $('issue-search').addEventListener('input', renderIssues);
  $('issue-title-search').addEventListener('input', renderIssues);
  $('review-filter').addEventListener('input', (event) => {
    renderReviewFilterOptions(event.target.value);
    if (!text(event.target.value).trim()) renderIssues();
  });
  $('review-filter').addEventListener('change', renderIssues);
  $('unreviewed-only').addEventListener('change', (event) => {
    state.unreviewedOnly = event.target.checked;
    renderIssues();
  });
  $('triage-filter').addEventListener('input', (event) => {
    renderTriageFilterOptions(event.target.value);
    if (!text(event.target.value).trim()) renderIssues();
  });
  $('triage-filter').addEventListener('change', renderIssues);
  $('rule-filter').addEventListener('input', (event) => {
    renderRuleFilterOptions(event.target.value);
    if (!text(event.target.value).trim()) renderIssues();
  });
  $('rule-filter').addEventListener('change', renderIssues);
  $('scanner-filter').addEventListener('input', (event) => {
    renderScannerFilterOptions(event.target.value);
    if (!text(event.target.value).trim()) renderIssues();
  });
  $('scanner-filter').addEventListener('change', renderIssues);
  $('clear-filters').addEventListener('click', clearIssueFilters);
  $('load-more-issues').addEventListener('click', loadMoreIssues);
  $('issue-page-prev').addEventListener('click', () => goToIssuePage('prev'));
  $('issue-page-next').addEventListener('click', () => goToIssuePage('next'));
  $('issue-bulk-copy').addEventListener('click', (event) => {
    copyVisibleIssueLocations(event.currentTarget);
  });
  $('issue-group-mode').addEventListener('change', (event) => {
    state.issueGroupMode = issueGroupModeFromValue(event.target.value);
    renderIssues();
  });
  $('issue-sort').addEventListener('change', (event) => {
    state.issueSort = issueSortModeFromValue(event.target.value);
    state.issueRenderLimit = ISSUE_PAGE_SIZE;
    state.issuePageSignature = '';
    renderIssues();
  });
  document.addEventListener('keydown', handleIssueGroupShortcut);
  document.addEventListener('keydown', handleIssueGroupSummaryShortcut);
  document.addEventListener('keydown', handleIssueQueueProgressShortcut);
  document.addEventListener('keydown', handleJumpNextUnreviewedShortcut);
  $('issue-collapse-all').addEventListener('click', () => setAllIssueGroupsCollapsedAndSave(true));
  $('issue-expand-all').addEventListener('click', () => setAllIssueGroupsCollapsedAndSave(false));
  $('issue-collapsed-badge').addEventListener('click', (event) => {
    setAllIssueGroupsCollapsedAndSave(event.currentTarget.dataset.action === 'collapse');
  });
  $('compare-run').addEventListener('click', runAuditComparison);
  $('compare-export').addEventListener('click', exportComparisonCsv);
  $('export-review-history').addEventListener('click', exportReviewHistoryCsv);
  $('review-view-rule').addEventListener('click', () => setReviewView('rule'));
  $('review-view-scanner').addEventListener('click', () => setReviewView('scanner'));
  $('review-activity').addEventListener('toggle', () => {
    if ($('review-activity').open) loadAuditReviewHistory();
  });
  $('compare-summary').addEventListener('click', (event) => {
    const button = event.target.closest('[data-compare-group]');
    if (!button || !state.comparison) return;
    state.compareGroup = button.dataset.compareGroup;
    resetCompareFilters(false);
    renderComparison({ focusFirst: true });
  });
  $('compare-filter').addEventListener('input', (event) => {
    state.compareFilter = event.target.value;
    renderComparison();
  });
  $('compare-filter').addEventListener('change', () => renderComparison({ focusFirst: true }));
  $('compare-list').addEventListener('keydown', handleCompareListKeydown);
  $('compare-severity-filter').addEventListener('change', (event) => {
    state.compareSeverity = event.target.value;
    renderComparison({ focusFirst: true });
  });
  $('compare-review-status-filter').addEventListener('change', (event) => {
    state.compareReviewStatus = event.target.value;
    renderComparison({ focusFirst: true });
  });
  $('compare-scanner-filter').addEventListener('change', (event) => {
    state.compareScanner = event.target.value;
    renderComparison({ focusFirst: true });
  });
  $('compare-rule-filter').addEventListener('change', (event) => {
    state.compareRule = event.target.value;
    renderComparison({ focusFirst: true });
  });
  $('compare-group-mode').addEventListener('change', (event) => {
    state.compareGroupMode = compareGroupModeFromValue(event.target.value);
    renderComparison({ focusFirst: true });
  });
  $('compare-status-change').addEventListener('change', (event) => {
    state.compareStatusChangedOnly = event.target.checked;
    renderComparison({ focusFirst: true });
  });
  $('compare-filter-clear').addEventListener('click', () => resetCompareFilters(true, true));
  $('compare-filter-export').addEventListener('click', exportFilteredComparisonCsv);
  $('compare-base').addEventListener('change', () => resetCompareFilters(true, true));
  $('compare-current').addEventListener('change', () => resetCompareFilters(true, true));
  $('select-all-issues').addEventListener('change', (event) => {
    if (!state.visibleIssueIds?.length) return;
    state.visibleIssueIds.forEach((id) => {
      if (event.target.checked) state.selectedIssues.add(id);
      else state.selectedIssues.delete(id);
    });
    updateControls();
    renderIssues();
  });
  $('batch-confirm').addEventListener('click', () => showBatchConfirm('confirmed'));
  $('batch-false-positive').addEventListener('click', () => showBatchConfirm('false_positive'));
  $('batch-confirm-selected').addEventListener('click', () => batchSelectedReview('confirmed'));
  $('batch-false-positive-selected').addEventListener('click', () => batchSelectedReview('false_positive'));
  $('clear-issue-selection').addEventListener('click', clearIssueSelection);
  $('batch-note').addEventListener('input', (event) => { state.batchNote = event.target.value; });
  $('batch-confirm-yes').addEventListener('click', executeBatchReview);
  $('batch-confirm-no').addEventListener('click', hideBatchConfirm);
  $('refresh-tree').addEventListener('click', loadTree);
  $('diag-probe').addEventListener('click', probeDiagnostics);
  $('toggle-tree').addEventListener('click', () => {
    const hidden = !$('file-tree-pane').hidden;
    $('file-tree-pane').hidden = hidden;
    document.querySelector('.source-workspace').classList.toggle('tree-hidden', hidden);
    $('toggle-tree').setAttribute('aria-expanded', String(!hidden));
    $('toggle-tree').textContent = hidden ? '显示目录' : '隐藏目录';
  });
  $('previous-page').addEventListener('click', () => {
    const preview = state.preview;
    if (!preview || state.previewBusy) return;
    openFile(preview.path, preview.targetLine, preview.location, Math.max(1, (Number(preview.start_line) || preview.requestedStart) - PAGE_SIZE));
  });
  $('next-page').addEventListener('click', () => {
    const preview = state.preview;
    if (!preview || state.previewBusy) return;
    const end = Number(preview.end_line) || Math.min(preview.total_lines, preview.requestedStart + PAGE_SIZE - 1);
    openFile(preview.path, preview.targetLine, preview.location, end + 1);
  });
  $('jump-form').addEventListener('submit', (event) => {
    event.preventDefault();
    const line = Number($('jump-line').value);
    if (!state.preview || state.previewBusy || !Number.isInteger(line) || line < 1 || line > state.preview.total_lines) return;
    openFile(state.preview.path, line, state.preview.location);
  });
  $('chat-form').addEventListener('submit', (event) => {
    event.preventDefault();
    const shared = context();
    const message = $('chat-message').value.trim();
    if (!shared || !message || !state.ready || state.chatBusy || state.submitting || state.imageBusy || isActive()) return;
    sendChat({ message, ...shared, history: boundedHistory(state.history) });
    $('chat-message').value = '';
  });
  $('chat-message').addEventListener('keydown', (event) => {
    if (event.key === 'Enter' && (event.ctrlKey || event.metaKey) && !event.isComposing) { event.preventDefault(); $('chat-form').requestSubmit(); }
  });
  $('clear-chat').addEventListener('click', () => {
    if (state.chatBusy) return;
    state.chatEpoch += 1;
    state.history = [];
    const empty = node('div', 'chat-empty', '对话已清空。已生成的审查报告不受影响。');
    empty.id = 'chat-empty';
    $('chat-log').replaceChildren(empty);
    announce('对话上下文已清空。');
  });
  $('image-file').addEventListener('change', (event) => selectImage(event.target.files?.[0]));
  $('image-dropzone').addEventListener('dragover', (event) => { event.preventDefault(); if (!state.imageBusy) $('image-dropzone').classList.add('dragging'); });
  $('image-dropzone').addEventListener('dragleave', (event) => { if (!$('image-dropzone').contains(event.relatedTarget)) $('image-dropzone').classList.remove('dragging'); });
  $('image-dropzone').addEventListener('drop', (event) => {
    event.preventDefault();
    $('image-dropzone').classList.remove('dragging');
    if (event.dataTransfer?.files.length > 1) { alertIn('image-alert', '请每次选择一张图片。'); return; }
    selectImage(event.dataTransfer?.files[0]);
  });
  // Do not let an accidental drop navigate away from the local review workspace.
  ['dragover', 'drop'].forEach((name) => window.addEventListener(name, (event) => {
    if ([...(event.dataTransfer?.types || [])].includes('Files')) event.preventDefault();
  }));
  $('remove-image').addEventListener('click', clearImage);
  $('analyze-image').addEventListener('click', analyzeImage);
  $('export-report').addEventListener('click', exportReport);
  $('export-csv').addEventListener('click', exportCsv);
  $('export-filtered-csv').addEventListener('click', exportFilteredCsv);
  $('export-group-summary').addEventListener('click', downloadGroupSummaryCsv);
  $('export-group-collapse-state').addEventListener('click', (event) => downloadGroupCollapseStateCsv(event.currentTarget));
  $('export-group-summary-text').addEventListener('click', (event) => downloadGroupSummaryTextCsv(event.currentTarget));
  $('export-queue-list').addEventListener('click', (event) => downloadQueueListCsv(event.currentTarget));
  $('jump-next-unreviewed').addEventListener('click', () => jumpToNextUnreviewed());
  $('export-queue-progress').addEventListener('click', (event) => downloadQueueProgressCsv(event.currentTarget));
  $('export-severity-progress').addEventListener('click', (event) => downloadSeverityProgressCsv(event.currentTarget));
  $('export-severity-distribution').addEventListener('click', (event) => downloadSeverityDistributionCsv(event.currentTarget));
  $('export-review-notes').addEventListener('click', (event) => downloadReviewNotesCsv(event.currentTarget));
  $('include-collapsed-groups').addEventListener('change', (event) => {
    state.includeCollapsedGroupsInCsv = event.target.checked;
    updateControls();
  });
  $('stop-audit').addEventListener('click', stopAudit);
  $('log-pause').addEventListener('click', () => {
    state.logPaused = !state.logPaused;
    $('log-pause').setAttribute('aria-pressed', String(state.logPaused));
    $('log-pause').textContent = state.logPaused ? '继续' : '暂停';
    if (state.logPaused) { clearTimeout(state.logTimer); state.logTimer = null; }
    else startLogPolling();
  });
  $('log-clear').addEventListener('click', () => {
    $('log-list').replaceChildren(node('li', 'log-empty', '日志已清空；继续显示新事件。'));
    $('log-count').textContent = '0 条';
  });
  $('resume-load').addEventListener('click', () => {
    const id = $('resume-select').value;
    if (!id) return;
    adoptAudit({ audit_id: id, status: 'queued' });
    if (state.ready) pollAudit(state.pollEpoch);
  });

  // ---- Sliding indicator for grouped buttons --------------------------------
  // The pill is absolutely positioned (out of flow) so moving it never
  // reflows the page. Position is derived from the actually-selected button,
  // so the animation can never drift out of sync with the ARIA state.
  const pillGroups = [
    { root: document.querySelector('.mode-tabs'), attr: 'aria-selected' },
    { root: $('severity-filters'), attr: 'aria-pressed' },
  ].filter((g) => g.root);

  function placePills() {
    for (const { root, attr } of pillGroups) {
      const pill = root.querySelector('.slide-pill');
      if (!pill) continue;
      const active = [...root.children].find((el) => el.tagName === 'BUTTON' && el.getAttribute(attr) === 'true');
      if (!active) { pill.classList.remove('ready'); continue; }
      // offsetLeft/Top are relative to the offsetParent (the group), and work
      // for wrapped rows on narrow screens as well.
      pill.style.width = `${active.offsetWidth}px`;
      pill.style.height = `${active.offsetHeight}px`;
      pill.style.transform = `translate(${active.offsetLeft}px, ${active.offsetTop}px)`;
      pill.classList.add('ready');
    }
  }

  let pillFrame = 0;
  function schedulePills() {
    if (pillFrame) return;                 // coalesce repeated triggers into one frame
    pillFrame = requestAnimationFrame(() => { pillFrame = 0; placePills(); });
  }
  const pillObserver = new ResizeObserver(schedulePills);
  for (const { root } of pillGroups) {
    pillObserver.observe(root);
    root.querySelectorAll('button').forEach((b) => pillObserver.observe(b));
  }
  // Re-measure after fonts settle: Saira changes label widths on first paint.
  if (document.fonts?.ready) document.fonts.ready.then(schedulePills);
  window.addEventListener('resize', schedulePills, { passive: true });
  schedulePills();

  // ---- Menu expand / collapse ----------------------------------------------
  // Native <details> toggles instantly. Animate the body height between 0 and
  // its natural height, then release the inline height so dynamic content can
  // still grow. In-flight animations are cancelled so rapid clicks never
  // leave a stale height or a stuck state.
  const menuAnimations = new WeakMap();
  document.querySelectorAll('#advanced-options').forEach((details) => {
    const body = details.querySelector('.advanced-body');
    const summary = details.querySelector('summary');
    if (!body || !summary) return;
    summary.addEventListener('click', (event) => {
      if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) return; // keep native instant toggle
      event.preventDefault();
      const opening = !details.open;
      const existing = menuAnimations.get(body);
      if (existing) existing.cancel();
      details.open = true; // content must be in layout to measure
      const target = body.scrollHeight;
      const from = opening ? 0 : target;
      const to = opening ? target : 0;
      body.style.overflow = 'hidden';
      body.style.height = `${from}px`;
      const animation = body.animate(
        [{ height: `${from}px` }, { height: `${to}px` }],
        { duration: 180, easing: 'cubic-bezier(0.7,0,0.2,1)', fill: 'forwards' },
      );
      menuAnimations.set(body, animation);
      animation.finished.then(() => {
        if (menuAnimations.get(body) !== animation) return; // superseded by a newer click
        menuAnimations.delete(body);
        body.style.height = '';
        body.style.overflow = '';
        details.open = opening;
        schedulePills();
      }).catch(() => {}); // cancelled animation: a newer one owns the state
    });
  });

  window.addEventListener('beforeunload', () => { stopPolling(); if (state.imageUrl) URL.revokeObjectURL(state.imageUrl); });
  bootstrap();
})();
