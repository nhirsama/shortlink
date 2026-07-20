(() => {
  'use strict';

  const body = document.body;
  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));
  const isTrue = (value) => value === 'true' || value === '1';
  const canManageDomains = isTrue(body.dataset.canManageDomains);
  const canManageSettings = isTrue(body.dataset.canManageSettings);
  const canCreatePermanent = isTrue(body.dataset.canCreatePermanent);
  const turnstileSiteKey = body.dataset.turnstileSiteKey || '';
  const configuredMaxDays = Number.parseInt(body.dataset.maxExpirationDays || '', 10);
  const maxExpirationDays = Number.isFinite(configuredMaxDays) && configuredMaxDays > 0
    ? Math.min(configuredMaxDays, 365)
    : 365;

  const state = {
    links: [],
    domains: [],
    total: 0,
    page: 1,
    pageSize: 20,
    search: '',
    domainId: '',
    status: '',
    linksLoading: false,
    domainsLoading: false,
    linksError: '',
    domainsError: '',
    editingCode: null,
    editingLink: null,
    editingDomainId: null,
    resultLink: null,
    qrStyle: 'classic',
    qrCode: null,
    qrFallbackImage: null,
    turnstileWidget: null,
    turnstileToken: '',
    turnstileReady: null,
    confirmHandler: null,
    settingsLoaded: false,
    googleAPIKeyConfigured: false,
    clearGoogleAPIKey: false,
    urlHausAuthKeyConfigured: false,
    clearURLHausAuthKey: false,
    editingDomainRequiredPermission: '',
  };

  const dateFormatter = new Intl.DateTimeFormat('zh-CN', { dateStyle: 'medium', timeStyle: 'short' });
  const dayFormatter = new Intl.DateTimeFormat('zh-CN', { dateStyle: 'medium' });

  class APIError extends Error {
    constructor(message, status, retryAfter) {
      super(message);
      this.name = 'APIError';
      this.status = status;
      this.retryAfter = retryAfter;
    }
  }

  const parseRetryAfter = (value) => {
    if (!value) return 0;
    const seconds = Number.parseInt(value, 10);
    if (Number.isFinite(seconds)) return Math.max(0, seconds);
    const timestamp = Date.parse(value);
    return Number.isFinite(timestamp) ? Math.max(0, Math.ceil((timestamp - Date.now()) / 1000)) : 0;
  };

  const api = async (path, options = {}) => {
    const headers = {
      Accept: 'application/json',
      ...(options.body ? { 'Content-Type': 'application/json' } : {}),
      ...(options.headers || {}),
    };
    const response = await fetch(path, { credentials: 'same-origin', ...options, headers });
    if (response.status === 401) {
      window.location.assign('/login');
      throw new APIError('登录已过期', response.status, 0);
    }
    const data = response.status === 204 ? null : await response.json().catch(() => null);
    if (!response.ok) {
      const serverMessage = data?.error?.message || data?.message;
      let message = serverMessage || '请求失败';
      const retryAfter = parseRetryAfter(response.headers.get('Retry-After'));
      if (response.status === 429) {
        message = retryAfter > 0 ? `请求过于频繁，请在 ${retryAfter} 秒后重试` : '请求过于频繁，请稍后重试';
      }
      throw new APIError(message, response.status, retryAfter);
    }
    return data;
  };

  const refreshIcons = () => {
    if (window.lucide?.createIcons) window.lucide.createIcons();
  };

  const formatDate = (value) => {
    if (!value) return '—';
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? '—' : dateFormatter.format(date);
  };

  const formatDay = (value) => {
    if (!value) return '—';
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? '—' : dayFormatter.format(date);
  };

  const normalizeBaseURL = (value) => String(value || '').replace(/\/+$/, '');

  const domainHost = (value) => {
    const normalized = normalizeBaseURL(value);
    try {
      return new URL(normalized).host;
    } catch {
      return normalized.replace(/^https?:\/\//i, '');
    }
  };

  const asID = (value) => {
    const number = Number(value);
    return Number.isSafeInteger(number) ? number : value;
  };

  const linkByCode = (code) => state.links.find((link) => String(link.code) === String(code));
  const domainByID = (id) => state.domains.find((domain) => String(domain.id) === String(id));
  const linkIsExpired = (link) => Boolean(link?.is_expired ?? link?.expired);

  const copyText = async (value) => {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(value);
      return;
    }
    const input = document.createElement('textarea');
    input.value = value;
    input.setAttribute('readonly', '');
    input.style.position = 'fixed';
    input.style.opacity = '0';
    document.body.append(input);
    input.select();
    const copied = document.execCommand('copy');
    input.remove();
    if (!copied) throw new Error('copy failed');
  };

  let toastTimer = null;
  const showToast = (message, kind = 'success') => {
    const region = $('#toast-region');
    if (!region) return;
    region.replaceChildren();
    const toast = document.createElement('div');
    toast.className = `toast toast-${kind}`;
    toast.setAttribute('role', kind === 'error' ? 'alert' : 'status');
    toast.textContent = message;
    region.append(toast);
    window.clearTimeout(toastTimer);
    toastTimer = window.setTimeout(() => toast.remove(), 4200);
  };

  const setStateMessage = (prefix, text, retry = false) => {
    const textNode = $(`#${prefix}-state-text`);
    const stateNode = $(`#${prefix}-state`);
    const retryButton = $(`#retry-${prefix}`);
    if (!textNode || !stateNode) return;
    textNode.textContent = text;
    stateNode.hidden = !text;
    if (retryButton) retryButton.hidden = !retry;
  };

  const setCell = (row, className, label) => {
    const cell = document.createElement('td');
    cell.className = className;
    if (label) cell.dataset.label = label;
    row.append(cell);
    return cell;
  };

  const makeIconButton = (label, icon, action, value, extraClass = '') => {
    const button = document.createElement('button');
    button.type = 'button';
    button.className = `icon-button row-action ${extraClass}`.trim();
    button.dataset.action = action;
    button.dataset.value = value;
    button.title = label;
    button.setAttribute('aria-label', label);
    const iconNode = document.createElement('i');
    iconNode.dataset.lucide = icon;
    iconNode.setAttribute('aria-hidden', 'true');
    button.append(iconNode);
    return button;
  };

  const appendRowActions = (cell, ...buttons) => {
    const actions = document.createElement('div');
    actions.className = 'row-actions';
    actions.append(...buttons);
    cell.append(actions);
  };

  const statusBadge = (text, className) => {
    const badge = document.createElement('span');
    badge.className = `status ${className}`;
    badge.textContent = text;
    return badge;
  };

  const linkStatuses = (link) => {
    const statuses = [];
    if (link.domain_valid === false) statuses.push(['域名失效', 'status-invalid']);
    if (linkIsExpired(link)) statuses.push(['已过期', 'status-expired']);
    statuses.push(link.enabled ? ['启用', 'status-on'] : ['已停用', 'status-off']);
    return statuses;
  };

  const renderLinkRows = () => {
    const rows = document.createDocumentFragment();
    state.links.forEach((link) => {
      const row = document.createElement('tr');
      row.dataset.code = link.code;

      const linkCell = setCell(row, 'link-cell', '短链接');
      const linkContent = document.createElement('div');
      linkContent.className = 'link-cell-content';
      const shortLink = document.createElement('a');
      shortLink.className = 'short-code';
      shortLink.href = link.short_url || `${normalizeBaseURL(link.domain_base_url)}/${encodeURIComponent(link.code)}`;
      shortLink.target = '_blank';
      shortLink.rel = 'noreferrer';
      shortLink.textContent = link.code || '—';
      const copyButton = makeIconButton('复制完整链接', 'copy', 'copy-link', link.code, 'copy-icon-button');
      linkContent.append(shortLink, copyButton);
      linkCell.append(linkContent);
      if (link.expires_at) {
        const expiry = document.createElement('small');
        expiry.className = 'link-expiry';
        expiry.textContent = linkIsExpired(link) ? '已过期' : `有效至 ${formatDay(link.expires_at)}`;
        linkCell.append(expiry);
      } else {
        const permanent = document.createElement('small');
        permanent.className = 'link-expiry';
        permanent.textContent = '永久';
        linkCell.append(permanent);
      }

      const targetCell = setCell(row, 'target-cell', '目标地址');
      const targetLink = document.createElement('a');
      targetLink.href = link.target_url || '#';
      targetLink.target = '_blank';
      targetLink.rel = 'noreferrer';
      targetLink.textContent = link.target_url || '—';
      targetLink.title = link.target_url || '';
      targetCell.append(targetLink);

      const domainCell = setCell(row, 'domain-cell', '域名');
      domainCell.textContent = domainHost(link.domain_base_url) || '—';
      if (link.domain_valid === false) domainCell.classList.add('is-invalid');

      if (canManageDomains) {
        const ownerCell = setCell(row, 'owner-cell', '所有者');
        ownerCell.textContent = link.owner_username || '—';
      }

      const statusCell = setCell(row, 'status-cell', '状态');
      const statusGroup = document.createElement('div');
      statusGroup.className = 'status-group';
      linkStatuses(link).forEach(([text, className]) => statusGroup.append(statusBadge(text, className)));
      statusCell.append(statusGroup);

      const dateCell = setCell(row, 'date-cell', '更新时间');
      dateCell.textContent = formatDate(link.updated_at);

      const actionsCell = setCell(row, 'actions-cell', '操作');
      appendRowActions(actionsCell,
        makeIconButton('查看二维码', 'qr-code', 'show-qr', link.code),
        makeIconButton('编辑链接', 'pencil', 'edit-link', link.code),
        makeIconButton('删除链接', 'trash-2', 'delete-link', link.code, 'danger-action'),
      );
      rows.append(row);
    });
    const linksBody = $('#links-body');
    if (linksBody) linksBody.replaceChildren(rows);
    refreshIcons();
  };

  const hasLinkFilters = () => Boolean(state.search || state.domainId || state.status);

  const renderLinks = () => {
    renderLinkRows();
    const table = $('.link-table');
    const empty = $('#links-empty');
    const emptyTitle = $('#links-empty-title');
    const emptyCopy = $('#links-empty-copy');
    const emptyCreate = $('[data-empty-create]');
    const hasItems = state.links.length > 0;
    if (table) table.hidden = !hasItems;
    if (empty) empty.hidden = hasItems || state.linksLoading || Boolean(state.linksError);
    if (emptyTitle && emptyCopy && emptyCreate) {
      const filtered = hasLinkFilters();
      emptyTitle.textContent = filtered ? '没有匹配的链接' : '还没有短链接';
      emptyCopy.textContent = filtered ? '调整筛选条件后再试。' : '创建第一个短链接，它会立即出现在这里。';
      emptyCreate.hidden = filtered;
    }
    const total = Math.max(0, Number(state.total) || 0);
    const count = $('#link-count');
    if (count) count.textContent = `${total} 条链接`;
    const pagination = $('#links-pagination');
    const pages = Math.max(1, Math.ceil(total / state.pageSize));
    if (pagination) pagination.hidden = total === 0;
    const summary = $('#page-summary');
    const pageNumber = $('#page-number');
    if (summary) {
      const first = total === 0 ? 0 : (state.page - 1) * state.pageSize + 1;
      const last = Math.min(state.page * state.pageSize, total);
      summary.textContent = `${first}-${last} / 共 ${total} 条`;
    }
    if (pageNumber) pageNumber.textContent = `${state.page} / ${pages}`;
    const previous = $('#previous-page');
    const next = $('#next-page');
    if (previous) previous.disabled = state.page <= 1;
    if (next) next.disabled = state.page >= pages;
  };

  const populateDomainFilter = () => {
    const filter = $('#domain-filter');
    if (!filter) return;
    const current = String(state.domainId);
    filter.replaceChildren(new Option('全部域名', ''));
    state.domains.forEach((domain) => {
      const option = new Option(domainHost(domain.base_url), String(domain.id));
      if (!domain.enabled) option.textContent += '（已停用）';
      filter.append(option);
    });
    if (current && !state.domains.some((domain) => String(domain.id) === current)) state.domainId = '';
    filter.value = state.domainId;
  };

  const usableDomains = () => state.domains.filter((domain) => domain.enabled && !domain.deleted_at);

  const populateLinkDomainSelect = (selectedID = '') => {
    const select = $('#link-domain');
    if (!select) return;
    const domains = usableDomains();
    select.replaceChildren();
    if (domains.length === 0) {
      select.append(new Option('暂无可用域名', ''));
      select.disabled = true;
      return;
    }
    select.disabled = false;
    domains.forEach((domain) => {
      const suffix = ['admin', 'admins'].includes(domain.access_scope) ? '（仅管理员）' : '';
      select.append(new Option(`${domainHost(domain.base_url)}${suffix}`, String(domain.id)));
    });
    if (selectedID && domains.some((domain) => String(domain.id) === String(selectedID))) {
      select.value = String(selectedID);
    } else {
      select.value = String(domains[0].id);
    }
    updateShortURLPreview();
  };

  const updateShortURLPreview = () => {
    const preview = $('#short-url-preview');
    const select = $('#link-domain');
    if (!preview || !select) return;
    const domain = domainByID(select.value);
    preview.replaceChildren();
    if (!domain) {
      preview.textContent = '选择域名后生成短链接';
      return;
    }
    preview.append(document.createTextNode(`${normalizeBaseURL(domain.base_url)}/`));
    const code = document.createElement('span');
    code.textContent = '自动生成短码';
    preview.append(code);
  };

  const setExpirationUI = () => {
    const mode = $('input[name="expiration_mode"]:checked')?.value || 'limited';
    const field = $('#expiration-days-field');
    const input = $('#expiration-days');
    if (field) field.hidden = mode === 'permanent';
    if (input) {
      input.max = String(maxExpirationDays);
      input.required = mode !== 'permanent';
      input.disabled = mode === 'permanent';
    }
  };

  const expirationPayload = () => {
    const mode = $('input[name="expiration_mode"]:checked')?.value || 'limited';
    if (canCreatePermanent && mode === 'permanent') return { permanent: true };
    const days = Number.parseInt($('#expiration-days')?.value || '', 10);
    return { expires_in_days: days };
  };

  const resetLinkTurnstile = () => {
    state.turnstileToken = '';
    if (state.turnstileWidget !== null && window.turnstile?.reset) {
      try { window.turnstile.reset(state.turnstileWidget); } catch { /* widget may already be gone */ }
    }
    const status = $('#link-verification-status');
    if (status) status.textContent = '';
  };

  const setLinkSubmitState = () => {
    const submit = $('#submit-link');
    if (!submit) return;
    const creating = state.editingCode === null;
    const hasDomain = Boolean($('#link-domain')?.value);
    const verificationReady = !creating || !turnstileSiteKey || Boolean(state.turnstileToken);
    submit.disabled = !hasDomain || !verificationReady;
  };

  const loadTurnstile = () => {
    if (!turnstileSiteKey || window.turnstile) return Promise.resolve(window.turnstile);
    if (state.turnstileReady) return state.turnstileReady;
    state.turnstileReady = new Promise((resolve, reject) => {
      const callbackName = '__shortlinkTurnstileReady';
      const timeout = window.setTimeout(() => reject(new Error('verification timeout')), 12000);
      window[callbackName] = () => {
        window.clearTimeout(timeout);
        resolve(window.turnstile);
        delete window[callbackName];
      };
      const script = document.createElement('script');
      script.src = `https://challenges.cloudflare.com/turnstile/v0/api.js?onload=${callbackName}&render=explicit`;
      script.async = true;
      script.defer = true;
      script.onerror = () => {
        window.clearTimeout(timeout);
        reject(new Error('verification script failed'));
      };
      document.head.append(script);
    });
    return state.turnstileReady;
  };

  const renderLinkTurnstile = async () => {
    const verification = $('#link-verification');
    const container = $('#link-turnstile');
    if (!verification || !container || state.editingCode !== null || !turnstileSiteKey) {
      if (verification) verification.hidden = true;
      return;
    }
    verification.hidden = false;
    setLinkSubmitState();
    const status = $('#link-verification-status');
    try {
      const turnstile = await loadTurnstile();
      if (!turnstile?.render) throw new Error('verification unavailable');
      const callbacks = {
        sitekey: turnstileSiteKey,
        action: 'create_link',
        size: 'flexible',
        callback(token) {
          state.turnstileToken = token;
          if (status) status.textContent = '';
          setLinkSubmitState();
        },
        'expired-callback'() {
          state.turnstileToken = '';
          if (status) status.textContent = '验证已过期，请重新完成验证';
          setLinkSubmitState();
        },
        'error-callback'() {
          state.turnstileToken = '';
          if (status) status.textContent = '验证加载失败，请刷新页面重试';
          setLinkSubmitState();
        },
      };
      if (state.turnstileWidget === null) {
        state.turnstileWidget = turnstile.render(container, callbacks);
      } else {
        turnstile.reset(state.turnstileWidget);
      }
    } catch {
      if (status) status.textContent = '验证加载失败，请刷新页面重试';
      setLinkSubmitState();
    }
  };

  const showLinkForm = (link = null) => {
    const dialog = $('#link-dialog');
    if (!dialog) return;
    state.editingCode = link?.code ?? null;
    state.editingLink = link;
    $('#link-dialog-kicker').textContent = link ? '编辑链接' : '新链接';
    $('#link-dialog-title').textContent = link ? '编辑短链接' : '新建短链接';
    $('#submit-link').textContent = link ? '保存修改' : '创建链接';
    $('#target-url').value = link?.target_url || '';
    $('#link-enabled').checked = link?.enabled ?? true;
    $('#link-form-error').hidden = true;
    $('#link-form-error').textContent = '';
    populateLinkDomainSelect(link?.domain_id || '');
    const currentDomainSelectable = !link || usableDomains().some((domain) => String(domain.id) === String(link.domain_id));
    if (link && !currentDomainSelectable && $('#link-domain')) {
      const select = $('#link-domain');
      const message = link.domain_valid === false ? '原域名已失效，请重新选择' : '当前域名不可再选，请选择新域名';
      const invalidOption = new Option(message, '');
      invalidOption.disabled = true;
      invalidOption.selected = true;
      select.prepend(invalidOption);
      updateShortURLPreview();
    }
    const expirationMode = link?.expires_at ? 'limited' : (canCreatePermanent ? 'permanent' : 'limited');
    const modeInput = $(`input[name="expiration_mode"][value="${expirationMode}"]`);
    if (modeInput) modeInput.checked = true;
    const daysInput = $('#expiration-days');
    if (daysInput) {
      const remaining = link?.expires_at ? Math.ceil((new Date(link.expires_at).getTime() - Date.now()) / 86400000) : 30;
      daysInput.value = String(Math.max(1, Math.min(maxExpirationDays, Number.isFinite(remaining) ? remaining : 30)));
    }
    setExpirationUI();
    resetLinkTurnstile();
    setLinkSubmitState();
    dialog.showModal();
    window.setTimeout(() => $('#target-url')?.focus(), 20);
    renderLinkTurnstile();
  };

  const copyShortLink = async (link, button = null) => {
    try {
      await copyText(link.short_url);
      if (button) {
        button.classList.add('is-copied');
        window.setTimeout(() => button.isConnected && button.classList.remove('is-copied'), 1600);
      }
      showToast('短链接已复制');
    } catch {
      showToast('复制失败，请手动复制链接', 'error');
    }
  };

  const QR_PRESETS = {
    classic: {
      dotsOptions: { color: '#18212b', type: 'square' },
      cornersSquareOptions: { color: '#18212b', type: 'square' },
      cornersDotOptions: { color: '#18212b', type: 'square' },
    },
    rounded: {
      dotsOptions: { color: '#2868d7', type: 'rounded' },
      cornersSquareOptions: { color: '#1d52b2', type: 'extra-rounded' },
      cornersDotOptions: { color: '#1d52b2', type: 'dot' },
    },
    dots: {
      dotsOptions: { color: '#207a52', type: 'dots' },
      cornersSquareOptions: { color: '#17633f', type: 'dot' },
      cornersDotOptions: { color: '#17633f', type: 'dot' },
    },
    brand: {
      dotsOptions: { color: '#167da9', type: 'classy-rounded' },
      cornersSquareOptions: { color: '#0e6289', type: 'extra-rounded' },
      cornersDotOptions: { color: '#0e6289', type: 'dot' },
    },
  };

  const qrOptions = (style, data) => ({
    width: 512,
    height: 512,
    type: 'svg',
    data,
    margin: 56,
    qrOptions: { errorCorrectionLevel: 'H' },
    backgroundOptions: { color: '#ffffff' },
    imageOptions: { hideBackgroundDots: true, imageSize: 0.18, margin: 4 },
    ...(QR_PRESETS[style] || QR_PRESETS.classic),
  });

  const renderQRCode = () => {
    const preview = $('#qr-preview');
    const error = $('#qr-error');
    const link = state.resultLink;
    if (!preview || !link) return;
    if (error) error.textContent = '';
    const data = link.short_url || '';
    if (!data) {
      if (error) error.textContent = '短链接地址不可用';
      return;
    }
    if (!window.QRCodeStyling) {
      if (state.qrFallbackImage) state.qrFallbackImage.remove();
      state.qrFallbackImage = null;
      if (link.qr_url) {
        const image = document.createElement('img');
        image.className = 'qr-fallback-image';
        image.alt = '短链接二维码';
        image.src = `${link.qr_url}?v=${Date.now()}`;
        preview.replaceChildren(image);
        state.qrFallbackImage = image;
      } else if (error) {
        error.textContent = '二维码组件加载失败，请刷新页面重试';
      }
      return;
    }
    try {
      if (!state.qrCode) {
        state.qrCode = new window.QRCodeStyling(qrOptions(state.qrStyle, data));
        preview.replaceChildren();
        state.qrCode.append(preview);
      } else {
        state.qrCode.update(qrOptions(state.qrStyle, data));
      }
    } catch {
      if (error) error.textContent = '二维码生成失败，请重试';
    }
  };

  const showQRCode = (link) => {
    const dialog = $('#qr-dialog');
    if (!dialog) return;
    state.resultLink = link;
    $('#result-url').href = link.short_url || '#';
    $('#result-url').textContent = link.short_url || '—';
    $('#result-target').textContent = link.target_url || '';
    $('#copy-feedback').textContent = '';
    const selected = $(`input[name="qr_style"][value="${state.qrStyle}"]`);
    if (selected) selected.checked = true;
    dialog.showModal();
    renderQRCode();
  };

  const downloadQRCode = async (extension) => {
    if (!state.resultLink) return;
    const name = `shortlink-${state.resultLink.code || 'code'}-${state.qrStyle}`;
    try {
      if (state.qrCode?.download) {
        await state.qrCode.download({ name, extension });
        return;
      }
      if (state.resultLink.qr_url) {
        const anchor = document.createElement('a');
        anchor.href = state.resultLink.qr_url;
        anchor.download = `${name}.png`;
        anchor.click();
        return;
      }
      throw new Error('QR unavailable');
    } catch {
      showToast('二维码下载失败，请重试', 'error');
    }
  };

  const openConfirm = ({ title, message, confirmLabel = '确认', danger = true, onConfirm }) => {
    const dialog = $('#confirm-dialog');
    if (!dialog) return;
    state.confirmHandler = onConfirm;
    $('#confirm-title').textContent = title;
    $('#confirm-message').textContent = message;
    $('#confirm-action').textContent = confirmLabel;
    $('#confirm-action').classList.toggle('button-danger', danger);
    $('#confirm-error').hidden = true;
    $('#confirm-error').textContent = '';
    dialog.showModal();
  };

  const deleteLink = (link) => {
    openConfirm({
      title: '删除短链接？',
      message: `删除 ${link.code} 后将无法恢复，公开地址会立即失效。`,
      confirmLabel: '删除链接',
      onConfirm: async () => {
        await api(`/api/links/${encodeURIComponent(link.code)}`, { method: 'DELETE' });
        showToast('短链接已删除');
        if (state.links.length === 1 && state.page > 1) state.page -= 1;
        await loadLinks();
      },
    });
  };

  const renderDomainRows = () => {
    const bodyNode = $('#domains-body');
    if (!bodyNode) return;
    const rows = document.createDocumentFragment();
    state.domains.forEach((domain) => {
      const row = document.createElement('tr');
      row.dataset.id = domain.id;
      const baseCell = setCell(row, 'domain-base-cell', '域名');
      const baseLine = document.createElement('div');
      baseLine.className = 'domain-base-line';
      const baseLink = document.createElement('a');
      baseLink.href = normalizeBaseURL(domain.base_url) || '#';
      baseLink.target = '_blank';
      baseLink.rel = 'noreferrer';
      baseLink.textContent = domainHost(domain.base_url) || '—';
      baseLine.append(baseLink);
      if (domain.is_primary) {
        const badge = document.createElement('span');
        badge.className = 'primary-domain-badge';
        badge.textContent = '主域名';
        baseLine.append(badge);
      }
      baseCell.append(baseLine);
      const scopeCell = setCell(row, 'scope-cell', '使用权限');
      scopeCell.textContent = ['admin', 'admins'].includes(domain.access_scope) ? '仅管理员' : '所有用户';
      const statusCell = setCell(row, 'status-cell', '状态');
      statusCell.append(statusBadge(domain.enabled ? '启用' : '已停用', domain.enabled ? 'status-on' : 'status-off'));
      const countCell = setCell(row, 'count-cell', '关联链接');
      countCell.textContent = String(domain.link_count ?? 0);
      const zoneCell = setCell(row, 'zone-cell', 'Cloudflare Zone ID');
      zoneCell.textContent = domain.cloudflare_zone_id || '—';
      const actions = setCell(row, 'actions-cell', '操作');
      appendRowActions(actions,
        makeIconButton('编辑域名', 'pencil', 'edit-domain', domain.id),
        makeIconButton('删除域名', 'trash-2', 'delete-domain', domain.id, 'danger-action'),
      );
      rows.append(row);
    });
    bodyNode.replaceChildren(rows);
    const table = $('.domain-table');
    const empty = $('#domains-empty');
    if (table) table.hidden = state.domains.length === 0;
    if (empty) empty.hidden = state.domains.length !== 0 || state.domainsLoading || Boolean(state.domainsError);
    refreshIcons();
  };

  const loadDomains = async () => {
    const stateNode = $('#domains-state');
    state.domainsLoading = true;
    state.domainsError = '';
    if (stateNode) stateNode.hidden = false;
    setStateMessage('domains', '正在加载…');
    try {
      const data = await api('/api/domains');
      state.domains = Array.isArray(data) ? data : (data?.items || []);
      populateDomainFilter();
      populateLinkDomainSelect($('#link-domain')?.value || '');
      renderDomainRows();
      if (state.domains.length > 0) setStateMessage('domains', '');
    } catch (error) {
      state.domainsError = error.message;
      setStateMessage('domains', error.message, true);
      renderDomainRows();
    } finally {
      state.domainsLoading = false;
      renderLinks();
    }
  };

  const loadLinks = async () => {
    state.linksLoading = true;
    state.linksError = '';
    setStateMessage('links', '正在加载…');
    renderLinks();
    const params = new URLSearchParams({
      page: String(state.page),
      page_size: String(state.pageSize),
    });
    if (state.search) params.set('search', state.search);
    if (state.domainId) params.set('domain_id', state.domainId);
    if (state.status) params.set('status', state.status);
    try {
      const data = await api(`/api/links?${params.toString()}`);
      state.links = data?.items || [];
      state.total = Number(data?.total ?? state.links.length);
      state.page = Number(data?.page ?? state.page);
      state.pageSize = Number(data?.page_size ?? state.pageSize);
      setStateMessage('links', '');
      renderLinks();
    } catch (error) {
      state.links = [];
      state.total = 0;
      state.linksError = error.message;
      setStateMessage('links', error.message, true);
      renderLinks();
    } finally {
      state.linksLoading = false;
      renderLinks();
    }
  };

  const showDomainForm = (domain = null) => {
    const dialog = $('#domain-dialog');
    if (!dialog) return;
    state.editingDomainId = domain?.id ?? null;
    state.editingDomainRequiredPermission = domain?.required_permission || '';
    $('#domain-dialog-kicker').textContent = domain ? '编辑域名' : '新域名';
    $('#domain-dialog-title').textContent = domain ? '编辑域名' : '添加域名';
    $('#submit-domain').textContent = domain ? '保存修改' : '添加域名';
    $('#domain-base-url').value = domain?.base_url || '';
    $('#cloudflare-zone-id').value = domain?.cloudflare_zone_id || '';
    $('#domain-enabled').checked = domain?.enabled ?? true;
    $('#domain-primary').checked = domain?.is_primary ?? false;
    $('#domain-primary').disabled = Boolean(domain?.is_primary);
    const scopeValue = ['admin', 'admins'].includes(domain?.access_scope) ? 'admin' : 'public';
    const scope = $(`input[name="access_scope"][value="${scopeValue}"]`);
    if (scope) scope.checked = true;
    syncDomainAvailabilityControls();
    $('#domain-form-error').hidden = true;
    $('#domain-form-error').textContent = '';
    dialog.showModal();
    window.setTimeout(() => $('#domain-base-url')?.focus(), 20);
  };

  const syncDomainAvailabilityControls = () => {
    const primary = $('#domain-primary');
    const enabled = $('#domain-enabled');
    if (!primary || !enabled) return;
    if (primary.checked) enabled.checked = true;
    enabled.disabled = primary.checked;
  };

  const deleteDomain = (domain) => {
    const count = Number(domain.link_count) || 0;
    const linkWarning = count > 0
      ? `删除后，${count} 条已有短链接会保留，但会显示“域名失效”，需要迁移到其他域名才能恢复。`
      : '删除后该域名将不能再用于创建短链接。';
    const primaryWarning = domain.is_primary
      ? ' 系统会自动选择另一个已启用域名作为主域名。'
      : '';
    openConfirm({
      title: '删除域名？',
      message: `${domainHost(domain.base_url)}。${linkWarning}${primaryWarning}`,
      confirmLabel: count > 0 ? '确认删除并保留链接' : '删除域名',
      onConfirm: async () => {
        const replacement = domain.is_primary
          ? state.domains
            .filter((candidate) => candidate.id !== domain.id && candidate.enabled && !candidate.deleted_at)
            .sort((left, right) => Number(left.id) - Number(right.id))[0]
          : null;
        await api(`/api/admin/domains/${encodeURIComponent(domain.id)}`, { method: 'DELETE' });
        showToast('域名已删除');
        if (replacement?.base_url) {
          window.location.assign(normalizeBaseURL(replacement.base_url));
          return;
        }
        await loadDomains();
        await loadLinks();
      },
    });
  };

  const renderGoogleAPIKeyState = () => {
    const input = $('#url-safety-google-api-key');
    const status = $('#url-safety-google-api-key-status');
    const clearButton = $('#clear-url-safety-google-api-key');
    if (!input || !status || !clearButton) return;
    const hasNewKey = input.value.trim() !== '';
    status.classList.toggle('is-configured', !state.clearGoogleAPIKey && !hasNewKey && state.googleAPIKeyConfigured);
    status.classList.toggle('is-pending', state.clearGoogleAPIKey || hasNewKey);
    if (hasNewKey) status.textContent = state.googleAPIKeyConfigured ? '保存后替换当前密钥' : '保存后启用';
    else if (state.clearGoogleAPIKey) status.textContent = '保存后清除';
    else status.textContent = state.googleAPIKeyConfigured ? '已配置' : '未配置';
    input.placeholder = state.googleAPIKeyConfigured && !state.clearGoogleAPIKey
      ? '留空以保留当前密钥'
      : '输入 API 密钥';
    clearButton.disabled = !state.googleAPIKeyConfigured && !hasNewKey;
  };

  const clearGoogleAPIKey = () => {
    const input = $('#url-safety-google-api-key');
    if (!input) return;
    input.value = '';
    state.clearGoogleAPIKey = state.googleAPIKeyConfigured;
    renderGoogleAPIKeyState();
    input.focus();
  };

  const renderURLHausAuthKeyState = () => {
    const input = $('#url-safety-urlhaus-auth-key');
    const status = $('#url-safety-urlhaus-auth-key-status');
    const clearButton = $('#clear-url-safety-urlhaus-auth-key');
    if (!input || !status || !clearButton) return;
    const hasNewKey = input.value.trim() !== '';
    status.classList.toggle('is-configured', !state.clearURLHausAuthKey && !hasNewKey && state.urlHausAuthKeyConfigured);
    status.classList.toggle('is-pending', state.clearURLHausAuthKey || hasNewKey);
    if (hasNewKey) status.textContent = state.urlHausAuthKeyConfigured ? '保存后替换当前密钥' : '保存后启用';
    else if (state.clearURLHausAuthKey) status.textContent = '保存后清除';
    else status.textContent = state.urlHausAuthKeyConfigured ? '已配置' : '未配置';
    input.placeholder = state.urlHausAuthKeyConfigured && !state.clearURLHausAuthKey
      ? '留空以保留当前密钥'
      : '输入 Auth-Key';
    clearButton.disabled = !state.urlHausAuthKeyConfigured && !hasNewKey;
  };

  const clearURLHausAuthKey = () => {
    const input = $('#url-safety-urlhaus-auth-key');
    if (!input) return;
    input.value = '';
    state.clearURLHausAuthKey = state.urlHausAuthKeyConfigured;
    if (state.urlHausAuthKeyConfigured) $('#url-safety-urlhaus-enabled').checked = false;
    renderURLHausAuthKeyState();
    input.focus();
  };

  const loadSettings = async () => {
    const loading = $('#settings-loading');
    if (!loading || state.settingsLoaded) return;
    loading.hidden = false;
    try {
      const data = await api('/api/admin/settings');
      const settings = data?.settings || data || {};
      $('#registration-enabled').checked = Boolean(settings.registration_enabled);
      $('#rate-limit-global').value = settings.rate_limit_global_per_minute ?? '';
      $('#rate-limit-login').value = settings.rate_limit_login_per_minute ?? '';
      $('#rate-limit-register').value = settings.rate_limit_register_per_hour ?? '';
      $('#rate-limit-link-create').value = settings.rate_limit_link_create_per_minute ?? '';
      $('#rate-limit-write').value = settings.rate_limit_write_per_minute ?? '';
      $('#cleanup-hour').value = settings.cleanup_hour ?? 0;
      $('#cloudflare-edge-ttl').value = settings.cloudflare_edge_ttl_seconds ?? 300;
      $('#proxy-route-allowed-cidrs').value = settings.proxy_route_allowed_cidrs ?? '';
      $('#url-safety-enabled').checked = settings.url_safety_enabled !== false;
      $('#url-safety-fail-closed').checked = settings.url_safety_fail_closed !== false;
      $('#url-safety-block-private-hosts').checked = settings.url_safety_block_private_hosts !== false;
      $('#url-safety-blocked-hosts').value = settings.url_safety_blocked_hosts ?? '';
      $('#url-safety-urlhaus-enabled').checked = Boolean(settings.url_safety_urlhaus_enabled);
      $('#url-safety-google-api-key').value = '';
      state.googleAPIKeyConfigured = Boolean(settings.url_safety_google_api_key_configured);
      state.clearGoogleAPIKey = false;
      renderGoogleAPIKeyState();
      $('#url-safety-urlhaus-auth-key').value = '';
      state.urlHausAuthKeyConfigured = Boolean(settings.url_safety_urlhaus_auth_key_configured);
      state.clearURLHausAuthKey = false;
      renderURLHausAuthKeyState();
      state.settingsLoaded = true;
      $('#settings-error').hidden = true;
    } catch (error) {
      $('#settings-error').hidden = false;
      $('#settings-error').textContent = error.message;
    } finally {
      loading.hidden = true;
    }
  };

  const saveSettings = async (event) => {
    event.preventDefault();
    const button = $('#save-settings');
    const feedback = $('#settings-feedback');
    const errorNode = $('#settings-error');
    button.disabled = true;
    errorNode.hidden = true;
    feedback.textContent = '';
    const payload = {
      registration_enabled: $('#registration-enabled').checked,
      rate_limit_global_per_minute: Number($('#rate-limit-global').value),
      rate_limit_login_per_minute: Number($('#rate-limit-login').value),
      rate_limit_register_per_hour: Number($('#rate-limit-register').value),
      rate_limit_link_create_per_minute: Number($('#rate-limit-link-create').value),
      rate_limit_write_per_minute: Number($('#rate-limit-write').value),
      cleanup_hour: Number($('#cleanup-hour').value),
      cloudflare_edge_ttl_seconds: Number($('#cloudflare-edge-ttl').value),
      proxy_route_allowed_cidrs: $('#proxy-route-allowed-cidrs').value.trim(),
      url_safety_enabled: $('#url-safety-enabled').checked,
      url_safety_fail_closed: $('#url-safety-fail-closed').checked,
      url_safety_block_private_hosts: $('#url-safety-block-private-hosts').checked,
      url_safety_blocked_hosts: $('#url-safety-blocked-hosts').value.trim(),
      url_safety_urlhaus_enabled: $('#url-safety-urlhaus-enabled').checked,
    };
    const googleAPIKey = $('#url-safety-google-api-key').value.trim();
    if (googleAPIKey) payload.url_safety_google_api_key = googleAPIKey;
    else if (state.clearGoogleAPIKey) payload.url_safety_google_api_key = '';
    const urlHausAuthKey = $('#url-safety-urlhaus-auth-key').value.trim();
    if (urlHausAuthKey) payload.url_safety_urlhaus_auth_key = urlHausAuthKey;
    else if (state.clearURLHausAuthKey) payload.url_safety_urlhaus_auth_key = '';
    try {
      await api('/api/admin/settings', { method: 'PUT', body: JSON.stringify(payload) });
      feedback.textContent = '已保存';
      showToast('设置已保存');
      state.settingsLoaded = false;
      await loadSettings();
    } catch (error) {
      errorNode.hidden = false;
      errorNode.textContent = error.message;
    } finally {
      button.disabled = false;
    }
  };

  const submitLink = async (event) => {
    event.preventDefault();
    const submit = $('#submit-link');
    const errorNode = $('#link-form-error');
    const isEditing = state.editingCode !== null;
    const domainID = $('#link-domain')?.value;
    if (!domainID) {
      errorNode.hidden = false;
      errorNode.textContent = '请选择一个可用域名';
      return;
    }
    if (!isEditing && turnstileSiteKey && !state.turnstileToken) {
      errorNode.hidden = false;
      errorNode.textContent = '请先完成安全验证';
      return;
    }
    submit.disabled = true;
    errorNode.hidden = true;
    const payload = {
      target_url: $('#target-url').value.trim(),
      enabled: $('#link-enabled').checked,
      domain_id: asID(domainID),
      ...expirationPayload(),
    };
    if (!isEditing && turnstileSiteKey) payload.turnstile_token = state.turnstileToken;
    const path = isEditing ? `/api/links/${encodeURIComponent(state.editingCode)}` : '/api/links';
    const submitLabel = isEditing ? '保存修改' : '创建链接';
    submit.textContent = '正在检查…';
    try {
      const data = await api(path, {
        method: isEditing ? 'PUT' : 'POST',
        body: JSON.stringify(payload),
      });
      $('#link-dialog').close();
      showToast(isEditing ? '短链接已更新' : '短链接已创建');
      if (!isEditing) state.page = 1;
      await loadLinks();
      if (!isEditing && data) showQRCode(data);
    } catch (error) {
      errorNode.hidden = false;
      errorNode.textContent = error.message;
      if (!isEditing && turnstileSiteKey) resetLinkTurnstile();
    } finally {
      submit.textContent = submitLabel;
      setLinkSubmitState();
    }
  };

  const submitDomain = async (event) => {
    event.preventDefault();
    const submit = $('#submit-domain');
    const errorNode = $('#domain-form-error');
    submit.disabled = true;
    errorNode.hidden = true;
    const scope = $('input[name="access_scope"]:checked')?.value || 'public';
    const payload = {
      base_url: normalizeBaseURL($('#domain-base-url').value.trim()),
      access_scope: scope,
      enabled: $('#domain-enabled').checked,
      is_primary: $('#domain-primary').checked,
      cloudflare_zone_id: $('#cloudflare-zone-id').value.trim(),
    };
    if (scope === 'admin' && state.editingDomainRequiredPermission) {
      payload.required_permission = state.editingDomainRequiredPermission;
    }
    const path = state.editingDomainId === null
      ? '/api/admin/domains'
      : `/api/admin/domains/${encodeURIComponent(state.editingDomainId)}`;
    try {
      const saved = await api(path, { method: state.editingDomainId === null ? 'POST' : 'PUT', body: JSON.stringify(payload) });
      $('#domain-dialog').close();
      showToast(state.editingDomainId === null ? '域名已添加' : '域名已更新');
      if (saved?.is_primary && saved.base_url && new URL(saved.base_url).origin !== window.location.origin) {
        window.location.assign(normalizeBaseURL(saved.base_url));
        return;
      }
      await loadDomains();
      await loadLinks();
    } catch (error) {
      errorNode.hidden = false;
      errorNode.textContent = error.message;
    } finally {
      submit.disabled = false;
    }
  };

  const setView = (view) => {
    $$('[data-view]').forEach((section) => { section.hidden = section.dataset.view !== view; });
    $$('[data-view-target]').forEach((button) => {
      const selected = button.dataset.viewTarget === view;
      button.classList.toggle('is-active', selected);
      if (selected) button.setAttribute('aria-current', 'page');
      else button.removeAttribute('aria-current');
    });
    if (view === 'domains' && canManageDomains) loadDomains();
    if (view === 'settings' && canManageSettings) loadSettings();
    if (window.location.hash !== `#${view}`) history.replaceState(null, '', `#${view}`);
  };

  const debounce = (callback, delay) => {
    let timer = null;
    return (...args) => {
      window.clearTimeout(timer);
      timer = window.setTimeout(() => callback(...args), delay);
    };
  };

  const setupEvents = () => {
    $$('[data-view-target]').forEach((button) => button.addEventListener('click', () => setView(button.dataset.viewTarget)));
    $('#new-link-button')?.addEventListener('click', () => showLinkForm());
    $('[data-empty-create]')?.addEventListener('click', () => showLinkForm());
    $('#search-input')?.addEventListener('input', debounce((event) => {
      state.search = event.target.value.trim();
      state.page = 1;
      loadLinks();
    }, 280));
    $('#domain-filter')?.addEventListener('change', (event) => {
      state.domainId = event.target.value;
      state.page = 1;
      loadLinks();
    });
    $('#status-filter')?.addEventListener('click', (event) => {
      const button = event.target.closest('button[data-status]');
      if (!button) return;
      state.status = button.dataset.status;
      $$('button[data-status]', $('#status-filter')).forEach((item) => item.setAttribute('aria-pressed', String(item === button)));
      state.page = 1;
      loadLinks();
    });
    $('#page-size')?.addEventListener('change', (event) => {
      state.pageSize = Number(event.target.value) || 20;
      state.page = 1;
      loadLinks();
    });
    $('#previous-page')?.addEventListener('click', () => {
      if (state.page > 1) { state.page -= 1; loadLinks(); }
    });
    $('#next-page')?.addEventListener('click', () => {
      const pages = Math.max(1, Math.ceil(state.total / state.pageSize));
      if (state.page < pages) { state.page += 1; loadLinks(); }
    });
    $('#retry-links')?.addEventListener('click', loadLinks);
    $('#retry-domains')?.addEventListener('click', loadDomains);
    $('#link-domain')?.addEventListener('change', () => { updateShortURLPreview(); setLinkSubmitState(); });
    $('#expiration-mode')?.addEventListener('change', setExpirationUI);
    $('#link-form')?.addEventListener('submit', submitLink);
    $('#new-domain-button')?.addEventListener('click', () => showDomainForm());
    $('[data-empty-domain-create]')?.addEventListener('click', () => showDomainForm());
    $('#domain-primary')?.addEventListener('change', syncDomainAvailabilityControls);
    $('#domain-form')?.addEventListener('submit', submitDomain);
    $('#settings-form')?.addEventListener('submit', saveSettings);
    $('#url-safety-google-api-key')?.addEventListener('input', () => {
      if ($('#url-safety-google-api-key').value.trim()) state.clearGoogleAPIKey = false;
      renderGoogleAPIKeyState();
    });
    $('#clear-url-safety-google-api-key')?.addEventListener('click', clearGoogleAPIKey);
    $('#url-safety-urlhaus-auth-key')?.addEventListener('input', () => {
      if ($('#url-safety-urlhaus-auth-key').value.trim()) state.clearURLHausAuthKey = false;
      renderURLHausAuthKeyState();
    });
    $('#clear-url-safety-urlhaus-auth-key')?.addEventListener('click', clearURLHausAuthKey);
    $('#copy-link')?.addEventListener('click', async () => {
      if (!state.resultLink) return;
      try {
        await copyText(state.resultLink.short_url);
        $('#copy-feedback').textContent = '已复制';
      } catch {
        $('#copy-feedback').textContent = '请手动复制链接';
      }
    });
    $('#download-qr-png')?.addEventListener('click', () => downloadQRCode('png'));
    $('#download-qr-svg')?.addEventListener('click', () => downloadQRCode('svg'));
    $$('input[name="qr_style"]').forEach((input) => input.addEventListener('change', () => {
      state.qrStyle = input.value;
      renderQRCode();
    }));
    $('#confirm-action')?.addEventListener('click', async () => {
      if (!state.confirmHandler) return;
      const button = $('#confirm-action');
      const errorNode = $('#confirm-error');
      button.disabled = true;
      errorNode.hidden = true;
      try {
        await state.confirmHandler();
        $('#confirm-dialog').close();
        state.confirmHandler = null;
      } catch (error) {
        errorNode.hidden = false;
        errorNode.textContent = error.message;
      } finally {
        button.disabled = false;
      }
    });
    $$('[data-close-link]').forEach((button) => button.addEventListener('click', () => $('#link-dialog').close()));
    $$('[data-close-domain]').forEach((button) => button.addEventListener('click', () => $('#domain-dialog')?.close()));
    $('[data-close-confirm]')?.addEventListener('click', () => $('#confirm-dialog').close());
    $('[data-close-qr]')?.addEventListener('click', () => $('#qr-dialog').close());
    $$('.dialog').forEach((dialog) => dialog.addEventListener('click', (event) => {
      if (event.target === dialog) dialog.close();
    }));
    $('#links-body')?.addEventListener('click', (event) => {
      const button = event.target.closest('button[data-action]');
      if (!button) return;
      const link = linkByCode(button.dataset.value);
      if (!link) return;
      if (button.dataset.action === 'copy-link') copyShortLink(link, button);
      if (button.dataset.action === 'show-qr') showQRCode(link);
      if (button.dataset.action === 'edit-link') showLinkForm(link);
      if (button.dataset.action === 'delete-link') deleteLink(link);
    });
    $('#domains-body')?.addEventListener('click', (event) => {
      const button = event.target.closest('button[data-action]');
      if (!button) return;
      const domain = domainByID(button.dataset.value);
      if (!domain) return;
      if (button.dataset.action === 'edit-domain') showDomainForm(domain);
      if (button.dataset.action === 'delete-domain') deleteDomain(domain);
    });
    $('#link-dialog')?.addEventListener('close', resetLinkTurnstile);
  };

  const initialize = async () => {
    refreshIcons();
    const role = $('#account-role');
    if (role) {
      const roleMap = { admin: '管理员', user: '用户', owner: '管理员' };
      role.textContent = roleMap[body.dataset.role] || role.textContent || '用户';
    }
    setupEvents();
    setExpirationUI();
    setStateMessage('links', '正在加载…');
    await loadDomains();
    await loadLinks();
    const requestedView = window.location.hash.slice(1);
    if ($(`[data-view="${requestedView}"]`)) setView(requestedView);
  };

  initialize();
})();
