(() => {
  const state = { links: [], editingCode: null, resultUrl: '' };
  const $ = (selector) => document.querySelector(selector);
  const linksBody = $('#links-body');
  const emptyState = $('#empty-state');
  const loadingState = $('#loading-state');
  const linkCount = $('#link-count');
  const linkDialog = $('#link-dialog');
  const qrDialog = $('#qr-dialog');
  const linkForm = $('#link-form');

  const api = async (path, options = {}) => {
    const response = await fetch(path, {
      credentials: 'same-origin',
      headers: { 'Accept': 'application/json', ...(options.body ? { 'Content-Type': 'application/json' } : {}), ...(options.headers || {}) },
      ...options,
    });
    if (response.status === 401) {
      window.location.assign('/login');
      throw new Error('登录已过期');
    }
    const data = response.status === 204 ? null : await response.json().catch(() => null);
    if (!response.ok) throw new Error(data?.error?.message || '请求失败');
    return data;
  };

  const formatDate = (value) => {
    if (!value) return '—';
    return new Intl.DateTimeFormat('zh-CN', { dateStyle: 'medium', timeStyle: 'short' }).format(new Date(value));
  };

  const showForm = (link = null) => {
    state.editingCode = link?.code || null;
    $('#dialog-eyebrow').textContent = link ? 'EDIT LINK' : 'NEW LINK';
    $('#dialog-title').textContent = link ? '编辑短链接' : '新建短链接';
    $('#submit-link').textContent = link ? '保存修改' : '创建链接';
    $('#target-url').value = link?.target_url || '';
    $('#enabled-input').checked = link?.enabled ?? true;
    $('#form-error').hidden = true;
    $('#form-error').textContent = '';
    linkDialog.showModal();
    window.setTimeout(() => $('#target-url').focus(), 20);
  };

  const showQR = (link) => {
    state.resultUrl = link.short_url;
    $('#qr-image').src = `${link.qr_url}?v=${Date.now()}`;
    $('#result-url').href = link.short_url;
    $('#result-url').textContent = link.short_url;
    $('#result-target').textContent = link.target_url;
    $('#download-qr').href = link.qr_url;
    $('#copy-feedback').textContent = '';
    qrDialog.showModal();
  };

  const render = () => {
    const query = $('#search-input').value.trim().toLowerCase();
    const visible = state.links.filter((link) => `${link.code} ${link.target_url}`.toLowerCase().includes(query));
    linksBody.replaceChildren();
    visible.forEach((link) => {
      const row = document.createElement('tr');
      row.innerHTML = `
        <td class="link-cell"></td>
        <td class="target-cell"></td>
        <td class="status-cell"></td>
        <td class="date-cell"></td>
        <td class="actions-cell"></td>`;
      const linkCell = row.querySelector('.link-cell');
      const shortLink = document.createElement('a');
      shortLink.href = link.short_url;
      shortLink.target = '_blank';
      shortLink.rel = 'noreferrer';
      shortLink.textContent = link.code;
      shortLink.className = 'short-code';
      linkCell.append(shortLink);

      const targetCell = row.querySelector('.target-cell');
      const targetLink = document.createElement('a');
      targetLink.href = link.target_url;
      targetLink.target = '_blank';
      targetLink.rel = 'noreferrer';
      targetLink.textContent = link.target_url;
      targetLink.title = link.target_url;
      targetCell.append(targetLink);

      const status = document.createElement('span');
      status.className = `status ${link.enabled ? 'status-on' : 'status-off'}`;
      status.textContent = link.enabled ? '启用' : '已停用';
      row.querySelector('.status-cell').append(status);
      row.querySelector('.date-cell').textContent = formatDate(link.updated_at);

      const actions = row.querySelector('.actions-cell');
      const qrButton = actionButton('二维码', 'button-quiet');
      qrButton.addEventListener('click', () => showQR(link));
      const editButton = actionButton('编辑', 'button-quiet');
      editButton.addEventListener('click', () => showForm(link));
      const deleteButton = actionButton('删除', 'button-danger-quiet');
      deleteButton.addEventListener('click', () => removeLink(link));
      actions.append(qrButton, editButton, deleteButton);
      linksBody.append(row);
    });
    linkCount.textContent = `${state.links.length} 条链接`;
    emptyState.hidden = state.links.length !== 0 || query !== '';
    if (query && visible.length === 0) {
      loadingState.hidden = false;
      loadingState.textContent = '没有匹配的链接';
    } else {
      loadingState.hidden = true;
    }
  };

  const actionButton = (label, className) => {
    const button = document.createElement('button');
    button.type = 'button';
    button.className = `button ${className} button-small`;
    button.textContent = label;
    return button;
  };

  const loadLinks = async () => {
    loadingState.hidden = false;
    loadingState.textContent = '正在加载…';
    try {
      const data = await api('/api/links?page_size=200');
      state.links = data.items || [];
      render();
    } catch (error) {
      loadingState.hidden = false;
      loadingState.textContent = error.message;
    }
  };

  const removeLink = async (link) => {
    if (!window.confirm(`确定删除 ${link.code} 吗？`)) return;
    try {
      await api(`/api/links/${encodeURIComponent(link.code)}`, { method: 'DELETE' });
      state.links = state.links.filter((item) => item.code !== link.code);
      render();
    } catch (error) {
      window.alert(error.message);
    }
  };

  linkForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    const targetUrl = $('#target-url').value.trim();
    const enabled = $('#enabled-input').checked;
    const submit = $('#submit-link');
    submit.disabled = true;
    $('#form-error').hidden = true;
    try {
      const path = state.editingCode ? `/api/links/${encodeURIComponent(state.editingCode)}` : '/api/links';
      const data = await api(path, {
        method: state.editingCode ? 'PUT' : 'POST',
        body: JSON.stringify({ target_url: targetUrl, enabled }),
      });
      linkDialog.close();
      await loadLinks();
      if (!state.editingCode) showQR(data);
    } catch (error) {
      $('#form-error').hidden = false;
      $('#form-error').textContent = error.message;
    } finally {
      submit.disabled = false;
    }
  });

  $('#new-link-button').addEventListener('click', () => showForm());
  document.querySelector('[data-empty-create]').addEventListener('click', () => showForm());
  $('#search-input').addEventListener('input', render);
  document.querySelectorAll('[data-close-dialog]').forEach((button) => button.addEventListener('click', () => linkDialog.close()));
  document.querySelector('[data-close-qr]').addEventListener('click', () => qrDialog.close());
  document.querySelectorAll('.dialog').forEach((dialog) => dialog.addEventListener('click', (event) => {
    if (event.target === dialog) dialog.close();
  }));
  $('#copy-link').addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(state.resultUrl);
      $('#copy-feedback').textContent = '已复制';
    } catch {
      $('#copy-feedback').textContent = '请手动复制链接';
    }
  });

  loadLinks();
})();
