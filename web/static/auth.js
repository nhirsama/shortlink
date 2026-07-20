(() => {
  const form = document.querySelector('[data-registration-form]');
  const submit = document.querySelector('[data-register-submit]');
  const status = document.querySelector('#registration-verification-status');
  const password = form?.elements.namedItem('password');
  const confirmation = form?.elements.namedItem('password_confirm');

  const validateConfirmation = () => {
    if (!password || !confirmation) return;
    confirmation.setCustomValidity(password.value === confirmation.value ? '' : '两次输入的密码不一致');
  };

  password?.addEventListener('input', validateConfirmation);
  confirmation?.addEventListener('input', validateConfirmation);
  form?.addEventListener('submit', validateConfirmation);
  if (!submit || !status) return;

  window.registrationTurnstileCompleted = () => {
    submit.disabled = false;
    status.textContent = '';
  };

  window.registrationTurnstileExpired = () => {
    submit.disabled = true;
    status.textContent = '验证已过期，请重新完成验证';
  };

  window.registrationTurnstileFailed = () => {
    submit.disabled = true;
    status.textContent = '验证加载失败，请刷新页面重试';
  };
})();
