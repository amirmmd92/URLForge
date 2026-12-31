(() => {
  'use strict';

  const getCsrfToken = () =>
    document.querySelector('meta[name="request-verification-token"]')?.getAttribute('content') || '';

  const showToast = (message, isError = false) => {
    const region = document.getElementById('toastRegion');
    if (!region) return;

    const el = document.createElement('div');
    el.className = isError ? 'toast is-error' : 'toast';
    el.textContent = message;
    region.appendChild(el);

    window.setTimeout(() => {
      el.remove();
    }, 3200);
  };

  const copyText = async (text, button) => {
    if (!text) return;
    let ok = false;

    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
        ok = true;
      }
    } catch {
      ok = false;
    }

    if (!ok) {
      const area = document.createElement('textarea');
      area.value = text;
      area.setAttribute('readonly', '');
      area.className = 'sr-offscreen';
      document.body.appendChild(area);
      area.select();
      try {
        ok = document.execCommand('copy');
      } catch {
        ok = false;
      }
      area.remove();
    }

    if (ok) {
      showToast('Copied to clipboard.');
      if (button) {
        const original = button.textContent;
        button.textContent = 'Copied';
        button.disabled = true;
        window.setTimeout(() => {
          button.textContent = original;
          button.disabled = false;
        }, 1600);
      }
    } else {
      showToast('Copy failed. Select and copy manually.', true);
    }
  };

  const confirmAction = ({ title, message, confirmText = 'Confirm' }) => {
    const dialog = document.getElementById('confirmDialog');
    if (!dialog || typeof dialog.showModal !== 'function') {
      return Promise.resolve(window.confirm(message));
    }

    document.getElementById('confirmDialogTitle').textContent = title || 'Confirm action';
    document.getElementById('confirmDialogMessage').textContent = message || 'Are you sure?';
    const acceptBtn = document.getElementById('confirmAcceptBtn');
    const cancelBtn = document.getElementById('confirmCancelBtn');
    acceptBtn.textContent = confirmText;

    return new Promise((resolve) => {
      const cleanup = () => {
        acceptBtn.removeEventListener('click', onAccept);
        cancelBtn.removeEventListener('click', onCancel);
        dialog.removeEventListener('cancel', onCancel);
        dialog.close();
      };

      const onAccept = () => { cleanup(); resolve(true); };
      const onCancel = (e) => { if (e) e.preventDefault(); cleanup(); resolve(false); };

      acceptBtn.addEventListener('click', onAccept);
      cancelBtn.addEventListener('click', onCancel);
      dialog.addEventListener('cancel', onCancel);
      dialog.showModal();
    });
  };

  const postForm = async (url, params = {}) => {
    const body = new URLSearchParams(params);
    const token = getCsrfToken();

    const response = await fetch(url, {
      method: 'POST',
      credentials: 'same-origin',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded;charset=UTF-8',
        'RequestVerificationToken': token,
        'Accept': 'application/json'
      },
      body
    });

    let data = {};
    try {
      data = await response.json();
    } catch {
      data = {};
    }

    if (!response.ok) {
      throw new Error(data.message || data.error || `Request failed (${response.status})`);
    }
    return data;
  };

  // Mobile nav drawer
  const navToggle = document.getElementById('navToggle');
  const primaryNav = document.getElementById('primaryNav');
  if (navToggle && primaryNav) {
    navToggle.addEventListener('click', () => {
      const open = primaryNav.classList.toggle('is-open');
      navToggle.setAttribute('aria-expanded', open ? 'true' : 'false');
    });
  }

  // Dismissable banners
  document.querySelectorAll('[data-dismiss-banner]').forEach((btn) => {
    btn.addEventListener('click', () => btn.closest('.banner')?.remove());
  });

  // Generic copy buttons
  document.addEventListener('click', (event) => {
    const copyBtn = event.target.closest('[data-copy-text]');
    if (copyBtn) {
      event.preventDefault();
      copyText(copyBtn.getAttribute('data-copy-text'), copyBtn);
      return;
    }

    const copyTargetBtn = event.target.closest('[data-copy-target]');
    if (copyTargetBtn) {
      event.preventDefault();
      const targetEl = document.getElementById(copyTargetBtn.getAttribute('data-copy-target'));
      if (targetEl) {
        copyText(targetEl.value ?? targetEl.textContent ?? '', copyTargetBtn);
      }
      return;
    }

    const pwdToggle = event.target.closest('[data-toggle-password]');
    if (pwdToggle) {
      const input = document.getElementById(pwdToggle.getAttribute('data-toggle-password'));
      if (input) {
        const show = input.type === 'password';
        input.type = show ? 'text' : 'password';
        pwdToggle.textContent = show ? 'Hide' : 'Show';
        pwdToggle.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
      }
      return;
    }

    const openDialogBtn = event.target.closest('[data-open-dialog]');
    if (openDialogBtn) {
      const dlg = document.getElementById(openDialogBtn.getAttribute('data-open-dialog'));
      if (dlg && typeof dlg.showModal === 'function') dlg.showModal();
      return;
    }

    const closeDialogBtn = event.target.closest('[data-close-dialog]');
    if (closeDialogBtn) {
      const dlg = closeDialogBtn.closest('dialog');
      if (dlg) dlg.close();
      return;
    }

    const togglePanelBtn = event.target.closest('[data-toggle-panel]');
    if (togglePanelBtn) {
      const panelId = togglePanelBtn.getAttribute('data-toggle-panel');
      const panel = document.getElementById(panelId);
      if (panel) {
        const nowHidden = panel.toggleAttribute('hidden');
        togglePanelBtn.setAttribute('aria-expanded', nowHidden ? 'false' : 'true');
        const chevron = togglePanelBtn.querySelector('[data-chevron]');
        if (chevron) chevron.textContent = nowHidden ? '+' : '−';
      }
    }
  });

  // Home Shorten Form + Live Slug Preview
  const shortenForm = document.getElementById('shortenForm');
  const slugInput = document.getElementById('customCode');
  const slugPreview = document.getElementById('slugPreview');
  if (slugInput && slugPreview) {
    slugInput.addEventListener('input', () => {
      const raw = slugInput.value.trim();
      slugPreview.textContent = raw ? raw : 'auto-generated';
    });
  }

  if (shortenForm) {
    shortenForm.addEventListener('submit', async (event) => {
      event.preventDefault();
      const submitBtn = document.getElementById('shortenSubmitBtn');
      const errorBox = document.getElementById('shortenError');
      const errorText = document.getElementById('shortenErrorMessage');
      const resultBox = document.getElementById('shortenResult');
      const resultInput = document.getElementById('shortUrlResult');
      const resultMeta = document.getElementById('shortenResultMeta');
      const openBtn = document.getElementById('shortUrlOpenLink');

      errorBox.hidden = true;
      resultBox.hidden = true;
      submitBtn.disabled = true;
      const originalLabel = submitBtn.textContent;
      submitBtn.textContent = 'Forging...';

      try {
        const data = await postForm('/Home/CreateShortLink', {
          originalUrl: document.getElementById('originalUrl').value,
          customCode: document.getElementById('customCode')?.value || '',
          title: document.getElementById('linkTitle')?.value || '',
          expiresIn: document.getElementById('expiresIn')?.value || 'never',
          linkPassword: document.getElementById('linkPassword')?.value || ''
        });

        resultInput.value = data.shortUrl;
        if (openBtn) openBtn.setAttribute('href', data.shortUrl);

        resultMeta.textContent = '';
        const parts = [];
        parts.push(data.hasAnalytics
          ? 'Analytics enabled in your dashboard'
          : 'Sign in to enable click analytics');
        if (data.isPasswordProtected) parts.push('Passphrase protected');
        if (data.expiresAt) parts.push(`Expires ${data.expiresAt}`);

        parts.forEach((txt, index) => {
          if (index > 0) {
            const sep = document.createElement('span');
            sep.textContent = '·';
            resultMeta.appendChild(sep);
          }
          const span = document.createElement('span');
          span.textContent = txt;
          resultMeta.appendChild(span);
        });

        resultBox.hidden = false;
        showToast('Short link created.');
      } catch (err) {
        errorText.textContent = err.message || 'Unable to create short link.';
        errorBox.hidden = false;
      } finally {
        submitBtn.disabled = false;
        submitBtn.textContent = originalLabel;
      }
    });
  }

  // Dashboard Quick Create Form
  const quickCreateForm = document.getElementById('quickCreateForm');
  if (quickCreateForm) {
    quickCreateForm.addEventListener('submit', async (event) => {
      event.preventDefault();
      const submitBtn = quickCreateForm.querySelector('button[type="submit"]');
      const errEl = document.getElementById('quickCreateError');
      errEl.hidden = true;
      submitBtn.disabled = true;

      try {
        await postForm('/Home/CreateShortLink', {
          originalUrl: document.getElementById('quickUrl').value,
          customCode: document.getElementById('quickCode').value,
          expiresIn: document.getElementById('quickExpiry').value
        });
        window.location.reload();
      } catch (err) {
        errEl.textContent = err.message;
        errEl.hidden = false;
        submitBtn.disabled = false;
      }
    });
  }

  // Dashboard / Admin row actions
  document.addEventListener('click', async (event) => {
    const btn = event.target.closest('[data-action]');
    if (!btn) return;

    const action = btn.getAttribute('data-action');
    const id = btn.getAttribute('data-id');

    try {
      if (action === 'delete-link') {
        const confirmed = await confirmAction({
          title: 'Delete short link',
          message: 'This permanently deletes the short link and all recorded click analytics. This cannot be undone.',
          confirmText: 'Delete link'
        });
        if (!confirmed) return;
        await postForm('/Home/DeleteLink', { id });
        window.location.reload();
      } else if (action === 'toggle-link') {
        await postForm('/Home/ToggleLink', { id });
        window.location.reload();
      } else if (action === 'revoke-apikey') {
        const confirmed = await confirmAction({
          title: 'Revoke API key',
          message: 'Any application using this API key will immediately lose access.',
          confirmText: 'Revoke key'
        });
        if (!confirmed) return;
        await postForm('/Home/RevokeApiKey', { id });
        window.location.reload();
      } else if (action === 'admin-toggle-role') {
        const isCurrentlyAdmin = btn.getAttribute('data-is-admin') === 'true';
        const confirmed = await confirmAction({
          title: isCurrentlyAdmin ? 'Remove administrator role' : 'Grant administrator role',
          message: isCurrentlyAdmin
            ? 'This user will lose access to the admin panel and their active sessions will be invalidated.'
            : 'This user will gain full administrative access to users, links, and security audit logs.',
          confirmText: isCurrentlyAdmin ? 'Remove admin' : 'Make admin'
        });
        if (!confirmed) return;
        await postForm(`/admin/users/${id}/toggle-admin`);
        window.location.reload();
      } else if (action === 'admin-delete-user') {
        const confirmed = await confirmAction({
          title: 'Delete user account',
          message: 'The account and its API keys will be deleted. Any short links owned by this user will remain unowned.',
          confirmText: 'Delete user'
        });
        if (!confirmed) return;
        await postForm(`/admin/users/${id}/delete`);
        window.location.reload();
      } else if (action === 'admin-toggle-link') {
        const nextActive = btn.getAttribute('data-next-active') === 'true';
        await postForm(`/admin/links/${id}/toggle?active=${nextActive}`);
        window.location.reload();
      } else if (action === 'admin-delete-link') {
        const confirmed = await confirmAction({
          title: 'Permanently delete link',
          message: 'This removes the short link and its analytics records permanently.',
          confirmText: 'Delete link'
        });
        if (!confirmed) return;
        await postForm(`/admin/links/${id}/delete`);
        window.location.reload();
      }
    } catch (err) {
      showToast(err.message || 'Action failed.', true);
    }
  });

  // Create API Key modal + One-Time Secret Reveal modal
  const createKeyForm = document.getElementById('createApiKeyForm');
  const createKeyDialog = document.getElementById('createApiKeyDialog');
  const revealKeyDialog = document.getElementById('revealApiKeyDialog');
  const revealedSecretInput = document.getElementById('revealedApiKeyValue');
  const revealDoneBtn = document.getElementById('revealKeyDoneBtn');

  if (createKeyForm) {
    createKeyForm.addEventListener('submit', async (event) => {
      event.preventDefault();
      const errEl = document.getElementById('createKeyError');
      const submitBtn = createKeyForm.querySelector('button[type="submit"]');
      errEl.hidden = true;
      submitBtn.disabled = true;

      try {
        const description = document.getElementById('apiKeyDescription').value;
        const expiresInDays = document.getElementById('apiKeyExpiry').value;
        const payload = { description };
        if (expiresInDays) payload.expiresInDays = expiresInDays;

        const data = await postForm('/Home/CreateApiKey', payload);
        createKeyDialog?.close();
        createKeyForm.reset();

        if (revealedSecretInput && revealKeyDialog) {
          revealedSecretInput.value = data.apiKey;
          revealKeyDialog.showModal();
        } else {
          window.location.reload();
        }
      } catch (err) {
        errEl.textContent = err.message || 'Failed to create API key.';
        errEl.hidden = false;
      } finally {
        submitBtn.disabled = false;
      }
    });
  }

  if (revealDoneBtn) {
    revealDoneBtn.addEventListener('click', () => {
      if (revealedSecretInput) revealedSecretInput.value = '';
      revealKeyDialog?.close();
      window.location.reload();
    });
  }

  // Live Password Policy Feedback
  const policyInput = document.querySelector('[data-password-policy]');
  if (policyInput) {
    const updatePolicy = () => {
      const val = policyInput.value || '';
      const hasLen = val.length >= 10;
      const isPassphrase = val.length >= 16;
      const classes = [
        /[a-z]/.test(val),
        /[A-Z]/.test(val),
        /\d/.test(val),
        /[^a-zA-Z0-9]/.test(val)
      ].filter(Boolean).length;

      const setMet = (id, met) => {
        const el = document.getElementById(id);
        if (el) el.classList.toggle('is-met', met);
      };

      setMet('rule-length', hasLen);
      setMet('rule-classes', isPassphrase || classes >= 3);
    };

    policyInput.addEventListener('input', updatePolicy);
    updatePolicy();
  }

  // Segmented 6-digit Email OTP input + smart paste + resend cooldown
  const otpContainer = document.querySelector('[data-otp-inputs]');
  const otpHidden = document.getElementById('otpCombinedCode');
  const otpForm = document.getElementById('otpVerifyForm');
  const otpClientErr = document.getElementById('otpClientError');

  if (otpContainer && otpHidden) {
    const slots = Array.from(otpContainer.querySelectorAll('.otp-slot'));

    const syncOtp = () => {
      const code = slots.map((s) => s.value.replace(/\D/g, '')).join('');
      otpHidden.value = code;
      slots.forEach((s) => s.classList.toggle('is-filled', s.value.length === 1));
      if (otpClientErr && code.length === 6) otpClientErr.hidden = true;
    };

    const fillFromString = (raw, startIndex = 0) => {
      const digits = (raw || '').replace(/\D/g, '').slice(0, slots.length);
      if (!digits) return;
      for (let i = 0; i < digits.length && startIndex + i < slots.length; i++) {
        slots[startIndex + i].value = digits[i];
      }
      syncOtp();
      const nextIndex = Math.min(startIndex + digits.length, slots.length - 1);
      slots[nextIndex].focus();
      slots[nextIndex].select();
    };

    slots.forEach((slot, idx) => {
      slot.addEventListener('input', () => {
        const cleaned = slot.value.replace(/\D/g, '');
        if (cleaned.length > 1) {
          fillFromString(cleaned, idx);
          return;
        }
        slot.value = cleaned;
        syncOtp();
        if (cleaned && idx < slots.length - 1) {
          slots[idx + 1].focus();
        }
      });

      slot.addEventListener('keydown', (e) => {
        if (e.key === 'Backspace' && !slot.value && idx > 0) {
          slots[idx - 1].value = '';
          syncOtp();
          slots[idx - 1].focus();
          e.preventDefault();
        } else if (e.key === 'ArrowLeft' && idx > 0) {
          slots[idx - 1].focus();
          e.preventDefault();
        } else if (e.key === 'ArrowRight' && idx < slots.length - 1) {
          slots[idx + 1].focus();
          e.preventDefault();
        }
      });

      slot.addEventListener('paste', (e) => {
        const pasted = e.clipboardData?.getData('text') || '';
        if (pasted) {
          e.preventDefault();
          fillFromString(pasted, 0);
        }
      });

      slot.addEventListener('focus', () => slot.select());
    });

    if (otpForm) {
      otpForm.addEventListener('submit', (e) => {
        syncOtp();
        if (otpHidden.value.length !== 6) {
          e.preventDefault();
          if (otpClientErr) otpClientErr.hidden = false;
          const firstEmpty = slots.find((s) => !s.value) || slots[0];
          firstEmpty.focus();
        }
      });
    }
  }

  const resendBtn = document.getElementById('otpResendBtn');
  if (resendBtn) {
    let remaining = parseInt(resendBtn.getAttribute('data-cooldown-seconds') || '0', 10);
    if (remaining > 0) {
      const tick = () => {
        if (remaining <= 0) {
          resendBtn.disabled = false;
          resendBtn.textContent = 'Resend code';
          return;
        }
        resendBtn.disabled = true;
        resendBtn.textContent = `Resend in ${remaining}s`;
        remaining -= 1;
        window.setTimeout(tick, 1000);
      };
      tick();
    }
  }
})();
