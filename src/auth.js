import {
  getSupabaseClient,
  isSupabaseConfigured,
  setSupabaseUrlOverride
} from './lib/supabaseClient.js';

const params = new URLSearchParams(window.location.search);
const intendedRedirect = params.get('redirect') || '/dashboard';

function buildDashboardTarget(route) {
  const clean = route.startsWith('/') ? route : `/${route}`;
  return `./app.html#${clean}`;
}

// If already authenticated, redirect immediately to dashboard / intended feature
(async () => {
  const sb = getSupabaseClient();
  if (sb) {
    const { data } = await sb.auth.getSession();
    if (data?.session?.user) {
      window.location.replace(buildDashboardTarget(intendedRedirect));
      return;
    }
  }
})();

const sbSetupBox = document.getElementById('sb-setup-box');
const sbUrlInput = document.getElementById('sb-url-input');
const saveSbUrlBtn = document.getElementById('btn-save-sb-url');

if (!isSupabaseConfigured()) {
  sbSetupBox.hidden = false;
}

saveSbUrlBtn?.addEventListener('click', () => {
  try {
    setSupabaseUrlOverride(sbUrlInput.value);
    sbSetupBox.hidden = true;
    showAlert('is-success', 'Supabase URL connected. You can now sign in or create an account.');
  } catch (err) {
    showAlert('is-error', err.message);
  }
});

let mode = 'signin'; // signin | signup | forgot
const modeTabs = [...document.querySelectorAll('[data-auth-mode]')];
const fieldFullName = document.getElementById('field-fullname');
const fieldPassword = document.getElementById('field-password');
const fieldConfirm = document.getElementById('field-confirm');
const submitBtn = document.getElementById('auth-submit-btn');
const forgotBtn = document.getElementById('btn-forgot-pw');
const headingEl = document.getElementById('auth-heading');
const subEl = document.getElementById('auth-sub');
const alertEl = document.getElementById('auth-alert');

const fullNameInput = document.getElementById('auth-fullname');
const emailInput = document.getElementById('auth-email');
const passwordInput = document.getElementById('auth-password');
const confirmInput = document.getElementById('auth-confirm');

function showAlert(type, message) {
  alertEl.className = `auth-alert is-visible ${type}`;
  alertEl.textContent = message;
}

function clearAlert() {
  alertEl.className = 'auth-alert';
  alertEl.textContent = '';
}

const tabsContainer = document.getElementById('auth-mode-tabs');
const mascotEl = document.querySelector('.auth-mascot');

function triggerSwapAnim(el) {
  if (!el) return;
  el.classList.remove('auth-swap');
  void el.offsetWidth;
  el.classList.add('auth-swap');
}

function setMode(nextMode) {
  mode = nextMode;
  clearAlert();
  modeTabs.forEach((t) => t.classList.toggle('is-active', t.dataset.authMode === nextMode));
  if (tabsContainer) {
    tabsContainer.classList.toggle('is-signup', nextMode === 'signup');
  }
  if (mascotEl) {
    mascotEl.classList.add('is-bouncing');
    setTimeout(() => mascotEl.classList.remove('is-bouncing'), 260);
  }

  if (nextMode === 'signin') {
    fieldFullName.classList.add('is-collapsed');
    fieldPassword.classList.remove('is-collapsed');
    fieldConfirm.classList.add('is-collapsed');
    headingEl.textContent = 'Access QuantumSeal';
    subEl.textContent = 'Sign in to manage post-quantum keys, sign packages, and inspect Tamper X-Ray forensics.';
    submitBtn.textContent = 'Sign In to QuantumSeal';
    forgotBtn.textContent = 'Forgot password?';
  } else if (nextMode === 'signup') {
    fieldFullName.classList.remove('is-collapsed');
    fieldPassword.classList.remove('is-collapsed');
    fieldConfirm.classList.remove('is-collapsed');
    headingEl.textContent = 'Create Publisher Account';
    subEl.textContent = 'Register with Supabase to persist your public keys, package manifests, and security audit trail.';
    submitBtn.textContent = 'Create Account';
    forgotBtn.textContent = 'Forgot password?';
  } else {
    fieldFullName.classList.add('is-collapsed');
    fieldPassword.classList.add('is-collapsed');
    fieldConfirm.classList.add('is-collapsed');
    headingEl.textContent = 'Reset Password';
    subEl.textContent = 'Enter your registered email and we will send a Supabase password reset link.';
    submitBtn.textContent = 'Send Reset Link';
    forgotBtn.textContent = 'Back to Sign In';
  }

  triggerSwapAnim(headingEl);
  triggerSwapAnim(subEl);
  triggerSwapAnim(submitBtn);
}

modeTabs.forEach((t) => t.addEventListener('click', () => setMode(t.dataset.authMode)));
forgotBtn.addEventListener('click', () => setMode(mode === 'forgot' ? 'signin' : 'forgot'));

document.querySelectorAll('[data-pw-toggle]').forEach((btn) => {
  btn.addEventListener('click', () => {
    const target = document.getElementById(btn.dataset.pwToggle);
    if (!target) return;
    const isPw = target.type === 'password';
    target.type = isPw ? 'text' : 'password';
    btn.textContent = isPw ? 'Hide' : 'Show';
  });
});

document.getElementById('auth-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  clearAlert();

  const sb = getSupabaseClient();
  if (!sb) {
    sbSetupBox.hidden = false;
    showAlert('is-error', 'Please connect your Supabase Project URL (https://<ref>.supabase.co) above first.');
    return;
  }

  const email = emailInput.value.trim();
  const password = passwordInput.value;
  const confirm = confirmInput.value;
  const fullName = fullNameInput.value.trim();

  if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    showAlert('is-error', 'Please enter a valid email address.');
    emailInput.focus();
    return;
  }

  if (mode !== 'forgot' && password.length < 6) {
    showAlert('is-error', 'Password must be at least 6 characters.');
    passwordInput.focus();
    return;
  }

  if (mode === 'signup') {
    if (!fullName) {
      showAlert('is-error', 'Please enter your full name.');
      fullNameInput.focus();
      return;
    }
    if (password !== confirm) {
      showAlert('is-error', 'Passwords do not match.');
      confirmInput.focus();
      return;
    }
  }

  const prevLabel = submitBtn.textContent;
  submitBtn.disabled = true;
  submitBtn.textContent = mode === 'signin' ? 'Signing in…' : mode === 'signup' ? 'Creating account…' : 'Sending reset link…';

  try {
    if (mode === 'forgot') {
      const { error } = await sb.auth.resetPasswordForEmail(email, {
        redirectTo: `${window.location.origin}/auth.html`
      });
      if (error) throw error;
      showAlert('is-success', 'Password reset email sent! Check your inbox.');
    } else if (mode === 'signup') {
      const { data, error } = await sb.auth.signUp({
        email,
        password,
        options: {
          data: { full_name: fullName }
        }
      });
      if (error) throw error;
      if (data?.session) {
        await sb.from('profiles').upsert({
          id: data.user.id,
          full_name: fullName,
          email
        });
        window.location.replace(buildDashboardTarget(intendedRedirect));
        return;
      }
      showAlert('is-success', 'Account created! Please confirm your email if required by your Supabase project, then sign in.');
    } else {
      const { data, error } = await sb.auth.signInWithPassword({ email, password });
      if (error) throw error;
      if (data?.session) {
        window.location.replace(buildDashboardTarget(intendedRedirect));
        return;
      }
    }
  } catch (err) {
    showAlert('is-error', err?.message || 'Authentication failed. Please check your credentials.');
  } finally {
    submitBtn.disabled = false;
    submitBtn.textContent = prevLabel;
  }
});

// Instant Demo Mode bypass
const demoBypassBtn = document.getElementById('btn-demo-bypass');
if (demoBypassBtn) {
  demoBypassBtn.addEventListener('click', () => {
    sessionStorage.setItem('quantumseal_demo_mode', 'true');
    const cleanRoute = intendedRedirect.startsWith('/dashboard') ? intendedRedirect : '/dashboard';
    window.location.replace(`./app.html?demo=1#${cleanRoute}`);
  });
}

