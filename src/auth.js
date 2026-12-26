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
    showAlert('signin', 'is-success', 'Supabase URL connected. You can now sign in or create an account.');
  } catch (err) {
    showAlert('signin', 'is-error', err.message);
  }
});

// === Sliding Double-Panel Controller ===
const authShell = document.getElementById('auth-shell');
const slideSignUpBtn = document.getElementById('btn-slide-signup');
const slideSignInBtn = document.getElementById('btn-slide-signin');
const mobSignInBtn = document.getElementById('mob-signin');
const mobSignUpBtn = document.getElementById('mob-signup');

let forgotMode = false;
const signinHeading = document.getElementById('signin-heading');
const signinSub = document.getElementById('signin-sub');
const signinPwRow = document.getElementById('signin-pw-row');
const signinSubmitBtn = document.getElementById('signin-submit-btn');
const forgotBtn = document.getElementById('btn-forgot-pw');

function showAlert(panel, type, message) {
  const el = document.getElementById(`${panel}-alert`);
  if (!el) return;
  el.className = `auth-alert is-visible ${type}`;
  el.textContent = message;
}

function clearAlerts() {
  ['signin', 'signup'].forEach((p) => {
    const el = document.getElementById(`${p}-alert`);
    if (el) {
      el.className = 'auth-alert';
      el.textContent = '';
    }
  });
}

function openSignUpPanel() {
  clearAlerts();
  authShell.classList.add('right-panel-active');
  mobSignUpBtn?.classList.add('is-active');
  mobSignInBtn?.classList.remove('is-active');
}

function openSignInPanel() {
  clearAlerts();
  authShell.classList.remove('right-panel-active');
  mobSignInBtn?.classList.add('is-active');
  mobSignUpBtn?.classList.remove('is-active');
}

slideSignUpBtn?.addEventListener('click', openSignUpPanel);
slideSignInBtn?.addEventListener('click', openSignInPanel);
mobSignUpBtn?.addEventListener('click', openSignUpPanel);
mobSignInBtn?.addEventListener('click', openSignInPanel);

// Forgot password toggle inside Sign In panel
forgotBtn?.addEventListener('click', () => {
  clearAlerts();
  forgotMode = !forgotMode;
  if (forgotMode) {
    signinPwRow.hidden = true;
    signinHeading.textContent = 'Reset Password';
    signinSub.textContent = 'Enter your email for a Supabase reset link';
    signinSubmitBtn.textContent = 'SEND RESET LINK';
    forgotBtn.textContent = 'Back to Sign In';
  } else {
    signinPwRow.hidden = false;
    signinHeading.textContent = 'Sign In';
    signinSub.textContent = 'Use your QuantumSeal email & password';
    signinSubmitBtn.textContent = 'SIGN IN';
    forgotBtn.textContent = 'Forgot your password?';
  }
});

// Password visibility toggles
document.querySelectorAll('[data-pw-toggle]').forEach((btn) => {
  btn.addEventListener('click', () => {
    const target = document.getElementById(btn.dataset.pwToggle);
    if (!target) return;
    const isPw = target.type === 'password';
    target.type = isPw ? 'text' : 'password';
    btn.textContent = isPw ? 'Hide' : 'Show';
  });
});

// Sign In / Forgot Password submission
document.getElementById('signin-form')?.addEventListener('submit', async (e) => {
  e.preventDefault();
  clearAlerts();
  const sb = getSupabaseClient();
  if (!sb) {
    sbSetupBox.hidden = false;
    showAlert('signin', 'is-error', 'Please connect your Supabase Project URL first.');
    return;
  }

  const email = document.getElementById('signin-email').value.trim();
  const password = document.getElementById('signin-password').value;

  if (!email || !email.includes('@')) {
    showAlert('signin', 'is-error', 'Please enter a valid email address.');
    return;
  }
  if (!forgotMode && password.length < 6) {
    showAlert('signin', 'is-error', 'Password must be at least 6 characters.');
    return;
  }

  const prev = signinSubmitBtn.textContent;
  signinSubmitBtn.disabled = true;
  signinSubmitBtn.textContent = forgotMode ? 'SENDING LINK…' : 'SIGNING IN…';

  try {
    if (forgotMode) {
      const { error } = await sb.auth.resetPasswordForEmail(email, {
        redirectTo: `${window.location.origin}/auth.html`
      });
      if (error) throw error;
      showAlert('signin', 'is-success', 'Password reset email sent! Check your inbox.');
    } else {
      const { data, error } = await sb.auth.signInWithPassword({ email, password });
      if (error) throw error;
      if (data?.session) {
        window.location.replace(buildDashboardTarget(intendedRedirect));
      }
    }
  } catch (err) {
    showAlert('signin', 'is-error', err?.message || 'Sign in failed. Please check your credentials.');
  } finally {
    signinSubmitBtn.disabled = false;
    signinSubmitBtn.textContent = prev;
  }
});

// Sign Up submission
const signupSubmitBtn = document.getElementById('signup-submit-btn');
document.getElementById('signup-form')?.addEventListener('submit', async (e) => {
  e.preventDefault();
  clearAlerts();
  const sb = getSupabaseClient();
  if (!sb) {
    sbSetupBox.hidden = false;
    showAlert('signup', 'is-error', 'Please connect your Supabase Project URL first.');
    return;
  }

  const fullName = document.getElementById('signup-fullname').value.trim();
  const email = document.getElementById('signup-email').value.trim();
  const password = document.getElementById('signup-password').value;
  const confirm = document.getElementById('signup-confirm').value;

  if (fullName.length < 2) {
    showAlert('signup', 'is-error', 'Please enter your full name.');
    return;
  }
  if (!email || !email.includes('@')) {
    showAlert('signup', 'is-error', 'Please enter a valid email address.');
    return;
  }
  if (password.length < 6) {
    showAlert('signup', 'is-error', 'Password must be at least 6 characters.');
    return;
  }
  if (password !== confirm) {
    showAlert('signup', 'is-error', 'Passwords do not match.');
    return;
  }

  const prev = signupSubmitBtn.textContent;
  signupSubmitBtn.disabled = true;
  signupSubmitBtn.textContent = 'CREATING ACCOUNT…';

  try {
    const { data, error } = await sb.auth.signUp({
      email,
      password,
      options: { data: { full_name: fullName } }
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
    showAlert('signup', 'is-success', 'Account created! Confirm your email if required, then sign in.');
  } catch (err) {
    showAlert('signup', 'is-error', err?.message || 'Registration failed.');
  } finally {
    signupSubmitBtn.disabled = false;
    signupSubmitBtn.textContent = prev;
  }
});

// Instant Demo Mode bypass
document.getElementById('btn-demo-bypass')?.addEventListener('click', () => {
  sessionStorage.setItem('quantumseal_demo_mode', 'true');
  const cleanRoute = intendedRedirect.startsWith('/dashboard') ? intendedRedirect : '/dashboard';
  window.location.replace(`./app.html?demo=1#${cleanRoute}`);
});
