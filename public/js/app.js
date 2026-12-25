'use strict';
 
async function postJson(url, body, method = 'POST') {
  const response = await fetch(url, {
    method,
    headers: { 'Content-Type': 'application/json' },
    credentials: 'same-origin',
    body: JSON.stringify(body),
  });
  const data = await response.json();
  if (!response.ok) {
    throw new Error(data.error || 'Request failed');
  }
  return data;
}
 
async function getJson(url) {
  const response = await fetch(url, { credentials: 'same-origin' });
  const data = await response.json();
  if (!response.ok) {
    throw new Error(data.error || 'Request failed');
  }
  return data;
}
 
function showError(form, message) {
  const successBox = form.querySelector('.alert-success');
  if (successBox) successBox.remove();
  let errorBox = form.querySelector('.alert-danger');
  if (!errorBox) {
    errorBox = document.createElement('div');
    errorBox.className = 'alert alert-danger mt-3';
    form.appendChild(errorBox);
  }
  errorBox.textContent = message;
}
 
/**
 * Shows a dismissal-free inline success message inside a form, the same
 * way showError shows inline errors. Added in Sprint 5 to replace the
 * old blocking alert('Profile saved.') call: a native alert() pauses
 * the whole page on its own dialog thread, which raced against
 * Playwright's page.reload() in tests/e2e/posts.spec.js (the reload
 * could fire before the dialog ever appeared, or the dialog could fire
 * after the page had already started navigating away). An inline
 * message removes the race entirely and matches how errors are shown.
 */
function showSuccess(form, message) {
  const errorBox = form.querySelector('.alert-danger');
  if (errorBox) errorBox.remove();
  let successBox = form.querySelector('.alert-success');
  if (!successBox) {
    successBox = document.createElement('div');
    successBox.className = 'alert alert-success mt-3';
    form.appendChild(successBox);
  }
  successBox.textContent = message;
}
 
function showTotpSetup(registerResult) {
  const container = document.querySelector('.card');
  container.innerHTML = `
    <h3 class="mb-3 text-center">Set up two-factor login</h3>
    <p>Scan this with an authenticator app, or enter the code manually:</p>
    <p class="text-center"><code>${registerResult.totpSecretBase32}</code></p>
    <p class="text-muted small">otpauth URI: ${registerResult.otpauthUri}</p>
    <a class="btn btn-primary w-100" href="/login.html">Continue to log in</a>
  `;
}
 
function showTotpPrompt(pendingLoginToken) {
  const container = document.querySelector('.card');
  container.innerHTML = `
    <h3 class="mb-3 text-center">Enter your 2FA code</h3>
    <form id="totp-form">
      <div class="mb-3">
        <input class="form-control" id="totp-code" name="totpCode" type="text"
               inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required
               placeholder="123456" />
      </div>
      <button class="btn btn-primary w-100" type="submit">Verify</button>
    </form>
  `;
 
  document.getElementById('totp-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    const code = document.getElementById('totp-code').value;
    try {
      await postJson('/api/auth/login/verify-2fa', { pendingLoginToken, totpCode: code });
      window.location.href = '/feed.html';
    } catch (err) {
      showError(document.getElementById('totp-form'), err.message);
    }
  });
}
 
// --- Sprint 3: feed functions ---
 
function escapeHtml(str) {
  const div = document.createElement('div');
  div.textContent = str;
  return div.innerHTML;
}
 
async function loadFeed() {
  const feedList = document.getElementById('feed-list');
  try {
    const posts = await getJson('/api/posts');
    feedList.innerHTML = posts.map((post) => {
      if (post.error) {
        return `<div class="card p-3 mb-2 border-danger">
          <p class="text-danger mb-0">⚠ ${escapeHtml(post.error)}</p>
        </div>`;
      }
      return `<div class="card p-3 mb-2">
        <p class="mb-1">${escapeHtml(post.content)}</p>
        <small class="text-muted">Post #${post.id} · ${new Date(post.createdAt).toLocaleString()}</small>
      </div>`;
    }).join('');
  } catch (err) {
    feedList.innerHTML = `<div class="alert alert-danger">${escapeHtml(err.message)}</div>`;
  }
}
 
document.addEventListener('DOMContentLoaded', () => {
  const registerForm = document.getElementById('register-form');
  if (registerForm) {
    registerForm.addEventListener('submit', async (event) => {
      event.preventDefault();
      const formData = new FormData(registerForm);
      try {
        const result = await postJson('/api/auth/register', {
          username: formData.get('username'),
          email: formData.get('email'),
          contact: formData.get('contact'),
          password: formData.get('password'),
        });
        showTotpSetup(result);
      } catch (err) {
        showError(registerForm, err.message);
      }
    });
  }
 
  const loginForm = document.getElementById('login-form');
  if (loginForm) {
    loginForm.addEventListener('submit', async (event) => {
      event.preventDefault();
      const formData = new FormData(loginForm);
      try {
        const result = await postJson('/api/auth/login', {
          username: formData.get('username'),
          password: formData.get('password'),
        });
        showTotpPrompt(result.pendingLoginToken);
      } catch (err) {
        showError(loginForm, err.message);
      }
    });
  }
 
  const postForm = document.getElementById('post-form');
  if (postForm) {
    postForm.addEventListener('submit', async (event) => {
      event.preventDefault();
      const content = document.getElementById('post-content').value;
      try {
        await postJson('/api/posts', { content });
        document.getElementById('post-content').value = '';
        await loadFeed();
      } catch (err) {
        showError(postForm, err.message);
      }
    });
  }
 
  const profileForm = document.getElementById('profile-form');
  if (profileForm) {
    profileForm.addEventListener('submit', async (event) => {
      event.preventDefault();
      try {
        await postJson('/api/profile', {
          email: document.getElementById('profile-email').value,
          contact: document.getElementById('profile-contact').value,
          bio: document.getElementById('profile-bio').value,
        }, 'PATCH');
        showSuccess(profileForm, 'Profile saved.');
      } catch (err) {
        showError(profileForm, err.message);
      }
    });
  }
 
  const logoutBtn = document.getElementById('logout-btn');
  if (logoutBtn) {
    logoutBtn.addEventListener('click', async () => {
      await postJson('/api/auth/logout', {});
      window.location.href = '/login.html';
    });
  }
});
 
async function loadProfile() {
  const form = document.getElementById('profile-form');
  try {
    const profile = await getJson('/api/profile');
    document.getElementById('profile-email').value = profile.email || '';
    document.getElementById('profile-contact').value = profile.contact || '';
    document.getElementById('profile-bio').value = profile.bio || '';
  } catch (err) {
    console.error('Failed to load profile:', err.message);
  } finally {
    if (form) {
      form.querySelectorAll('input, textarea, button[type="submit"]').forEach((el) => {
        el.disabled = false;
      });
    }
  }
}
