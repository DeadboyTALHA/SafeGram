
'use strict';
 
async function postJson(url, body) {
  const response = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    credentials: 'same-origin', // send/receive the session cookie
    body: JSON.stringify(body),
  });
  const data = await response.json();
  if (!response.ok) {
    throw new Error(data.error || 'Request failed');
  }
  return data;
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
});

function showError(form, message) {
  let errorBox = form.querySelector('.alert-danger');
  if (!errorBox) {
    errorBox = document.createElement('div');
    errorBox.className = 'alert alert-danger mt-3';
    form.appendChild(errorBox);
  }
  errorBox.textContent = message;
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
      window.location.href = '/'; // Sprint 3 will add a real feed page here
    } catch (err) {
      showError(document.getElementById('totp-form'), err.message);
    }
  });
}
