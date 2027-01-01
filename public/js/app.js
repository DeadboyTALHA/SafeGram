'use strict';
 
const REACTION_EMOJI = { like: '👍', love: '❤️', haha: '😂', wow: '😮', sad: '😢', angry: '😠' };

function toLocalTime(sqliteTimestamp) {
  return new Date(sqliteTimestamp.replace(' ', 'T') + 'Z');
}
 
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
        <div class="form-text">
          A code you generated a few seconds ago is still accepted -- codes remain
          valid for a little while after they change, to allow for typing time and
          clock drift, so don't worry if the counter was almost at zero.
        </div>
      </div>
      <button class="btn btn-primary w-100" type="submit">Verify</button>
      <button class="btn btn-link w-100" type="button" id="email-code-btn">Email me a code instead</button>
      <p class="text-muted small text-center mb-0" id="email-code-status"></p>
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
 
  document.getElementById('email-code-btn').addEventListener('click', async () => {
    const status = document.getElementById('email-code-status');
    status.textContent = 'Sending...';
    try {
      const result = await postJson('/api/auth/login/send-email-code', { pendingLoginToken });
      status.textContent = result.message;
    } catch (err) {
      status.textContent = err.message;
    }
  });
}
 
function escapeHtml(str) {
  const div = document.createElement('div');
  div.textContent = str;
  return div.innerHTML;
}
 
async function loadReactionsFor(postId, bar) {
  try {
    const { counts, myReaction } = await getJson(`/api/posts/${postId}/reactions`);
    bar.innerHTML = Object.entries(REACTION_EMOJI).map(([type, emoji]) => {
      const active = myReaction === type ? 'btn-primary' : 'btn-outline-secondary';
      const count = counts[type] || '';
      return `<button class="btn btn-sm ${active}" data-react="${type}" type="button">${emoji} ${count}</button>`;
    }).join('');
 
    bar.querySelectorAll('[data-react]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        try {
          if (btn.classList.contains('btn-primary')) {
            await postJson(`/api/posts/${postId}/reactions`, {}, 'DELETE');
          } else {
            await postJson(`/api/posts/${postId}/reactions`, { type: btn.dataset.react });
          }
          await loadReactionsFor(postId, bar);
        } catch (err) {
          alert(err.message);
        }
      });
    });
  } catch (err) {
    bar.innerHTML = '';
  }
}

let reportingPostId = null;
let reportModalInstance = null;
 
function openReportModal(postId) {
  reportingPostId = postId;
  const reasonInput = document.getElementById('report-reason');
  const errorBox = document.getElementById('report-reason-error');
  reasonInput.value = '';
  errorBox.classList.add('d-none');
 
  const modalEl = document.getElementById('report-modal');
  if (!reportModalInstance) {
    reportModalInstance = new bootstrap.Modal(modalEl);
  }
  reportModalInstance.show();
}
 
async function loadFeed() {
  const feedList = document.getElementById('feed-list');
  try {
    const posts = await getJson('/api/posts');
    feedList.innerHTML = posts.map((post) => {
      const byline = `@${escapeHtml(post.authorUsername)} · ${toLocalTime(post.createdAt).toLocaleString()}`;
      if (post.error) {
        return `<div class="card p-3 mb-2 border-danger">
          <small class="text-muted">${byline}</small>
          <p class="text-danger mb-0">⚠ ${escapeHtml(post.error)}</p>
        </div>`;
      }
      if (post.locked) {
        const sample = escapeHtml((post.cipherSample || '').slice(0, 48));
        return `<div class="card p-3 mb-2 bg-light">
          <small class="text-muted">${byline}</small>
          <p class="mb-1 font-monospace text-muted small" style="word-break: break-all;">🔒 ${sample}...</p>
          <p class="mb-0 small">Encrypted — become friends with @${escapeHtml(post.authorUsername)} to read this post.</p>
        </div>`;
      }

      const actionButton = post.isOwner
        ? `<button class="btn btn-sm btn-outline-danger" data-delete="${post.id}" type="button">Delete</button>`
        : `<button class="btn btn-sm btn-outline-secondary" data-report="${post.id}" type="button">Report</button>`;
 
      return `<div class="card p-3 mb-2">
        <small class="text-muted">${byline}</small>
        <p class="mb-1">${escapeHtml(post.content)}</p>
        <div class="d-flex justify-content-between align-items-center mb-2">
          <small class="text-muted">Post #${post.id}</small>
          ${actionButton}
        </div>
        <div class="d-flex gap-1 flex-wrap" data-reaction-bar="${post.id}">
          <span class="text-muted small">Loading reactions…</span>
        </div>
      </div>`;
    }).join('') || '<p class="text-muted">No posts yet.</p>';
 
    feedList.querySelectorAll('[data-reaction-bar]').forEach((bar) => {
      loadReactionsFor(bar.dataset.reactionBar, bar);
    });

    feedList.querySelectorAll('[data-report]').forEach((btn) => {
      btn.addEventListener('click', () => openReportModal(btn.dataset.report));
    });

    feedList.querySelectorAll('[data-delete]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        if (!window.confirm('Delete this post? This cannot be undone.')) return;
        try {
          await postJson(`/api/posts/${btn.dataset.delete}`, {}, 'DELETE');
          await loadFeed();
        } catch (err) {
          alert(err.message);
        }
      });
    });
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
      window.location.href = '/';
    });
  }
 
  const adminNavLink = document.getElementById('admin-nav-link');
  if (adminNavLink) {
    getJson('/api/auth/me')
      .then((me) => { if (me.role === 'admin') adminNavLink.classList.remove('d-none'); })
      .catch(() => {});
  }
 
  const addFriendForm = document.getElementById('add-friend-form');
  if (addFriendForm) {
    addFriendForm.addEventListener('submit', async (event) => {
      event.preventDefault();
      const usernameInput = document.getElementById('friend-username');
      try {
        await postJson('/api/friends/requests', { username: usernameInput.value });
        showSuccess(addFriendForm, `Friend request sent to ${usernameInput.value}.`);
        usernameInput.value = '';
      } catch (err) {
        showError(addFriendForm, err.message);
      }
    });
  }
 
  const pendingBadge = document.getElementById('pending-badge');
  if (pendingBadge) {
    getJson('/api/friends/requests')
      .then((requests) => {
        if (requests.length > 0) {
          pendingBadge.textContent = String(requests.length);
          pendingBadge.classList.remove('d-none');
        } else {
          pendingBadge.classList.add('d-none');
        }
      })
      .catch(() => {});
  }
 
  const friendSearchInput = document.getElementById('friend-search');
  if (friendSearchInput) {
    let debounceTimer;
    friendSearchInput.addEventListener('input', () => {
      clearTimeout(debounceTimer);
      const resultsBox = document.getElementById('friend-search-results');
      const q = friendSearchInput.value.trim();
      if (!q) {
        resultsBox.innerHTML = '';
        return;
      }
      debounceTimer = setTimeout(async () => {
        try {
          const results = await getJson(`/api/friends/search?q=${encodeURIComponent(q)}`);
          resultsBox.innerHTML = results.length
            ? results.map((u) => {
                let actionHtml = '<span class="badge bg-success">Friends</span>';
                if (u.status === 'pending') actionHtml = '<span class="badge bg-warning text-dark">Pending</span>';
                if (u.status === 'none') {
                  actionHtml = `<button class="btn btn-sm btn-primary" data-send-request="${escapeHtml(u.username)}" type="button">Add friend</button>`;
                }
                return `<div class="d-flex justify-content-between align-items-center mb-2">
                  <span>@${escapeHtml(u.username)}</span>${actionHtml}
                </div>`;
              }).join('')
            : '<p class="text-muted mb-0 small">No matching users.</p>';
 
          resultsBox.querySelectorAll('[data-send-request]').forEach((btn) => {
            btn.addEventListener('click', async () => {
              try {
                await postJson('/api/friends/requests', { username: btn.dataset.sendRequest });
                btn.outerHTML = '<span class="badge bg-warning text-dark">Pending</span>';
              } catch (err) {
                alert(err.message);
              }
            });
          });
        } catch (err) {
          resultsBox.innerHTML = `<div class="alert alert-danger">${escapeHtml(err.message)}</div>`;
        }
      }, 300);
    });
  }

  const reportSubmitBtn = document.getElementById('report-submit-btn');
  if (reportSubmitBtn) {
    reportSubmitBtn.addEventListener('click', async () => {
      const reasonInput = document.getElementById('report-reason');
      const errorBox = document.getElementById('report-reason-error');
      const reason = reasonInput.value.trim();
 
      if (!reason) {
        errorBox.textContent = "Please explain why you're reporting this post.";
        errorBox.classList.remove('d-none');
        return;
      }
      errorBox.classList.add('d-none');
 
      try {
        await postJson(`/api/posts/${reportingPostId}/report`, { reason });
        reportModalInstance.hide();
        alert('Post reported. An admin will review it.');
      } catch (err) {
        errorBox.textContent = err.message;
        errorBox.classList.remove('d-none');
      }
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

async function loadMyPosts() {
  const box = document.getElementById('my-posts-list');
  if (!box) return;
 
  try {
    const posts = await getJson('/api/posts/mine');
    box.innerHTML = posts.length
      ? posts.map((post) => {
          const edited = post.updatedAt && post.updatedAt !== post.createdAt ? ' (edited)' : '';
          return `<div class="card p-3 mb-2">
            <small class="text-muted">${toLocalTime(post.createdAt).toLocaleString()}${edited}</small>
            <p class="mb-1">${escapeHtml(post.content)}</p>
            <button class="btn btn-sm btn-outline-danger" data-delete-own-post="${post.id}" type="button">Delete</button>
          </div>`;
        }).join('')
      : '<p class="text-muted mb-0">You haven\u2019t posted anything yet.</p>';
 
    box.querySelectorAll('[data-delete-own-post]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        if (!window.confirm('Delete this post? This cannot be undone.')) return;
        try {
          await postJson(`/api/posts/${btn.dataset.deleteOwnPost}`, {}, 'DELETE');
          await loadMyPosts();
        } catch (err) {
          alert(err.message);
        }
      });
    });
  } catch (err) {
    box.innerHTML = `<div class="alert alert-danger">${escapeHtml(err.message)}</div>`;
  }
}
 
async function loadFriendsPage() {
  const incomingBox = document.getElementById('incoming-requests');
  const friendsBox = document.getElementById('friends-list');
 
  try {
    const requests = await getJson('/api/friends/requests');
    incomingBox.innerHTML = requests.length
      ? requests.map((r) => `
        <div class="d-flex justify-content-between align-items-center mb-2">
          <span>@${escapeHtml(r.requesterUsername)}</span>
          <div>
            <button class="btn btn-sm btn-success me-1" data-accept="${r.id}">Accept</button>
            <button class="btn btn-sm btn-outline-secondary" data-decline="${r.id}">Decline</button>
          </div>
        </div>`).join('')
      : '<p class="text-muted mb-0">No pending requests.</p>';
 
    incomingBox.querySelectorAll('[data-accept]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        await postJson(`/api/friends/requests/${btn.dataset.accept}/accept`, {});
        loadFriendsPage();
      });
    });
    incomingBox.querySelectorAll('[data-decline]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        await postJson(`/api/friends/requests/${btn.dataset.decline}/decline`, {});
        loadFriendsPage();
      });
    });
  } catch (err) {
    incomingBox.innerHTML = `<div class="alert alert-danger">${escapeHtml(err.message)}</div>`;
  }
 
  try {
    const friends = await getJson('/api/friends');
    if (!friends.length) {
      friendsBox.innerHTML = '<p class="text-muted mb-0">No friends yet — send a request above.</p>';
    } else {
      friendsBox.innerHTML = friends.map((f) =>
        `<div class="d-flex justify-content-between align-items-center mb-1">
          <span>@${escapeHtml(f.username)}</span>
          <div class="d-flex align-items-center gap-2">
            <code class="text-muted small" data-key-fingerprint="${escapeHtml(f.username)}">loading key...</code>
            <button class="btn btn-sm btn-outline-danger" data-unfriend="${f.id}" type="button">Unfriend</button>
          </div>
        </div>`
      ).join('');
 
      friends.forEach(async (f) => {
        const cell = friendsBox.querySelector(`[data-key-fingerprint="${CSS.escape(f.username)}"]`);
        try {
          const key = await getJson(`/api/keys/${encodeURIComponent(f.username)}/public`);
          cell.textContent = `${key.algorithm} v${key.version} · ${key.fingerprint}`;
        } catch (err) {
          cell.textContent = 'no active key';
        }
      });
 
      friendsBox.querySelectorAll('[data-unfriend]').forEach((btn) => {
        btn.addEventListener('click', async () => {
          if (!window.confirm('Unfriend this user? Neither of you will be able to see the other\u2019s posts any more.')) {
            return;
          }
          try {
            await postJson(`/api/friends/${btn.dataset.unfriend}`, {}, 'DELETE');
            loadFriendsPage();
          } catch (err) {
            alert(err.message);
          }
        });
      });
    }
  } catch (err) {
    friendsBox.innerHTML = `<div class="alert alert-danger">${escapeHtml(err.message)}</div>`;
  }
}
 
async function loadAdminPage() {
  const denied = document.getElementById('admin-denied');
  const content = document.getElementById('admin-content');
 
  try {
    const me = await getJson('/api/auth/me');
    if (me.role !== 'admin') {
      denied.classList.remove('d-none');
      return;
    }
  } catch (err) {
    denied.classList.remove('d-none');
    return;
  }
  content.classList.remove('d-none');
 
  async function refreshUsers() {
    const users = await getJson('/api/admin/users');
    document.getElementById('admin-users-body').innerHTML = users.map((u) => `
      <tr>
        <td>${u.id}</td>
        <td>@${escapeHtml(u.username)}</td>
        <td>${escapeHtml(u.role)}</td>
        <td>${toLocalTime(u.createdAt).toLocaleDateString()}</td>
        <td>
          <button class="btn btn-sm btn-outline-primary" data-toggle-role="${u.id}" data-current-role="${u.role}">
            ${u.role === 'admin' ? 'Demote to user' : 'Promote to admin'}
          </button>
        </td>
      </tr>`).join('');
 
    document.querySelectorAll('[data-toggle-role]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const newRole = btn.dataset.currentRole === 'admin' ? 'user' : 'admin';
        try {
          await postJson(`/api/admin/users/${btn.dataset.toggleRole}/role`, { role: newRole }, 'PATCH');
          await refreshUsers();
        } catch (err) {
          alert(err.message);
        }
      });
    });
  }

  async function refreshPosts() {
    const posts = await getJson('/api/admin/posts');
    document.getElementById('admin-posts-body').innerHTML = posts.map((p) => `
      <tr>
        <td>${p.id}</td>
        <td>@${escapeHtml(p.authorUsername)}</td>
        <td>${p.recipientCount}</td>
        <td>${toLocalTime(p.createdAt).toLocaleString()}</td>
      </tr>`).join('');
  }
 
  async function refreshAuditLog() {
    const rows = await getJson('/api/admin/audit-log');
    document.getElementById('admin-audit-body').innerHTML = rows.map((r) => `
      <tr>
        <td>${escapeHtml(r.event_type)}</td>
        <td>${r.user_id ?? '-'}</td>
        <td>${escapeHtml(r.detail || '')}</td>
        <td>${toLocalTime(r.created_at).toLocaleString()}</td>
      </tr>`).join('');
  }

  async function refreshReports() {
    const reports = await getJson('/api/admin/reports');
    document.getElementById('admin-reports-body').innerHTML = reports.length
      ? reports.map((r) => `
        <tr class="${r.status === 'open' ? 'table-warning' : ''}">
          <td>${r.id}</td>
          <td>#${r.postId}</td>
          <td>@${escapeHtml(r.authorUsername)}</td>
          <td>@${escapeHtml(r.reporterUsername)}</td>
          <td>${escapeHtml(r.reason || '(no reason given)')}</td>
          <td>${escapeHtml(r.status)}</td>
          <td>${toLocalTime(r.createdAt).toLocaleString()}</td>
          <td class="d-flex gap-1">
            <a class="btn btn-sm btn-outline-info" href="/admin-post.html?id=${r.postId}" target="_blank">View Post</a>
            ${r.status === 'open'
              ? `<button class="btn btn-sm btn-outline-success" data-resolve-report="${r.id}">Mark reviewed</button>`
              : ''}
          </td>
        </tr>`).join('')
      : '<tr><td colspan="8" class="text-muted">No reports yet.</td></tr>';
 
    document.querySelectorAll('[data-resolve-report]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        await postJson(`/api/admin/reports/${btn.dataset.resolveReport}/resolve`, {});
        await refreshReports();
      });
    });
  }
 
  async function refreshDatabase() {
    const { tables } = await getJson('/api/admin/database');
 
    const KIND_BADGES = {
      encrypted: '<span class="badge bg-danger">Encrypted</span>',
      hashed: '<span class="badge bg-warning text-dark">Hashed</span>',
      'public-key': '<span class="badge bg-info text-dark">Public key</span>',
      plain: '<span class="badge bg-secondary">Plain</span>',
    };
 
    document.getElementById('admin-database-body').innerHTML = tables.map((table) => `
      <div class="mb-4">
        <h6>${escapeHtml(table.name)} <span class="text-muted small">(${table.shown} of ${table.totalCount} rows shown, newest first)</span></h6>
        <div style="overflow-x: auto;">
          <table class="table table-sm table-bordered">
            <thead><tr>${table.columns.map((c) => `<th>${escapeHtml(c.name)}<br>${KIND_BADGES[c.kind] || KIND_BADGES.plain}</th>`).join('')}</tr></thead>
            <tbody>
              ${table.rows.map((row) => `<tr>${table.columns.map((c) => {
                const cell = row[c.name];
                const title = cell.truncated ? ` title="${cell.fullLength} characters total"` : '';
                return `<td class="font-monospace small"${title}>${escapeHtml(cell.preview)}</td>`;
              }).join('')}</tr>`).join('') || '<tr><td class="text-muted">(empty)</td></tr>'}
            </tbody>
          </table>
        </div>
      </div>`).join('');
  }
 
  await Promise.all([refreshUsers(), refreshPosts(), refreshAuditLog(), refreshReports(), refreshDatabase()]);
}

async function loadAdminPostView() {
  const denied = document.getElementById('admin-post-denied');
  const content = document.getElementById('admin-post-content');
  const params = new URLSearchParams(window.location.search);
  const postId = params.get('id');
 
  try {
    const me = await getJson('/api/auth/me');
    if (me.role !== 'admin') {
      denied.classList.remove('d-none');
      return;
    }
  } catch (err) {
    denied.classList.remove('d-none');
    return;
  }
 
  if (!postId) {
    denied.textContent = 'No post ID was given.';
    denied.classList.remove('d-none');
    return;
  }
 
  try {
    const post = await getJson(`/api/admin/posts/${postId}/view`);
    content.classList.remove('d-none');
    document.getElementById('admin-post-byline').textContent =
      `@${post.authorUsername} · ${toLocalTime(post.createdAt).toLocaleString()}`;
    document.getElementById('admin-post-body').textContent = post.content;
  } catch (err) {
    denied.textContent = err.message;
    denied.classList.remove('d-none');
    return;
  }
 
  document.getElementById('admin-post-delete-btn').addEventListener('click', async () => {
    if (!window.confirm('Delete this post? This cannot be undone.')) return;
    try {
      await postJson(`/api/admin/posts/${postId}`, {}, 'DELETE');
      alert('Post deleted.');
      window.location.href = '/admin.html';
    } catch (err) {
      alert(err.message);
    }
  });
 
  try {
    const allReports = await getJson('/api/admin/reports');
    const reports = allReports.filter((r) => String(r.postId) === String(postId));
    document.getElementById('admin-post-reports-body').innerHTML = reports.map((r) => `
      <tr class="${r.status === 'open' ? 'table-warning' : ''}">
        <td>@${escapeHtml(r.reporterUsername)}</td>
        <td>${escapeHtml(r.reason || '(no reason given)')}</td>
        <td>${escapeHtml(r.status)}</td>
        <td>${toLocalTime(r.createdAt).toLocaleString()}</td>
        <td>${r.status === 'open'
          ? `<button class="btn btn-sm btn-outline-success" data-resolve-report="${r.id}">Mark reviewed</button>`
          : ''}</td>
      </tr>`).join('');
 
    document.querySelectorAll('[data-resolve-report]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        await postJson(`/api/admin/reports/${btn.dataset.resolveReport}/resolve`, {});
        loadAdminPostView();
      });
    });
  } catch (err) {
    // The reports list is secondary to the post content itself --
    // fail quietly here rather than hiding the post the admin came to see.
  }
}
 
async function loadMyPublicKey() {
  const box = document.getElementById('my-public-key');
  const rotateBtn = document.getElementById('rotate-key-btn');
  if (!box) return;
 
  async function refresh() {
    try {
      const key = await getJson('/api/keys/mine');
      box.innerHTML = `
        <div><strong>${escapeHtml(key.algorithm)}</strong> · version ${key.version} · fingerprint <code>${escapeHtml(key.fingerprint)}</code></div>
        <code class="small text-muted" style="word-break: break-all;">${escapeHtml(key.publicKey)}</code>`;
    } catch (err) {
      box.innerHTML = `<div class="alert alert-danger mb-0">${escapeHtml(err.message)}</div>`;
    }
  }
 
  await refresh();
 
  if (rotateBtn) {
    rotateBtn.addEventListener('click', async () => {
      rotateBtn.disabled = true;
      try {
        await postJson('/api/keys/rotate', {});
        await refresh();
      } catch (err) {
        box.innerHTML = `<div class="alert alert-danger mb-0">${escapeHtml(err.message)}</div>`;
      } finally {
        rotateBtn.disabled = false;
      }
    });
  }
}