const byId = id => document.getElementById(id);
const pageLinks = [...document.querySelectorAll('[data-page]')];
const owner = byId('owner');
const kind = byId('kind');
const file = byId('file');
const notice = byId('notice');
const confirmation = byId('confirmation');
const embedded = window.parent !== window;
let account;
let selection;
let publicRead = false;
let fileRequest = 0;

function showNotice(text, error = false) {
  notice.textContent = text;
  notice.classList.toggle('error', error);
  notice.hidden = !text;
}

async function run(action, button) {
  showNotice('');
  if (button) button.disabled = true;
  try {
    await action();
  } catch (error) {
    showNotice(error.message || 'Couldn’t reach ComfyUI. Try again.', true);
  } finally {
    if (button) button.disabled = false;
  }
}

function endSession() {
  const channel = new BroadcastChannel('comfyui-gateway-session');
  channel.postMessage('signed-out');
  channel.close();
  window.top.location.replace('/auth/login.html');
}

async function request(path, method = 'GET', data) {
  let response;
  try {
    response = await fetch(path, {
      method,
      headers: data ? {'Content-Type': 'application/json'} : undefined,
      body: data ? JSON.stringify(data) : undefined,
    });
  } catch {
    throw new Error('Couldn’t reach ComfyUI. Try again.');
  }
  const body = await response.text();
  if (!response.ok) {
    if (response.status === 401 && body !== 'Invalid current password') endSession();
    const error = new Error(body.startsWith('{') ? JSON.parse(body).error : body || `Request failed (${response.status}).`);
    error.status = response.status;
    throw error;
  }
  return body ? JSON.parse(body) : null;
}

function confirmAction(title, message, action) {
  byId('confirm-title').textContent = title;
  byId('confirm-message').textContent = message;
  byId('confirm-submit').textContent = action;
  confirmation.returnValue = '';
  confirmation.showModal();
  return new Promise(resolve => confirmation.addEventListener('close', () => {
    resolve(confirmation.returnValue === 'confirm');
  }, {once: true}));
}

if (embedded) {
  const close = byId('close-account');
  close.textContent = 'Close';
  close.addEventListener('click', event => {
    event.preventDefault();
    window.parent.postMessage('close-gateway-account', location.origin);
  });
  document.addEventListener('keydown', event => {
    if (event.key === 'Escape' && !confirmation.open) close.click();
  });
}

function showPage() {
  if (!account) return;
  const page = location.hash.slice(1);
  const active = pageLinks.find(link => link.dataset.page === page && !link.hidden) || pageLinks[0];
  for (const link of pageLinks) {
    byId(link.dataset.page).hidden = link !== active;
    if (link === active) link.setAttribute('aria-current', 'page');
    else link.removeAttribute('aria-current');
  }
  showNotice('');
  window.scrollTo(0, 0);
  if (active.dataset.page === 'sharing') run(loadFiles);
}

for (const link of pageLinks) {
  link.addEventListener('click', event => {
    event.preventDefault();
    history.replaceState(null, '', link.hash);
    showPage();
  });
}
window.addEventListener('hashchange', showPage);

function addRow(list, name, detail, action, handler) {
  const row = document.createElement('li');
  const content = document.createElement('div');
  const heading = document.createElement('strong');
  const description = document.createElement('p');
  heading.textContent = name;
  description.textContent = detail;
  content.append(heading, description);
  row.append(content);
  if (handler) {
    const button = document.createElement('button');
    button.className = 'secondary';
    button.type = 'button';
    button.textContent = action;
    button.setAttribute('aria-label', `${action} ${name}`);
    button.addEventListener('click', () => run(handler, button));
    row.append(button);
  }
  list.append(row);
}

async function loadAccounts() {
  const users = await request('/auth/users');
  const list = byId('accounts');
  list.replaceChildren();
  const selection = owner.value || account.username;
  owner.replaceChildren(...users.map(user => new Option(user.username)));
  owner.value = selection;
  byId('recipients').replaceChildren(...users.filter(user => user.enabled).map(user => new Option(user.username)));
  for (const user of users) {
    const current = user.username === account.username;
    const role = user.is_admin ? 'Administrator' : 'Member';
    const status = current ? 'Current account' : user.enabled ? 'Active' : 'Disabled';
    addRow(list, user.username, `${role} · ${status}`, 'Disable', user.enabled && !current ? async () => {
      if (!await confirmAction(`Disable ${user.username}?`, 'This account will be signed out on all devices.', 'Disable account')) return;
      await request(`/auth/users/${encodeURIComponent(user.username)}/disable`, 'POST');
      await loadAccounts();
      showNotice(`${user.username} was disabled.`);
    } : null);
  }
}

byId('create-user').addEventListener('submit', event => {
  event.preventDefault();
  const form = event.currentTarget;
  const data = new FormData(form);
  run(async () => {
    const user = await request('/auth/users', 'POST', {
      username: data.get('username'), password: data.get('password'), is_admin: data.has('is_admin'),
    });
    form.reset();
    await loadAccounts();
    showNotice(`${user.username} was created.`);
  }, event.submitter);
});

byId('password-form').addEventListener('submit', event => {
  event.preventDefault();
  const data = new FormData(event.currentTarget);
  run(async () => {
    if (data.get('new_password') !== data.get('confirmation')) throw new Error('The new passwords don’t match.');
    await request('/auth/password', 'POST', {
      current_password: data.get('current_password'), new_password: data.get('new_password'),
    });
    endSession();
  }, event.submitter);
});

byId('sign-out').addEventListener('click', event => run(async () => {
  if (!await confirmAction('Sign out?', 'Save any unsaved workflows in your workspace tabs first.', 'Sign out')) return;
  await request('/auth/logout', 'POST');
  endSession();
}, event.currentTarget));

function clearPermissions() {
  selection = undefined;
  byId('permissions').hidden = true;
  byId('share-link').hidden = true;
}

async function loadFiles() {
  const requestId = ++fileRequest;
  const files = byId('files');
  const status = byId('file-status');
  files.replaceChildren();
  status.textContent = 'Loading files…';
  try {
    const result = await request(`/auth/resources/${encodeURIComponent(owner.value)}/${kind.value}`);
    if (fileRequest !== requestId) return;
    files.replaceChildren(...result.files.map(path => new Option(path)));
    status.textContent = result.truncated ? 'Showing the first 10,000 files. You can also type the full path.'
      : result.files.length ? 'Choose a file or type its full path.' : 'No files found. You can still enter a path to manage an existing grant.';
  } catch (error) {
    if (fileRequest !== requestId) return;
    if (error.status !== 503) throw error;
    status.textContent = 'The worker is unavailable. Enter a path to manage its existing grants.';
  }
}

for (const select of [owner, kind]) {
  select.addEventListener('change', () => {
    file.value = '';
    clearPermissions();
    run(loadFiles);
  });
}
file.addEventListener('input', clearPermissions);

function resourcePath(target) {
  return `/auth/resources/${encodeURIComponent(target.owner)}/${target.kind}/${target.file.split('/').map(part => encodeURIComponent(part)).join('/')}`;
}

async function loadGrants(target) {
  const query = new URLSearchParams({owner: target.owner, resource: target.resource});
  const grants = await request(`/auth/acl?${query}`);
  if (selection !== target) return;
  const list = byId('grants');
  list.replaceChildren();
  publicRead = grants.some(grant => grant.public_read);
  for (const grant of grants) {
    if (grant.public_read) continue;
    addRow(list, grant.subject, grant.permission === 'write' ? 'Read, replace, and delete' : 'Read', 'Revoke', async () => {
      const params = new URLSearchParams(query);
      params.set('subject', grant.subject);
      await request(`/auth/acl?${params}`, 'DELETE');
      await loadGrants(target);
      showNotice(`Access for ${grant.subject} was revoked.`);
    });
  }
  if (!list.children.length) {
    const empty = document.createElement('li');
    empty.className = 'empty';
    empty.textContent = 'No named grants.';
    list.append(empty);
  }
  byId('public-link').textContent = publicRead ? 'Disable public link' : 'Enable public link';
  byId('selected-file').textContent = `${target.owner} / ${target.file}`;
  byId('download').href = resourcePath(target);
  byId('permissions').hidden = false;
}

byId('resource-form').addEventListener('submit', event => {
  event.preventDefault();
  selection = {owner: owner.value, kind: kind.value, file: file.value, resource: `${kind.value}:${file.value}`};
  run(() => loadGrants(selection), event.submitter);
});

byId('grant-form').addEventListener('submit', event => {
  event.preventDefault();
  const form = event.currentTarget;
  const data = new FormData(form);
  const target = selection;
  run(async () => {
    await request('/auth/acl', 'POST', {
      owner: target.owner, resource: target.resource, subject: data.get('subject'), permission: data.get('permission'),
    });
    form.reset();
    await loadGrants(target);
    showNotice('Grant saved. Copy the file link to share it.');
  }, event.submitter);
});

byId('public-link').addEventListener('click', event => run(async () => {
  const target = selection;
  if (publicRead) {
    const params = new URLSearchParams({owner: target.owner, resource: target.resource});
    await request(`/auth/acl?${params}`, 'DELETE');
    showNotice('Public access was disabled.');
  } else {
    await request('/auth/acl', 'POST', {owner: target.owner, resource: target.resource, public_read: true});
    showNotice('Public access was enabled.');
  }
  await loadGrants(target);
}, event.currentTarget));

byId('copy-link').addEventListener('click', () => run(async () => {
  const link = new URL(resourcePath(selection), location.origin).href;
  try {
    await navigator.clipboard.writeText(link);
    showNotice('File link copied.');
  } catch {
    const fallback = byId('share-link');
    fallback.value = link;
    fallback.hidden = false;
    fallback.select();
  }
}));

run(async () => {
  try {
    account = await request('/auth/me');
    byId('username').textContent = account.username;
    byId('role').textContent = account.is_admin ? 'Administrator' : 'Member';
    owner.add(new Option(account.username));
    byId('owner-field').hidden = !account.is_admin;
    pageLinks.find(link => link.dataset.page === 'users').hidden = !account.is_admin;
    showPage();
    if (account.is_admin) await loadAccounts();
  } finally {
    byId('loading').hidden = true;
  }
});
