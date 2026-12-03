const pageLinks = [...document.querySelectorAll('[data-page]')];
const confirmation = byId('confirmation');
let account;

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

setupClose(() => confirmation.open);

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
}

for (const link of pageLinks) {
  link.addEventListener('click', event => {
    event.preventDefault();
    history.replaceState(null, '', link.hash);
    showPage();
  });
}
window.addEventListener('hashchange', showPage);

async function loadAccounts() {
  const users = await request('/auth/users');
  const list = byId('accounts');
  list.replaceChildren();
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

run(async () => {
  try {
    account = await request('/auth/me');
    byId('username').textContent = account.username;
    byId('role').textContent = account.is_admin ? 'Administrator' : 'Member';
    pageLinks.find(link => link.dataset.page === 'users').hidden = !account.is_admin;
    showPage();
    if (account.is_admin) await loadAccounts();
  } finally {
    byId('loading').hidden = true;
  }
});
