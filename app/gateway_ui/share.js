setupClose();

let selection;
let publicRead = false;

function resourcePath(target) {
  return `/auth/resources/${encodeURIComponent(target.owner)}/${target.kind}/${target.path.split('/').map(part => encodeURIComponent(part)).join('/')}`;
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
  byId('selected-file').textContent = `${target.owner} / ${target.kind} / ${target.path}`;
  byId('download').href = resourcePath(target);
  byId('permissions').hidden = false;
}

async function selectFile(owner, file) {
  byId('permissions').hidden = true;
  byId('share-link').hidden = true;
  if (!['input', 'output', 'temp', 'userdata'].includes(file.kind)
      || /[\\:%\u0000-\u001f\u007f]/.test(file.path)
      || file.path.split('/').some(part => !part || /[ .]$/.test(part))) {
    throw new Error('Invalid file path.');
  }
  const target = {...file, owner, resource: `${file.kind}:${file.path}`};
  selection = target;
  await request(resourcePath(target), 'HEAD');
  await loadGrants(target);
}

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

byId('copy-link').addEventListener('click', event => run(async () => {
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
}, event.currentTarget));

run(async () => {
  try {
    const params = new URLSearchParams(location.search);
    const kind = params.get('kind');
    const path = params.get('path');
    const job = params.get('job');
    if (job) {
      const {owner, files} = await request(`/auth/jobs/${encodeURIComponent(job)}/files`);
      if (kind || path) {
        const file = files.find(file => file.kind === kind && file.path === path);
        if (!file) throw new Error('This file is no longer listed in the run.');
        await selectFile(owner, file);
      } else {
        if (!files.length) throw new Error('This run has no files to share.');
        if (files.length > 1) {
          const picker = byId('output-file');
          picker.replaceChildren(...files.map(file => new Option(`${file.kind} / ${file.path}`)));
          picker.addEventListener('change', () => run(() => selectFile(owner, files[picker.selectedIndex])));
          byId('output-picker').hidden = false;
        }
        await selectFile(owner, files[0]);
      }
    } else {
      if (!kind || !path) throw new Error('Open Share from a workflow or artifact.');
      const {username} = await request('/auth/me');
      await selectFile(username, {kind, path});
    }
  } finally {
    byId('loading').hidden = true;
  }
});
