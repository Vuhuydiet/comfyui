(() => {
  const platformAccount = '[data-testid="login-button"], [data-testid="current-user-button"]';
  const platformSettings = '[data-testid="settings-dialog"] .user-settings-container';
  const session = new BroadcastChannel('comfyui-gateway-session');
  const dialog = document.createElement('dialog');
  dialog.className = 'gateway-account-dialog';
  const frame = document.createElement('iframe');
  dialog.append(frame);
  document.body.append(dialog);

  function openDialog(path, title) {
    if (dialog.open) return;
    dialog.setAttribute('aria-label', title);
    frame.title = title;
    frame.src = path;
    dialog.classList.toggle('gateway-share-dialog', path.startsWith('/auth/share?'));
    dialog.showModal();
  }

  function openAccount() {
    openDialog('/auth/account', 'ComfyUI account');
  }

  dialog.addEventListener('click', event => {
    if (event.target === dialog) dialog.close();
  });
  dialog.addEventListener('close', () => frame.removeAttribute('src'));
  window.addEventListener('message', event => {
    if (event.origin === location.origin && event.source === frame.contentWindow && event.data === 'close-gateway-dialog') {
      dialog.close();
    }
  });
  session.addEventListener('message', event => {
    if (event.data === 'signed-out') location.replace('/auth/login.html');
  });

  async function signOut() {
    if (!window.confirm('Sign out of this ComfyUI session? Save any unsaved workflows first.')) return;
    try {
      const response = await fetch('/auth/logout', {method: 'POST'});
      if (!response.ok && response.status !== 401) throw new Error();
      session.postMessage('signed-out');
      location.replace('/auth/login.html');
    } catch {
      window.comfyAPI?.app?.app?.extensionManager?.toast.error('Couldn’t sign out. Try again.');
    }
  }

  function accountButton(label) {
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'gateway-account-trigger';
    const icon = document.createElement('i');
    icon.className = 'icon-[lucide--user]';
    icon.setAttribute('aria-hidden', 'true');
    button.append(icon, label);
    button.addEventListener('click', openAccount);
    return button;
  }

  const trigger = accountButton('Account');
  let commandsRegistered = false;

  function replaceAccountControls() {
    const nativeButton = document.querySelector(platformAccount);
    if (nativeButton && nativeButton.nextElementSibling !== trigger) {
      nativeButton.after(trigger);
    } else if (!nativeButton && !trigger.isConnected) {
      document.body.append(trigger);
    }

    const settings = document.querySelector(platformSettings);
    if (settings && !settings.querySelector('.gateway-account-settings')) {
      const panel = document.createElement('section');
      panel.className = 'gateway-account-settings';
      const heading = document.createElement('h2');
      heading.textContent = 'Account';
      const description = document.createElement('p');
      description.textContent = 'Manage your password and sign out.';
      panel.append(heading, description, accountButton('Manage account'));
      settings.append(panel);
    }

    const app = window.comfyAPI?.app?.app;
    if (!commandsRegistered && app?.extensionManager?.command?.commands.some(command => command.id === 'Comfy.User.OpenSignInDialog')) {
      commandsRegistered = true;
      app.registerExtension({
        name: 'Comfy.GatewayAccount',
        commands: [
          { id: 'Comfy.User.OpenSignInDialog', label: 'Manage local account', function: openAccount },
          { id: 'Comfy.User.SignOut', label: 'Sign out', function: signOut },
        ],
      });
    }
  }

  function workflowPath(record) {
    const path = record.matches('.tree-node')
      ? record.dataset.testid.slice('tree-node-root/'.length)
      : record.querySelector('[role="tab"]')?.id.split(/-trigger-(.*)/s)[1];
    const fullPath = record.matches('.tree-node') ? `workflows/${path}` : path;
    const store = window.comfyAPI?.app?.app?.extensionManager?.workflow;
    const workflow = fullPath && store?.getWorkflowByPath(fullPath);
    return workflow?.isPersisted ? workflow.path : null;
  }

  function assetFileURL(record) {
    // Use the frontend's native file URL, including for list items with no preview.
    const data = new DataTransfer();
    record.dispatchEvent(new DragEvent('dragstart', {dataTransfer: data}));
    const uri = data.getData('text/uri-list');
    if (!uri) return null;
    const url = new URL(uri, location.href);
    return url.origin === location.origin && ['/api/view', '/view'].includes(url.pathname) ? url : null;
  }

  function assetRecord(record) {
    const url = assetFileURL(record);
    if (!url) return null;
    const {filename, type, subfolder, job_id: jobId} = Object.fromEntries(url.searchParams);
    // The frontend strips extra URL fields from detailed output entries. Grid
    // cards retain the run ID in their record ID. Expanded list rows follow
    // their own stack's parent, which retains the run ID in its URL.
    let job = jobId || record.dataset.assetId?.match(/^([\da-f]{8}(?:-[\da-f]{4}){3}-[\da-f]{12})(?:$|-\[)/)?.[1];
    if (!job && type !== 'input' && record.classList.contains('pl-6')) {
      let item = record.closest('[data-virtual-grid-item]')?.previousElementSibling;
      while (item?.hasAttribute('data-virtual-grid-item')) {
        const row = item.querySelector('[role="button"][draggable="true"]');
        if (!row) break;
        if (!row.classList.contains('pl-6')) {
          if (row.querySelector('button[aria-expanded="true"]')) {
            job = assetFileURL(row)?.searchParams.get('job_id');
          }
          break;
        }
        item = item.previousElementSibling;
      }
    }
    if (!filename || !['input', 'output', 'temp'].includes(type) || (!job && type !== 'input')) return null;
    return {kind: type, path: subfolder ? `${subfolder}/${filename}` : filename, ...(job && {job})};
  }

  function attachShare(container, resolve, label = 'Share') {
    if (container.querySelector(':scope > .gateway-share-trigger')) return;
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'gateway-share-trigger';
    button.title = label;
    button.setAttribute('aria-label', label);
    const icon = document.createElement('i');
    icon.className = 'icon-[lucide--share-2]';
    icon.setAttribute('aria-hidden', 'true');
    button.append(icon);
    button.addEventListener('click', event => {
      event.stopPropagation();
      const file = resolve();
      if (file) {
        openDialog(`/auth/share?${new URLSearchParams(file)}`, label);
      } else {
        window.comfyAPI?.app?.app?.extensionManager?.toast.error('This record has no file to share.');
      }
    });
    button.addEventListener('dblclick', event => event.stopPropagation());
    container.append(button);
  }

  function addRecordActions() {
    const workflowRecords = '.workflows-sidebar-tab [data-tree-node-type="node"] .tree-node[data-testid^="tree-node-root/"], [data-testid="workflow-tab"]';
    for (const record of document.querySelectorAll(workflowRecords)) {
      const container = record.querySelector(':scope > .node-actions') || record;
      const path = workflowPath(record);
      if (path) {
        attachShare(container, () => {
          const path = workflowPath(record);
          return path && {kind: 'userdata', path};
        });
      } else {
        container.querySelector(':scope > .gateway-share-trigger')?.remove();
      }
    }
    const assetRecords = '[data-asset-id][data-selected][draggable="true"], #tabpanel-input [role="button"][draggable="true"], #tabpanel-output [role="button"][draggable="true"]';
    for (const record of document.querySelectorAll(assetRecords)) {
      attachShare(record, () => assetRecord(record));
    }
    for (const record of document.querySelectorAll('[data-testid="job-assets-list"] [data-job-id] > div')) {
      attachShare(record, () => ({job: record.parentElement.dataset.jobId}), 'Share outputs');
    }
  }

  function updateWorkspace() {
    replaceAccountControls();
    addRecordActions();
  }

  let updatePending = false;
  new MutationObserver(() => {
    if (updatePending) return;
    updatePending = true;
    requestAnimationFrame(() => {
      updatePending = false;
      updateWorkspace();
    });
  }).observe(document.body, {childList: true, subtree: true, attributes: true, attributeFilter: ['id', 'data-testid']});
  updateWorkspace();
})();
