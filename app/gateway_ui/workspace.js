(() => {
  const platformAccount = '[data-testid="login-button"], [data-testid="current-user-button"]';
  const platformSettings = '[data-testid="settings-dialog"] .user-settings-container';
  const session = new BroadcastChannel('comfyui-gateway-session');
  const dialog = document.createElement('dialog');
  dialog.className = 'gateway-account-dialog';
  dialog.setAttribute('aria-label', 'ComfyUI account');
  const frame = document.createElement('iframe');
  frame.title = 'ComfyUI account';
  dialog.append(frame);
  document.body.append(dialog);

  function openAccount() {
    if (dialog.open) return;
    frame.src = '/auth/account';
    dialog.showModal();
  }

  function closeAccount() {
    dialog.close();
  }

  dialog.addEventListener('click', event => {
    if (event.target === dialog) closeAccount();
  });
  dialog.addEventListener('close', () => frame.removeAttribute('src'));
  window.addEventListener('message', event => {
    if (event.origin === location.origin && event.source === frame.contentWindow && event.data === 'close-gateway-account') {
      closeAccount();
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
      description.textContent = 'Manage your password and shared files.';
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

  let updatePending = false;
  new MutationObserver(() => {
    if (updatePending) return;
    updatePending = true;
    requestAnimationFrame(() => {
      updatePending = false;
      replaceAccountControls();
    });
  }).observe(document.body, {childList: true, subtree: true});
  replaceAccountControls();
})();
