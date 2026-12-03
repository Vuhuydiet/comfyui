const byId = id => document.getElementById(id);
const notice = byId('notice');
const embedded = window.parent !== window;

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
  if (response.ok && method === 'HEAD') return;
  const body = await response.text();
  if (!response.ok) {
    if (response.status === 401 && body !== 'Invalid current password') endSession();
    throw new Error(body.startsWith('{') ? JSON.parse(body).error : body
      || (method === 'HEAD' && response.status === 404 ? 'This file is no longer available.' : `Request failed (${response.status}).`));
  }
  return body ? JSON.parse(body) : null;
}

function setupClose(isConfirmationOpen = () => false) {
  if (embedded) {
    const close = byId('close-dialog');
    close.textContent = 'Close';
    close.addEventListener('click', event => {
      event.preventDefault();
      window.parent.postMessage('close-gateway-dialog', location.origin);
    });
    document.addEventListener('keydown', event => {
      if (event.key === 'Escape' && !isConfirmationOpen()) close.click();
    });
  }
}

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
