// Python on a real installation, the copy in engine.js on GitHub Pages.

export const isDemo = document.documentElement.dataset.server === 'demo';

export let engine = null;
if (isDemo) {
  const { createEngine } = await import('./engine.js');
  let storage = null;
  try {
    storage = window.localStorage;
  } catch {
    // Blocked storage: the demo then lasts until the tab closes.
  }
  engine = createEngine({ storage, origin: location.origin });
}

async function ask(action, data = {}) {
  let answer;
  try {
    answer = await fetch(`api/${action}`, {
      method: 'POST', headers: { 'content-type': 'application/json', 'x-second-key': '1' }, body: JSON.stringify(data),
    });
  } catch {
    throw new Error("The server didn't answer. Is it still running?");
  }
  const body = await answer.json().catch(() => ({ error: "The server's answer made no sense. Its window says why." }));
  if (!answer.ok) throw Object.assign(new Error(body.error), { status: answer.status });
  return body;
}
export const call = engine ? engine.call : ask;
