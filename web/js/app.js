import { call, engine, isDemo } from './server.js';
import * as c from './crypto.js';
import { assess, ASK, CAREFUL } from './risk.js';
import { qrPicture } from './qr.js';

const view = document.querySelector('#view');
const top = document.querySelector('#top');

// Small tools -------------------------------------------------------------------

const safe = (value) => String(value ?? '').replace(/[&<>"']/g, (ch) => `&#${ch.charCodeAt(0)};`);
class Raw { constructor(text) { this.text = text; } }
const raw = (text) => new Raw(text);
function html(strings, ...values) {
  const show = (v) => (v instanceof Raw ? v.text : Array.isArray(v) ? v.map(show).join('') : v === false || v == null ? '' : safe(v));
  return raw(strings.reduce((text, part, i) => text + show(values[i - 1]) + part));
}
const split = (code) => `${code.slice(0, 3)} ${code.slice(3)}`;
const day = (seconds) => new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'long', hour: 'numeric', minute: '2-digit', hour12: true }).format(new Date(seconds * 1000)).replace(' at ', ', ').replace(/\b(am|pm)\b/, (x) => x.toUpperCase());

let toastTimer;
function toast(text) {
  const el = document.querySelector('#toast');
  el.textContent = text;
  el.classList.add('on');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove('on'), 6000);
}
const keep = {
  get(name) { try { return JSON.parse(localStorage.getItem(`second-key/page/${name}`)); } catch { return null; } },
  set(name, value) { try { localStorage.setItem(`second-key/page/${name}`, JSON.stringify(value)); } catch { /* private window */ } },
};

let who = null; // the account, when signed in
async function refresh() {
  try {
    who = await call('account');
  } catch (problem) {
    if (problem.status !== 401) throw problem;
    who = null;
  }
}

const links = (current) => html`<a class="brand" href="#/"><img src="img/icon.svg" width="32" height="32" alt="">Second Key</a>
  <nav aria-label="Main">${[['#/break-in', 'Break in', 'break-in'], ...(who ? [['#/account', who.username, 'account']] : [['#/sign-in', 'Sign in', 'sign-in'], ['#/join', 'Make an account', 'join']])]
    .map(([href, label, name]) => html`<a href="${href}" ${raw(name === current ? 'aria-current="page"' : '')}>${label}</a>`)}</nav>`;

// The thirty seconds --------------------------------------------------------------

let ticking = null;
const left = () => 30 - Math.floor(Date.now() / 1000) % 30;

async function drain(secret) {
  clearInterval(ticking);
  const layers = [...document.querySelectorAll('.drain')];
  let shown = null;
  const tick = async () => {
    const step = Math.floor(Date.now() / 30_000);
    for (const el of document.querySelectorAll('[data-left]')) el.textContent = left();
    if (step === shown) return;
    shown = step;
    const code = await c.codeAt(secret, step);
    for (const layer of layers) {
      const cells = layer.querySelectorAll('.digits b');
      [...code].forEach((digit, i) => {
        if (cells[i].textContent === digit) return;
        cells[i].textContent = digit;
        cells[i].classList.remove('new');
        void cells[i].offsetWidth;
        cells[i].classList.add('new');
      });
      layer.querySelector('.digits').setAttribute('aria-label', `The code is ${[...code].join(' ')}`);
    }
  };
  document.querySelector('.drain.over').style.animationDelay = `-${(Date.now() / 1000) % 30}s`;
  await tick();
  fitDigits();
  ticking = setInterval(tick, 250);
}

// The typeface has a width axis, so the digits always fill the screen.
function fitDigits() {
  const [digits] = document.querySelectorAll('.drain .digits');
  if (!digits) return;
  const cell = digits.querySelector('b').getBoundingClientRect().width;
  const probe = document.createElement('b');
  probe.textContent = '0';
  probe.className = 'probe';
  digits.append(probe);
  const rows = innerWidth > 700 ? 1 : 2; // three above three on a phone
  const tall = rows === 1 ? Math.min(digits.clientWidth * 0.42, Math.max(150, innerHeight * 0.5)) : Math.min(cell * 1.75, innerHeight * 0.3);
  let width = 50, size = tall;
  probe.style.fontSize = '100px';
  const measure = (w) => { probe.style.fontStretch = `${w}%`; return probe.getBoundingClientRect().width / 100; };
  for (let low = 50, high = 150, i = 0; i < 8; i++) {
    width = (low + high) / 2;
    if (measure(width) * size > cell * 0.97) high = width; else low = width;
  }
  size = Math.min(size, cell * 0.97 / measure(width));
  probe.remove();
  for (const one of document.querySelectorAll('.digits')) one.style.cssText = `font-size:${size}px;font-stretch:${width}%`;
}
addEventListener('resize', fitDigits);

// Home ----------------------------------------------------------------------------

const PLACES = {
  device: [['mine', 'my laptop'], ['unknown', 'a new device']],
  network: [['home', 'at home'], ['cafe', 'in a café']],
  hour: [['usual', 'at my usual time'], ['odd', 'at 3 in the morning']],
  failures: [['0', 'with no wrong tries'], ['1', 'after one wrong try'], ['3', 'after three wrong tries']],
};
const pick = (name, label, values = PLACES[name]) => html`<select name="${name}" aria-label="${label}">${values.map(([value, text]) => html`<option value="${value}">${text}</option>`)}</select>`;

async function homePage() {
  let secret = keep.get('phone');
  if (!secret) keep.set('phone', secret = c.b64url(crypto.getRandomValues(new Uint8Array(20))));
  const key = c.fromB64url(secret);
  const face = (over) => html`<div class="drain ${over ? 'over' : ''}" ${raw(over ? 'aria-hidden="true"' : '')}>
    <header class="bar">${links('home')}</header>
    <h1>Your password is one key. This is the second.</h1>
    <div class="digits" role="img">${Array.from({ length: 6 }, () => html`<b></b>`)}</div>
    <p class="count">A new one in <span data-left></span> seconds</p></div>`;

  top.innerHTML = '';
  view.innerHTML = html`
    <section class="stage">${face(false)}${face(true)}</section>

    <section class="page phone">
      ${raw(qrPicture(c.otpLink(key, 'your phone'), 'QR code for your authenticator app'))}
      <div>
        <h2>Ask your phone for it</h2>
        <p>Scan this with Google Authenticator, Microsoft Authenticator or any app like them. Your phone will show the same six digits as this page, without talking to it. Both know one secret and the time.</p>
        <form data-form="phone"><label for="phone-code">The six digits on your phone</label>
          <div class="row"><input id="phone-code" name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="7" required><button>Check</button></div>
          <p class="said" role="status"></p></form>
      </div>
    </section>

    <section class="band"><div class="page">
      <h2>When does it ask?</h2>
      <form class="sentence" data-form="none">I sign in from ${pick('device', 'Device')}, ${pick('network', 'Place')}, ${pick('hour', 'Time')}, ${pick('failures', 'Wrong passwords')}.</form>
      <div class="verdict" aria-live="polite"></div>
    </div></section>

    <section class="page">
      <h2>Three second keys</h2>
      <div class="scroll" tabindex="0" role="region" aria-label="Comparison of second keys"><table class="keys">
        <thead><tr><th></th><th>App on your phone</th><th>Passkey</th><th>Backup code</th></tr></thead>
        <tbody>
          <tr><th>What you do</th><td>Type six digits</td><td>Touch, look or type a PIN</td><td>Type ten letters from paper</td></tr>
          <tr><th>Works twice</th><td>No</td><td>No</td><td>No</td></tr>
          <tr><th>Works without a signal</th><td>Yes</td><td>Yes</td><td>Yes</td></tr>
          <tr><th>A copy of the site can use it</th><td class="bad">Yes, for 30 seconds</td><td>No</td><td class="bad">Yes, once</td></tr>
          <tr><th>In the stolen database</th><td>Useless alone</td><td>Only a public key</td><td>Useless alone</td></tr>
        </tbody></table></div>
      <p class="buttons"><a class="button" href="#/join">Make an account</a> <a href="#/break-in">Or try to break into one</a></p>
    </section>`.text;
  await drain(key);
  weigh();
  return null;
}

function weigh() {
  const form = view.querySelector('.sentence'), out = view.querySelector('.verdict');
  const { device, network, hour, failures } = Object.fromEntries(new FormData(form));
  const risk = assess({ knownDevice: device === 'mine', knownNetwork: network === 'home', failures: Number(failures), usualHour: hour === 'usual' });
  const words = {
    low: 'The password is enough.',
    medium: 'It asks for the second key.',
    high: 'It asks for the second key. And for a day, this sign-in can’t change any security settings.',
  }[risk.level];
  out.innerHTML = html`<p class="answer">${words}</p>
    <div class="scale" role="img" aria-label="${risk.score} of 100 points">
      ${risk.reasons.map((r) => html`<span style="width:${Math.min(r.points, 100)}%"><b>${r.points}</b></span>`)}
      <i style="left:${ASK}%">${ASK}: ask</i><i style="left:${CAREFUL}%">${CAREFUL}: be careful</i></div>
    <p class="reasons">${risk.reasons.length ? risk.reasons.map((r) => `${r.why}: ${r.points}`).join('. ') : 'Nothing odd'}. That makes ${risk.score}.</p>`.text;
}

// Making an account -----------------------------------------------------------------

let enrol = null;
function joinPage() {
  if (!enrol) {
    view.innerHTML = html`<section class="page narrow"><h1>Make an account</h1>
      <p>${isDemo ? 'This one lives only in your browser.' : 'You need your phone with an authenticator app.'}</p>
      <form class="form" data-form="sign-up">
        <label>User name<input name="username" autocomplete="username" maxlength="30" required></label>
        <label>Password<input name="password" type="password" autocomplete="new-password" minlength="8" maxlength="128" required></label>
        <p class="said" role="alert"></p><button>Next: your phone</button></form></section>`.text;
    return 'Make an account';
  }
  if (!enrol.backup) {
    view.innerHTML = html`<section class="page narrow"><h1>Now your phone</h1>
      <p>Scan this with your authenticator app, then type what it shows. That proves the phone has the secret before anything depends on it.</p>
      <div class="scan">${raw(qrPicture(enrol.link, 'QR code for your authenticator app'))}
        <details><summary>Can't scan it?</summary><p>Type this into the app: <code>${enrol.secret.match(/.{4}/g).join(' ')}</code></p></details></div>
      <form class="form" data-form="confirm"><label>The six digits<input name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="7" required></label>
        ${isDemo && html`<p><button type="button" class="plain" data-do="peek">I have no phone here. Show me the code</button></p>`}
        <p class="said" role="alert"></p><button>Finish</button></form></section>`.text;
    return 'Now your phone';
  }
  view.innerHTML = codesPage(enrol.backup, 'Keep these somewhere else').text;
  return 'Backup codes';
}

const codesPage = (codes, title) => html`<section class="page narrow"><h1>${title}</h1>
  <p>For the day you lose your phone. Each code works once. We show them now and never again, because we only keep a fingerprint of them.</p>
  <ul class="codes">${codes.map((code) => html`<li>${code}</li>`)}</ul>
  <p class="buttons"><button data-do="save-codes">Save as a file</button> <a href="#/account" data-do="done">I wrote them down</a></p></section>`;

// Signing in --------------------------------------------------------------------------

let begun = null;
function signInPage() {
  if (!begun) {
    view.innerHTML = html`<section class="page narrow"><h1>Sign in</h1>
      <form class="form" data-form="begin">
        <label>User name<input name="username" autocomplete="username webauthn" maxlength="60" required value="${keep.get('name') ?? ''}"></label>
        <label>Password<input name="password" type="password" autocomplete="current-password" required></label>
        ${isDemo && html`<div class="sentence small">In this demo you decide where you are. I'm on
          ${pick('device', 'Device', [['mine', 'this browser'], ['unknown', 'a new device']])}, ${pick('network', 'Place')}, ${pick('hour', 'Time')}.</div>`}
        <p class="said" role="alert"></p><button>Sign in</button></form>
      <p>New here? <a href="#/join">Make an account</a></p></section>`.text;
    return 'Sign in';
  }
  view.innerHTML = html`<section class="page narrow"><h1>Second key, please</h1>
    <p>The password is right, but this sign-in looks a little odd.</p>
    <ul class="why">${begun.reasons.map((r) => html`<li><b>${r.points}</b> ${r.why}</li>`)}<li class="sum"><b>${begun.score}</b> ${begun.level === 'high' ? 'For a day, it won’t be able to change security settings' : 'From 25 we ask'}</li></ul>
    ${begun.passkey && html`<p><button data-do="use-passkey">Use your passkey</button></p><p class="or">or</p>`}
    <form class="form" data-form="finish"><label>Six digits from your app, or a backup code<input name="value" autocomplete="one-time-code" maxlength="14" required></label>
      ${isDemo && html`<p><button type="button" class="plain" data-do="peek">I have no phone here. Show me the code</button></p>`}
      <p class="said" role="alert"></p><button>Open</button></form>
    <p><button class="plain" data-do="start-over">Start again</button></p></section>`.text;
  return 'Second key, please';
}

// The account ---------------------------------------------------------------------------

async function accountPage() {
  if (!who) {
    location.hash = '#/sign-in';
    return 'Sign in';
  }
  const { canUsePasskeys } = await import('./webauthn.js');
  view.innerHTML = html`<section class="page">
    <h1>You're in, ${who.username}</h1>
    ${who.limited && html`<p class="notice">This sign-in looked risky, so it can't change security settings for a day. Sign in from a device you've used before to do that.</p>`}

    <h2>Your second keys</h2>
    <table><tbody>
      <tr><th>App on your phone</th><td>Set up</td><td></td></tr>
      ${who.passkeys.map((key) => html`<tr><th>Passkey: ${key.name}</th><td>Since ${day(key.added)}</td><td class="end"><button class="plain" data-do="remove-passkey" data-id="${key.id}" aria-label="Remove the passkey ${key.name}">Remove</button></td></tr>`)}
      <tr><th>Backup codes</th><td>${who.codes_left} of 10 left</td><td class="end"><button class="plain" data-do="new-codes">Make new ones</button></td></tr>
    </tbody></table>
    ${canUsePasskeys() ? html`<form class="row add" data-form="passkey"><label>Name for a new passkey<input name="name" maxlength="40" placeholder="My phone" required></label><button>Add a passkey</button><p class="said" role="alert"></p></form>`
      : html`<p>This browser can't use passkeys here.</p>`}

    <h2>Devices we know</h2>
    <table><tbody>${who.devices.map((device) => html`<tr><th>${device.label}${device.this && ' (this one)'}</th><td>${day(device.last)}</td>
      <td class="end">${!device.this && html`<button class="plain" data-do="forget" data-id="${device.id}" aria-label="Forget ${device.label}">Forget it</button>`}</td></tr>`)}</tbody></table>

    <h2>What happened</h2>
    <div class="scroll log" tabindex="0" role="region" aria-label="What happened"><table><tbody>${who.events.map((e) => html`<tr><td>${day(e.at)}</td><th>${e.what}</th><td>${e.detail}</td></tr>`)}</tbody></table></div>
    <p class="buttons"><button data-do="sign-out">Sign out</button></p></section>`.text;
  return 'Your account';
}

// Breaking in ------------------------------------------------------------------------------

let attacks = null;
async function breakInPage() {
  attacks ??= await import('./attacks.js');
  view.innerHTML = html`<section class="split">
    <div class="list"><h1>Break into Nafi's account</h1>
      <p>You have his password. Everything below runs for real, against a fresh copy of the sign-in code in this page.</p>
      <ol>${attacks.ATTACKS.map(({ title }, i) => html`<li><button data-do="attack" data-n="${i}">${title}</button></li>`)}</ol></div>
    <div class="talk" aria-live="polite"><p class="empty">Pick an attack.</p></div></section>`.text;
  return "Break into Nafi's account";
}

let running = 0;
async function runAttack(button) {
  const mine = ++running, out = view.querySelector('.talk');
  for (const other of view.querySelectorAll('.list button')) other.removeAttribute('aria-current');
  button.setAttribute('aria-current', 'true');
  out.innerHTML = html`<h2>${attacks.ATTACKS[button.dataset.n].title}</h2><dl></dl>`.text;
  if (out.getBoundingClientRect().top > innerHeight * 0.6 || innerWidth < 900) out.scrollIntoView({ block: 'start', behavior: 'smooth' });
  const lines = [];
  const { inside, lesson } = await attacks.attack(button.dataset.n, (speaker, text) => lines.push([speaker, text]));
  const calm = matchMedia('(prefers-reduced-motion: reduce)').matches;
  for (const [speaker, text] of lines) {
    if (mine !== running) return;
    out.querySelector('dl')?.insertAdjacentHTML('beforeend', html`<div class="${speaker}"><dt>${{ you: 'You', site: 'The site', note: '' }[speaker]}</dt><dd>${text}</dd></div>`.text);
    if (!calm) await new Promise((done) => setTimeout(done, 260));
  }
  if (mine !== running) return;
  out.insertAdjacentHTML('beforeend', html`<div class="end-of-it ${inside ? 'lost' : ''}"><strong>${inside ? "You're in." : 'You’re out.'}</strong><p>${lesson}</p></div>`.text);
}

// What the buttons do -----------------------------------------------------------------------

const place = (data) => engine?.from({
  device: data.device === 'unknown' ? 'unknown' : 'mine', label: data.device === 'unknown' ? 'A new device' : 'This browser',
  network: data.network === 'cafe' ? '198.51.100.0/24' : '203.0.113.0/24', hour: data.hour === 'odd' ? 'odd' : null,
});
const wrongIs = (problem) => { if (problem.status === 410) begun = null; throw problem; };

// Setting the address it already has would change nothing, so draw the page again.
const goTo = async (address) => { if (location.hash === address) await show(); else location.hash = address; };

const actions = {
  'sign-out': async () => { await call('sign-out'); begun = enrol = null; await goTo('#/sign-in'); },
  'start-over': async () => { begun = null; await show(); },
  done: async () => { enrol = null; await goTo('#/account'); },
  forget: async ({ id }) => { await call('forget-device', { id: Number(id) }); await show(true); toast('Forgotten. It will be asked for the second key.'); },
  'remove-passkey': async ({ id }) => { await call('remove-passkey', { id }); await show(true); toast('Passkey removed.'); },
  'new-codes': async () => {
    const { backup_codes } = await call('new-codes');
    enrol = { backup: backup_codes };
    view.innerHTML = codesPage(backup_codes, 'Ten new codes').text;
    scrollTo(0, 0);
  },
  'save-codes': async () => {
    const link = document.createElement('a');
    link.href = URL.createObjectURL(new Blob([`Second Key backup codes\nEach one works once.\n\n${enrol.backup.join('\n')}\n`], { type: 'text/plain' }));
    link.download = 'second-key-backup-codes.txt';
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 10_000);
  },
  peek: async () => {
    const name = enrol?.username ?? begun?.username;
    const input = view.querySelector('input');
    input.value = split(await engine.codeFor(name));
    if (!enrol && keep.get('used') === input.value) { // the next code, if this one is spent
      input.value = split(await engine.codeFor(name, 1));
    }
    input.focus();
  },
  'use-passkey': async () => {
    const { usePasskey } = await import('./webauthn.js');
    const value = await usePasskey(begun.passkey);
    await call('finish', { challenge: begun.challenge, kind: 'passkey', value }).catch(wrongIs);
    begun = null;
    await goTo('#/account');
  },
};

const forms = {
  phone: async ({ code }, form) => {
    const secret = c.fromB64url(keep.get('phone'));
    const last = keep.get('phone-step') ?? 0, now = Date.now() / 1000;
    const step = await c.matchingStep(secret, code, now, last);
    if (step === null) throw new Error((await c.matchingStep(secret, code, now)) ? 'That code was used already. Wait for the next one.' : 'That code is wrong. Is the clock on your phone right?');
    keep.set('phone-step', step);
    form.querySelector('.said').textContent = 'That’s it. Now send the same code again.';
    form.querySelector('.said').classList.add('good');
  },
  'sign-up': async (data) => { place({}); enrol = await call('sign-up', data); await show(); },
  confirm: async ({ code }) => {
    const { backup_codes } = await call('confirm', { enrol: enrol.enrol, code }).catch((problem) => { if (problem.status === 410) enrol = null; throw problem; });
    keep.set('name', enrol.username);
    keep.set('used', split(code.replace(/\s/g, '')));
    enrol = { backup: backup_codes };
    await show();
  },
  begin: async (data) => {
    place(data);
    const answer = await call('begin', { username: data.username, password: data.password });
    keep.set('name', data.username.trim().toLowerCase());
    if (answer.session) { await goTo('#/account'); return; }
    begun = { ...answer, username: data.username.trim().toLowerCase() };
    await show();
  },
  finish: async ({ value }) => {
    const plain = value.replace(/\s/g, '');
    await call('finish', { challenge: begun.challenge, kind: /^\d{6}$/.test(plain) ? 'code' : 'backup', value }).catch(wrongIs);
    if (/^\d{6}$/.test(plain)) keep.set('used', split(plain));
    begun = null;
    await goTo('#/account');
  },
  passkey: async ({ name }) => {
    const { makePasskey } = await import('./webauthn.js');
    const start = await call('start-passkey');
    await call('add-passkey', { token: start.token, answer: await makePasskey(start), name });
    await show(true);
    toast('Passkey added. Sign out and try it.');
  },
  none: async () => {},
};

document.addEventListener('click', async (event) => {
  const button = event.target.closest('[data-do]');
  if (!button) return;
  event.preventDefault();
  if (button.dataset.do === 'attack') { runAttack(button); return; }
  button.disabled = true;
  try {
    await actions[button.dataset.do](button.dataset);
  } catch (problem) {
    if (problem.status === 401 || problem.status === 410) await show();
    toast(problem.message);
  } finally {
    button.disabled = false;
  }
});

view.addEventListener('submit', async (event) => {
  event.preventDefault();
  const form = event.target, button = form.querySelector('button:not([type="button"])'), said = form.querySelector('.said');
  if (said) { said.textContent = ''; said.classList.remove('good'); }
  if (button) button.disabled = true;
  try {
    await forms[form.dataset.form](Object.fromEntries(new FormData(form)), form);
  } catch (problem) {
    if (problem.status === 410) { await show(); toast(problem.message); }
    else if (said) said.textContent = problem.message;
  } finally {
    if (button) button.disabled = false;
  }
});
view.addEventListener('change', (event) => { if (event.target.closest('.band')) weigh(); });

// Pages ---------------------------------------------------------------------------------------

const pages = { '': homePage, join: joinPage, 'sign-in': signInPage, account: accountPage, 'break-in': breakInPage };

async function show(stay = false) {
  const name = location.hash.replace(/^#\/?/, '');
  const page = Object.hasOwn(pages, name) ? name : '';
  const from = scrollY;
  if (!stay) document.querySelector('#toast').classList.remove('on');
  clearInterval(ticking);
  running++;
  try {
    await refresh();
    top.innerHTML = page ? html`<header class="bar solid">${links(page)}</header>`.text : '';
    const title = await pages[page]();
    document.title = title ? `${title} | Second Key` : 'Second Key: sign-in that asks for more when something looks odd';
  } catch (problem) {
    view.innerHTML = html`<section class="page narrow"><h1>That didn't work</h1><p>${problem.message}</p></section>`.text;
  }
  for (const link of document.querySelectorAll('.drain.over a')) link.tabIndex = -1;
  scrollTo(0, stay ? from : 0);
}

document.querySelector('#about').textContent = isDemo
  ? 'A demo. Accounts stay in your browser, and your phone never talks to this page.'
  : 'Running on your own Python server.';
addEventListener('hashchange', async () => { if (location.hash !== '#/join') enrol = enrol?.backup ? null : enrol; await show(); view.focus({ preventScroll: true }); });
await document.fonts.load('900 100px Anybody');
await show();
