// mfa/service.py once more, for the page on GitHub Pages, where Python can't run.
// Accounts stay in the visitor's browser. tests/contract.test.mjs sends the same
// requests here and to the Python server, and every answer has to match.

import * as c from './crypto.js';
import { assess, isUsualHour } from './risk.js';

const MINUTE = 60, HOUR = 3600, DAY = 86400;
const MAX_FAILURES = 5, LOCK = 15 * MINUTE, TRIES = 5, CHALLENGE_LIFE = 5 * MINUTE;
const SESSION_LIFE = 12 * HOUR, SESSION_IDLE = 30 * MINUTE;
const COMMON = new Set(['password', 'password1', '12345678', '123456789', '1234567890', 'qwerty123', 'qwertyui', 'iloveyou',
  '11111111', '00000000', 'bangladesh', 'abcd1234', 'letmein1', 'football', 'sunshine']);

export class Refused extends Error {
  constructor(message, status = 400) {
    super(message);
    this.status = status;
  }
}
const refuse = (message, status) => { throw new Refused(message, status); };
const length = (value) => [...value].length;

export function createEngine({ storage = null, name = 'second-key', clock = () => Date.now() / 1000, origin = 'http://localhost:8000', rounds = 600_000 } = {}) {
  const rpId = new URL(origin).hostname;
  const empty = () => ({ next: 1, users: [], codes: [], passkeys: [], devices: [], networks: [], failures: [], challenges: [], sessions: [], events: [] });
  const load = (part) => {
    try {
      return JSON.parse(storage?.getItem(`${name}/${part}`) ?? 'null');
    } catch {
      return null;
    }
  };
  const save = (part, value) => {
    try {
      storage?.setItem(`${name}/${part}`, JSON.stringify(value));
    } catch {
      // Private windows can refuse. The demo then lasts until the tab closes.
    }
  };

  // Three things that a real installation keeps in three places
  let db = load('database') ?? empty();
  let cookies = load('cookies') ?? {};
  let serverKey = load('server-key');
  if (!serverKey) save('server-key', serverKey = c.token());
  const key = c.fromB64url(serverKey);
  const nobody = c.hashPassword(c.token(), rounds);

  let where = { device: 'mine', network: '203.0.113.0/24', label: 'This browser', hour: null };
  const now = () => clock();
  // The device cookie this request would carry
  const shown = () => ({ mine: cookies.device, guest: cookies.guest }[where.device]);
  const id = () => db.next++;
  const note = (account, what, detail = '') => db.events.push({ id: id(), account, what, detail, at: now() });
  const userOf = (userId) => db.users.find((u) => u.id === userId);

  async function challenge(user, purpose, level) {
    const token = c.token(), nonce = c.token();
    db.challenges = db.challenges.filter((one) => one.at >= now() - DAY);
    db.challenges.push({ hash: await c.fingerprint(token), user, purpose, level, nonce, tries: 0, at: now() });
    return { token, nonce };
  }
  const drop = (one) => { db.challenges = db.challenges.filter((other) => other !== one); };

  async function takeTry(token, purpose) {
    const hash = await c.fingerprint(token);
    const row = db.challenges.find((one) => one.hash === hash && one.purpose === purpose) ?? refuse('This sign-in is over. Start again', 410);
    if (now() - row.at > CHALLENGE_LIFE * (purpose === 'enrol' ? 3 : 1) || row.tries >= TRIES) {
      drop(row);
      refuse(row.tries < TRIES ? 'This sign-in took too long. Start again' : 'Too many wrong tries. Start again', 410);
    }
    row.tries++;
    return row;
  }

  async function newCodes(user) {
    const codes = Array.from({ length: 10 }, c.backupCode);
    db.codes = db.codes.filter((one) => one.user !== user);
    for (const code of codes) db.codes.push({ user, hash: await c.backupHash(key, user, code), used: null });
    return codes;
  }

  async function knownDevice(user, device) {
    const hash = await c.fingerprint(device ?? '');
    return db.devices.find((one) => one.hash === hash && one.user === user);
  }

  async function letIn(user, device, level, how) {
    const at = now(), known = Boolean(device);
    device ??= c.token();
    const hash = await c.fingerprint(device);
    let row = db.devices.find((one) => one.hash === hash);
    if (!row) db.devices.push(row = { id: id(), user: user.id, hash, label: where.label.slice(0, 60), first: at });
    row.last = at;
    if (!db.networks.some((one) => one.user === user.id && one.prefix === where.network)) db.networks.push({ user: user.id, prefix: where.network });
    db.failures = db.failures.filter((one) => one.account !== user.username || one.device !== (known ? row.id : null));
    db.sessions = db.sessions.filter((one) => one.at >= at - SESSION_LIFE);
    const session = c.token();
    db.sessions.push({ hash: await c.fingerprint(session), user: user.id, device: row.id, limited: level === 'high' ? at + DAY : 0, at, last: at });
    note(user.username, 'Signed in', `${where.label}, ${how}`);
    cookies = where.device === 'mine' ? { session, device } : { session, device: cookies.device, guest: device };
    return { session: true, device: true, username: user.username, how };
  }

  async function inside(full = false) {
    const hash = await c.fingerprint(cookies.session ?? '');
    const row = db.sessions.find((one) => one.hash === hash);
    if (!row || now() - row.at > SESSION_LIFE || now() - row.last > SESSION_IDLE) refuse('Sign in first', 401);
    if (full && row.limited > now()) refuse("This sign-in looked risky, so it can't change security settings for a day", 403);
    row.last = now();
    return { row, user: userOf(row.user) };
  }

  const keys = {
    async code(user, value) {
      const secret = await c.secretFor(key, user.id, user.nonce);
      const step = await c.matchingStep(secret, String(value), now(), user.lastStep);
      if (step === null) {
        refuse((await c.matchingStep(secret, String(value), now())) === null ? 'That code is wrong' : 'That code was used already. Wait for the next one', 401);
      }
      user.lastStep = step;
      return 'authenticator app';
    },
    async backup(user, value) {
      const hash = await c.backupHash(key, user.id, value);
      const row = db.codes.find((one) => one.user === user.id && one.hash === hash && !one.used) ?? refuse('That backup code is wrong or was used already', 401);
      row.used = now();
      return 'backup code';
    },
    async passkey(user, value, nonce) {
      if (typeof value !== 'object' || !value) refuse("The passkey didn't answer", 401);
      const row = db.passkeys.find((one) => one.id === value.id && one.user === user.id) ?? refuse("This passkey isn't on your account", 401);
      try {
        row.counter = await c.checkPasskey(value, row.key, row.counter, nonce, origin, rpId);
      } catch (error) {
        refuse(`Passkey refused: ${error.passkey ? error.message : "'clientData'"}`, 401);
      }
      return 'passkey';
    },
  };

  const text = (data, field) => {
    const value = data[field] ?? '';
    if (typeof value !== 'string' || value.length > 5000) refuse(`"${field}" has to be text`);
    return value;
  };

  const actions = {
    async 'sign-up'(data) {
      const username = text(data, 'username').trim().toLowerCase(), password = text(data, 'password');
      if (!/^[a-z0-9][a-z0-9._-]{2,29}$/.test(username)) refuse('A user name has 3 to 30 letters, digits, dots or dashes');
      if (length(password) < 8) refuse('The password needs at least 8 characters');
      if (length(password) > 128) refuse('The password can have 128 characters at most');
      if (COMMON.has(password.toLowerCase()) || password.toLowerCase() === username) refuse('That password is one of the first that attackers try');
      const hash = await c.hashPassword(password, rounds);
      const old = db.users.find((u) => u.username === username);
      if (old && (old.confirmed || now() - old.at < 3 * CHALLENGE_LIFE)) refuse('That user name is taken', 409);
      if (old) db.users = db.users.filter((u) => u !== old);
      const user = { id: id(), username, password: hash, nonce: c.token(), lastStep: 0, at: now(), confirmed: null };
      db.users.push(user);
      const { token } = await challenge(user.id, 'enrol', 'low');
      const secret = await c.secretFor(key, user.id, user.nonce);
      return { enrol: token, username, secret: c.base32(secret), link: c.otpLink(secret, username) };
    },

    async confirm(data) {
      const row = await takeTry(text(data, 'enrol'), 'enrol'), user = userOf(row.user);
      const step = await c.matchingStep(await c.secretFor(key, user.id, user.nonce), text(data, 'code'), now());
      if (step === null) refuse("That isn't the code we expected. Check the clock on your phone", 401);
      drop(row);
      user.confirmed = now();
      user.lastStep = step;
      note(user.username, 'Account made');
      const backup_codes = await newCodes(user.id);
      return { ...(await letIn(user, null, 'low', 'authenticator app')), backup_codes };
    },

    async begin(data) {
      const username = text(data, 'username').trim().toLowerCase().slice(0, 60), password = text(data, 'password');
      const user = db.users.find((u) => u.username === username && u.confirmed);
      const right = (await c.checkPassword(password.slice(0, 1000), user?.password ?? (await nobody))) && Boolean(user);
      const device = shown();
      const seen = await knownDevice(user?.id, device), from = seen?.id ?? null;
      db.failures = db.failures.filter((one) => one.at >= now() - DAY);
      const mine = db.failures.filter((one) => one.account === username);
      if (mine.filter((one) => one.device === from && one.at > now() - LOCK).length >= MAX_FAILURES) {
        note(username, 'Refused', 'Too many wrong passwords');
        refuse('Too many wrong passwords. Wait 15 minutes', 429);
      }
      if (!right) {
        db.failures.push({ account: username, device: from, at: now() });
        note(username, 'Wrong password', where.label);
        refuse('The user name or the password is wrong', 401);
      }
      const hourOf = (at) => Math.floor(at / HOUR) % 24;
      const past = db.events.filter((e) => e.account === username && e.what === 'Signed in').slice(-50).map((e) => hourOf(e.at));
      const risk = assess({
        knownDevice: Boolean(seen),
        knownNetwork: db.networks.some((one) => one.user === user.id && one.prefix === where.network),
        failures: mine.filter((one) => one.at > now() - HOUR).length,
        usualHour: where.hour !== 'odd' && isUsualHour(hourOf(now()), past),
      });
      if (risk.level === 'low') return { ...risk, ...(await letIn(user, seen ? device : null, 'low', 'password, familiar device')) };
      const { token, nonce } = await challenge(user.id, 'sign-in', risk.level);
      note(username, 'Asked for the second key', `Score ${risk.score}`);
      const allow = db.passkeys.filter((one) => one.user === user.id).map((one) => one.id);
      return { ...risk, challenge: token, passkey: allow.length ? { challenge: nonce, rpId, allow } : null };
    },

    async finish(data) {
      const row = await takeTry(text(data, 'challenge'), 'sign-in'), user = userOf(row.user);
      const kind = text(data, 'kind');
      let how;
      try {
        how = await (Object.hasOwn(keys, kind) ? keys[kind] : () => refuse('There is no such kind of key'))(user, data.value, row.nonce);
      } catch (problem) {
        if (!(problem instanceof Refused) || !Object.hasOwn(keys, kind)) throw problem;
        note(user.username, 'Wrong second key', where.label);
        if (row.tries === TRIES) {
          drop(row);
          db.failures.push({ account: user.username, device: null, at: now() });
          refuse('Too many wrong tries. Start again', 410);
        }
        throw problem;
      }
      drop(row);
      const device = shown();
      return letIn(user, (await knownDevice(user.id, device)) ? device : null, row.level, how);
    },

    async account() {
      const { row, user } = await inside();
      return {
        username: user.username,
        limited: row.limited > now(),
        codes_left: db.codes.filter((one) => one.user === user.id && !one.used).length,
        passkeys: db.passkeys.filter((one) => one.user === user.id).map(({ id: key_, name: label, added }) => ({ id: key_, name: label, added })),
        devices: db.devices.filter((one) => one.user === user.id).sort((a, b) => b.last - a.last || b.id - a.id)
          .map((one) => ({ id: one.id, label: one.label, last: one.last, this: one.id === row.device })),
        events: db.events.filter((e) => e.account === user.username).slice(-30).reverse().map(({ what, detail, at }) => ({ what, detail, at })),
      };
    },

    async 'sign-out'() {
      const hash = await c.fingerprint(cookies.session ?? '');
      db.sessions = db.sessions.filter((one) => one.hash !== hash);
      delete cookies.session;
      return { done: true };
    },

    async 'forget-device'(data) {
      if (!Number.isInteger(data.id)) refuse('"id" has to be a number');
      const { user } = await inside(true);
      const device = db.devices.find((one) => one.id === data.id && one.user === user.id) ?? refuse('There is no such device', 404);
      db.devices = db.devices.filter((one) => one !== device);
      db.sessions = db.sessions.filter((one) => one.device !== device.id);
      note(user.username, 'Device forgotten', device.label);
      return { done: true };
    },

    async 'new-codes'() {
      const { user } = await inside(true);
      note(user.username, 'New backup codes', 'The old ones stopped working');
      return { backup_codes: await newCodes(user.id) };
    },

    async 'start-passkey'() {
      const { user } = await inside(true);
      const { token, nonce } = await challenge(user.id, 'passkey', 'low');
      return {
        token, challenge: nonce, rpId, username: user.username, user: await c.fingerprint(`user/${user.id}`),
        have: db.passkeys.filter((one) => one.user === user.id).map((one) => one.id),
      };
    },

    async 'add-passkey'(data) {
      const { user } = await inside(true);
      const row = await takeTry(text(data, 'token'), 'passkey');
      if (row.user !== user.id) refuse('This sign-in is over. Start again', 410);
      const answer = data.answer ?? {}, label = text(data, 'name').trim().slice(0, 40) || 'Passkey';
      let made;
      try {
        made = await c.checkNewPasskey(answer, row.nonce, origin, rpId);
      } catch (error) {
        refuse(`Passkey refused: ${error.passkey ? error.message : "'clientData'"}`);
      }
      if (db.passkeys.some((one) => one.id === answer.id)) refuse('This passkey is already on an account', 409);
      db.passkeys.push({ id: answer.id, user: user.id, key: made.key, counter: made.counter, name: label, added: now() });
      drop(row);
      note(user.username, 'Passkey added', label);
      return { done: true };
    },

    async 'remove-passkey'(data) {
      const wanted = text(data, 'id');
      const { user } = await inside(true);
      const row = db.passkeys.find((one) => one.id === wanted && one.user === user.id) ?? refuse('There is no such passkey', 404);
      db.passkeys = db.passkeys.filter((one) => one !== row);
      note(user.username, 'Passkey removed', row.name);
      return { done: true };
    },
  };

  // One request at a time, like the lock in the Python version
  let line = Promise.resolve();
  function call(action, data = {}) {
    const turn = line.then(async () => {
      const before = structuredClone({ db, cookies });
      try {
        return structuredClone(await (actions[action] ?? (() => refuse('There is nothing here', 404)))(data));
      } catch (problem) {
        if (!(problem instanceof Refused)) ({ db, cookies } = before);
        throw problem;
      } finally {
        save('database', db);
        save('cookies', cookies);
      }
    });
    line = turn.catch(() => {});
    return turn;
  }

  return {
    call,
    // What a visitor can pretend, and what an attacker can look at --------------------
    from(place) { where = { ...where, ...place }; },
    peek: () => structuredClone(db),
    cookies: () => ({ ...cookies }),
    async codeFor(username, shift = 0) {
      const user = db.users.find((u) => u.username === username);
      return c.codeAt(await c.secretFor(key, user.id, user.nonce), Math.floor(now() / c.STEP) + shift);
    },
    reset() {
      db = empty();
      cookies = {};
      save('database', db);
      save('cookies', cookies);
    },
  };
}
