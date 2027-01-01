// The live page runs web/js/engine.js, and a real installation runs Python. This
// sends the same requests to both. Every answer has to be the same.
//
//   API_URL=http://127.0.0.1:8000 node --test tests/contract.test.mjs
import { test, before, describe } from 'node:test';
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { createEngine } from '../web/js/engine.js';
import * as c from '../web/js/crypto.js';

const url = process.env.API_URL;
const origin = url ?? 'http://localhost:8000';
const engine = createEngine({ origin, rounds: url ? 600_000 : 1000 });
engine.from({ network: '127.0.0.0/24', label: 'Firefox on Linux' });

const js = async (action, data) => {
  try {
    return { status: 200, body: await engine.call(action, data) };
  } catch (problem) {
    if (!problem.status) throw problem;
    return { status: problem.status, body: { error: problem.message } };
  }
};

let jar = {};
const python = async (action, data = {}) => {
  const answer = await fetch(`${url}/api/${action}`, {
    method: 'POST',
    headers: { 'x-second-key': '1', 'user-agent': 'Gecko/20100101 Firefox/140.0 (X11; Linux x86_64)', cookie: Object.entries(jar).map((pair) => pair.join('=')).join('; ') },
    body: JSON.stringify(data),
  });
  for (const line of answer.headers.getSetCookie()) {
    const [name, value] = line.split(';')[0].split('=');
    if (value) jar[name] = value; else delete jar[name];
  }
  return { status: answer.status, body: await answer.json() };
};

// Random and timed values can't be equal. Their shape has to be.
const shapes = {
  enrol: /^[\w-]{43}$/, challenge: /^[\w-]{43}$/, token: /^[\w-]{43}$/, secret: /^[A-Z2-7]{32}$/, link: /^otpauth:\/\/totp\/Second%20Key:[\w.-]+\?secret=[A-Z2-7]{32}&issuer=Second%20Key$/,
  user: /^[0-9a-f]{64}$/,
};
const plain = (value, key) => {
  if (Array.isArray(value)) return key === 'backup_codes' ? value.map((code) => /^[2-9A-HJKMNP-TV-Z]{5}-[2-9A-HJKMNP-TV-Z]{5}$/.test(code)) : value.map((one) => plain(one));
  if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([name, inner]) => [name, plain(inner, name)]).sort());
  if (shapes[key] && typeof value === 'string') return shapes[key].test(value) ? `a good ${key}` : value;
  if (['at', 'last', 'added'].includes(key)) return Math.abs(value - Date.now() / 1000) < 300 ? 'a moment ago' : value;
  if (key === 'id' && typeof value === 'number') return 'a number';
  return value;
};

// Both sides have their own secrets, so a request can depend on what each answered before.
const sides = url ? { js, python } : { js };
const memory = Object.fromEntries(Object.keys(sides).map((side) => [side, {}]));
async function both(action, build = () => ({}), error) {
  const answers = {};
  for (const [name, call] of Object.entries(sides)) {
    const answer = await call(action, await build(memory[name], name));
    assert.equal(answer.body.error, error, name);
    Object.assign(memory[name], { last: answer.body });
    answers[name] = { status: answer.status, body: plain(answer.body) };
  }
  if (url) assert.deepEqual(answers.python, answers.js);
  return answers.js;
}

const unbase32 = (text) => {
  const bits = [...text].map((l) => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(l).toString(2).padStart(5, '0')).join('');
  return Uint8Array.from(bits.match(/.{8}/g), (byte) => parseInt(byte, 2));
};
// Codes work once. Steps run in milliseconds, so each code comes from one step further on.
const codeOf = (side, shift = 0) => c.codeAt(unbase32(side.secret), Math.floor(Date.now() / 30_000) + shift);

class SoftPasskey {
  async start(kind = 'ECDSA') {
    this.kind = kind;
    this.keys = await webcrypto.subtle.generateKey(kind === 'ECDSA' ? { name: kind, namedCurve: 'P-256' }
      : { name: kind, hash: 'SHA-256', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]) }, true, ['sign', 'verify']);
    this.id = c.token();
    this.counter = 0;
    return this;
  }
  async auth(flags = 5) {
    const counter = new DataView(new ArrayBuffer(4));
    counter.setUint32(0, ++this.counter);
    const site = Buffer.from(await c.fingerprint(new URL(origin).hostname), 'hex');
    return new Uint8Array([...site, flags, ...new Uint8Array(counter.buffer)]);
  }
  client(type, challenge, at = origin) { return new TextEncoder().encode(JSON.stringify({ type, challenge, origin: at })); }
  async make(challenge) {
    const spki = await webcrypto.subtle.exportKey('spki', this.keys.publicKey);
    return { id: this.id, clientData: c.b64url(this.client('webauthn.create', challenge)), authData: c.b64url(await this.auth()), publicKey: c.b64url(spki) };
  }
  async use(challenge, { at, flags } = {}) {
    const client = this.client('webauthn.get', challenge, at), auth = await this.auth(flags);
    const hash = new Uint8Array(await webcrypto.subtle.digest('SHA-256', client));
    const raw = new Uint8Array(await webcrypto.subtle.sign({ name: this.kind, hash: 'SHA-256' }, this.keys.privateKey, new Uint8Array([...auth, ...hash])));
    if (this.kind !== 'ECDSA') return { id: this.id, clientData: c.b64url(client), authData: c.b64url(auth), signature: c.b64url(raw) };
    const number = (bytes) => {
      let n = [...bytes];
      while (n.length > 1 && n[0] === 0 && n[1] < 128) n.shift();
      if (n[0] > 127) n.unshift(0);
      return [2, n.length, ...n];
    };
    const body = [...number(raw.slice(0, 32)), ...number(raw.slice(32))];
    return { id: this.id, clientData: c.b64url(client), authData: c.b64url(auth), signature: c.b64url(new Uint8Array([0x30, body.length, ...body])) };
  }
}

const PASSWORD = 'correct horse battery';
const name = `nafi${Date.now() % 100000}`;

describe(url ? 'the page and the Python server agree on' : 'the page promises', { concurrency: false }, () => {
  // Codes change every 30 seconds. Don't let that happen halfway through.
  before(async () => {
    const left = 30_000 - (Date.now() % 30_000);
    if (left < 20_000) await new Promise((done) => setTimeout(done, left + 100));
  });

  test('bad sign-ups', async () => {
    await both('sign-up', () => ({ username: 'ab', password: PASSWORD }), 'A user name has 3 to 30 letters, digits, dots or dashes');
    await both('sign-up', () => ({ username: name, password: 'short' }), 'The password needs at least 8 characters');
    await both('sign-up', () => ({ username: name, password: 'Password1' }), 'That password is one of the first that attackers try');
    await both('sign-up', () => ({ username: 7, password: PASSWORD }), '"username" has to be text');
    await both('nothing', undefined, 'There is nothing here');
    await both('account', undefined, 'Sign in first');
  });

  test('making an account', async () => {
    await both('sign-up', () => ({ username: ` ${name.toUpperCase()} `, password: PASSWORD }));
    for (const side of Object.values(memory)) Object.assign(side, side.last);
    await both('sign-up', () => ({ username: name, password: PASSWORD }), 'That user name is taken');
    await both('begin', () => ({ username: name, password: PASSWORD }), 'The user name or the password is wrong');
    await both('confirm', (side) => ({ enrol: side.enrol, code: '12345' }), "That isn't the code we expected. Check the clock on your phone");
    await both('confirm', async (side) => ({ enrol: side.enrol, code: await codeOf(side, -1) }));
    for (const side of Object.values(memory)) side.backup = side.last.backup_codes;
    await both('confirm', (side) => ({ enrol: side.enrol, code: '123456' }), 'This sign-in is over. Start again');
    const { body } = await both('account');
    assert.equal(body.codes_left, 10);
    assert.deepEqual(body.events.map((e) => e.what), ['Signed in', 'Account made', 'Wrong password']);
  });

  test('a familiar sign-in', async () => {
    await both('sign-out');
    await both('account', undefined, 'Sign in first');
    const { body } = await both('begin', () => ({ username: name, password: PASSWORD }));
    assert.equal(body.level, 'low');
  });

  test('a new device', async () => {
    jar = { old: jar.device };
    engine.from({ device: 'guest', label: 'Firefox on Linux' });
    const { body } = await both('begin', () => ({ username: name, password: PASSWORD }));
    assert.deepEqual([body.score, body.level, body.passkey], [35, 'medium', null]);
    for (const side of Object.values(memory)) side.challenge = side.last.challenge;
    await both('finish', (side) => ({ challenge: side.challenge, kind: 'code', value: '000' }), 'That code is wrong');
    await both('finish', async (side) => ({ challenge: side.challenge, kind: 'code', value: await codeOf(side, -1) }), 'That code was used already. Wait for the next one');
    await both('finish', (side) => ({ challenge: side.challenge, kind: 'backup', value: 'AAAAA-AAAAA' }), 'That backup code is wrong or was used already');
    await both('finish', (side) => ({ challenge: side.challenge, kind: 'magic', value: '' }), 'There is no such kind of key');
    await both('finish', async (side) => ({ challenge: side.challenge, kind: 'code', value: await codeOf(side) }));
    await both('finish', (side) => ({ challenge: side.challenge, kind: 'code', value: '000000' }), 'This sign-in is over. Start again');
    const { body: account } = await both('account');
    assert.equal(account.devices.length, 2);
  });

  test('backup codes', async () => {
    await both('sign-out');
    delete jar.device;
    engine.from({ device: 'unknown' });
    const start = async () => {
      await both('begin', () => ({ username: name, password: PASSWORD }));
      for (const side of Object.values(memory)) side.challenge = side.last.challenge;
    };
    await start();
    await both('finish', (side) => ({ challenge: side.challenge, kind: 'backup', value: ` ${side.backup[3].toLowerCase().replace('-', ' ')}` }));
    await both('sign-out');
    delete jar.device;
    await start();
    await both('finish', (side) => ({ challenge: side.challenge, kind: 'backup', value: side.backup[3] }), 'That backup code is wrong or was used already');
    await both('finish', (side) => ({ challenge: side.challenge, kind: 'backup', value: side.backup[4] }));
    const { body } = await both('account');
    assert.equal(body.codes_left, 8);
    await both('new-codes');
    await both('account');
  });

  test('passkeys', async () => {
    for (const side of Object.values(memory)) {
      side.key = await new SoftPasskey().start();
      side.key.id = `same-id-${name}`;
    }
    await both('start-passkey');
    await both('add-passkey', () => ({ token: 'x', answer: {}, name: '' }), 'This sign-in is over. Start again');
    for (const side of Object.values(memory)) side.start = side.last;
    await both('start-passkey');
    await both('add-passkey', async (side) => ({ token: side.last.token, answer: await side.key.make('old'), name: '' }), 'Passkey refused: the passkey answered an old question');
    await both('start-passkey');
    await both('add-passkey', async (side) => ({ token: side.last.token, answer: await side.key.make(side.last.challenge), name: 'My phone' }));
    await both('start-passkey');
    await both('add-passkey', async (side) => ({ token: side.last.token, answer: await side.key.make(side.last.challenge), name: 'Again' }), 'This passkey is already on an account');
    await both('account');
    await both('sign-out');
    delete jar.device;

    await both('begin', () => ({ username: name, password: PASSWORD }));
    for (const side of Object.values(memory)) Object.assign(side, { challenge: side.last.challenge, nonce: side.last.passkey.challenge });
    const use = (options, change = (answer) => answer) => async (side) => ({ challenge: side.challenge, kind: 'passkey', value: change(await side.key.use(side.nonce, options)) });
    await both('finish', use({ at: 'https://second-key.example' }), 'Passkey refused: the passkey was used on https://second-key.example, not here');
    await both('finish', use({ flags: 1 }), 'Passkey refused: nobody confirmed it on the device');
    await both('finish', use({}, (answer) => ({ ...answer, id: 'another' })), "This passkey isn't on your account");
    await both('finish', use({}, (answer) => ({ ...answer, signature: 'AAAA' })), 'Passkey refused: not an ECDSA signature');
    await both('finish', use());
    await both('remove-passkey', () => ({ id: 'nope' }), 'There is no such passkey');
    await both('remove-passkey', () => ({ id: `same-id-${name}` }));
  });

  test('the RSA passkeys of Windows Hello', async () => {
    for (const side of Object.values(memory)) {
      side.key = await new SoftPasskey().start('RSASSA-PKCS1-v1_5');
      side.key.id = `windows-${name}`;
    }
    await both('start-passkey');
    await both('add-passkey', async (side) => ({ token: side.last.token, answer: { ...(await side.key.make(side.last.challenge)), publicKey: c.b64url(new Uint8Array(91)) }, name: '' }),
      "Passkey refused: we can't read this kind of passkey");
    await both('start-passkey');
    await both('add-passkey', async (side) => ({ token: side.last.token, answer: await side.key.make(side.last.challenge), name: 'Work computer' }));
    await both('sign-out');
    delete jar.device;
    await both('begin', () => ({ username: name, password: PASSWORD }));
    for (const side of Object.values(memory)) Object.assign(side, { challenge: side.last.challenge, nonce: side.last.passkey.challenge });
    await both('finish', async (side) => {
      const value = await side.key.use(side.nonce);
      return { challenge: side.challenge, kind: 'passkey', value: { ...value, signature: c.b64url(c.fromB64url(value.signature).fill(7, 0, 9)) } };
    }, 'Passkey refused: the signature is wrong');
    await both('finish', async (side) => ({ challenge: side.challenge, kind: 'passkey', value: await side.key.use(side.nonce) }));
  });

  test('forgetting a device', async () => {
    await both('forget-device', () => ({ id: 'x' }), '"id" has to be a number');
    await both('forget-device', () => ({ id: 999999 }), 'There is no such device');
    const { body } = await both('account');
    await both('forget-device', (side) => ({ id: side.last.devices.find((d) => !d.this).id }));
    const { body: after } = await both('account');
    assert.equal(after.devices.length, body.devices.length - 1);
  });

  test('guessing', async () => {
    await both('sign-out');
    delete jar.device;
    for (let i = 0; i < 3; i++) await both('begin', () => ({ username: name, password: 'guess' }), 'The user name or the password is wrong');
    const { body } = await both('begin', () => ({ username: name, password: PASSWORD }));
    assert.deepEqual([body.score, body.level], [75, 'high']);
    for (const side of Object.values(memory)) side.challenge = side.last.challenge;
    for (let i = 0; i < 4; i++) await both('finish', (side) => ({ challenge: side.challenge, kind: 'code', value: 'guess' }), 'That code is wrong');
    await both('finish', (side) => ({ challenge: side.challenge, kind: 'code', value: 'guess' }), 'Too many wrong tries. Start again');
    await both('begin', () => ({ username: name, password: PASSWORD }));
    for (const side of Object.values(memory)) side.challenge = side.last.challenge;
    await both('finish', async (side) => ({ challenge: side.challenge, kind: 'code', value: await codeOf(side, 1) }));
    const { body: account } = await both('account');
    assert.equal(account.limited, true);
    await both('new-codes', undefined, "This sign-in looked risky, so it can't change security settings for a day");
    await both('sign-out');
    delete jar.device;
    for (let i = 0; i < 5; i++) await both('begin', () => ({ username: 'nobody-here', password: 'guess' }), 'The user name or the password is wrong');
    await both('begin', () => ({ username: 'nobody-here', password: 'guess' }), 'Too many wrong passwords. Wait 15 minutes');
  });
});
