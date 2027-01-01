// Ten attacks, run for real against a fresh copy of the engine.
import { createEngine } from './engine.js';
import * as c from './crypto.js';

const PASSWORD = 'correct horse battery';

// A victim called Nafi, whose password the attacker has already found out
async function scene(rounds = 1000) {
  let skipped = 0;
  const engine = createEngine({ clock: () => Date.now() / 1000 + skipped, origin: 'https://second-key.example', rounds });
  engine.from({ label: "Nafi's laptop" });
  const { enrol } = await engine.call('sign-up', { username: 'nafi', password: PASSWORD });
  const { backup_codes: backup } = await engine.call('confirm', { enrol, code: await engine.codeFor('nafi', -1) });
  const attacker = { device: 'unknown', network: '198.51.100.0/24', label: "The attacker's computer" };
  return {
    engine, backup,
    attacker: () => engine.from(attacker),
    owner: () => engine.from({ device: 'mine', network: '203.0.113.0/24', label: "Nafi's laptop" }),
    later: (seconds) => { skipped += seconds; },
    begin: () => engine.call('begin', { username: 'nafi', password: PASSWORD }),
  };
}

const answerOf = async (promise) => {
  try {
    const answer = await promise;
    return answer.session ? { in: true, text: `Welcome, ${answer.username}.` } : { text: `${answer.score} points. Second key, please.`, ...answer };
  } catch (problem) {
    return { refused: true, text: `${problem.message}.`.replace('..', '.') };
  }
};

export const ATTACKS = [
  {
    title: 'Guess the six digits',
    async run(say, s) {
      s.attacker();
      say('you', "nafi, and Nafi's real password");
      const start = await answerOf(s.begin());
      say('site', start.text);
      for (const code of ['000000', '123456', '111111', '654321', '888888']) {
        say('you', code);
        say('site', (await answerOf(s.engine.call('finish', { challenge: start.challenge, kind: 'code', value: code }))).text);
      }
      return [false, 'Five guesses, three right answers out of a million. That is a chance of 0.0015%, and after five such rounds the account stops answering for 15 minutes.'];
    },
  },
  {
    title: 'Read a code over the shoulder',
    async run(say, s) {
      const code = await s.engine.codeFor('nafi');
      s.owner();
      s.engine.from({ network: '192.0.2.0/24' });
      const own = await answerOf(s.begin());
      await s.engine.call('finish', { challenge: own.challenge, kind: 'code', value: code });
      say('note', `Nafi signs in at a café with ${code}. You see it, and you have 30 seconds.`);
      s.attacker();
      const start = await answerOf(s.begin());
      say('you', `The password, then ${code}`);
      say('site', (await answerOf(s.engine.call('finish', { challenge: start.challenge, kind: 'code', value: code }))).text);
      return [false, 'Each code works once. The server remembers the last one it accepted, and takes nothing older.'];
    },
  },
  {
    title: "Say you are on Nafi's laptop",
    async run(say, s) {
      for (const claim of ["Nafi's laptop", 'laptop-1']) {
        s.engine.from({ device: 'unknown', network: '203.0.113.0/24', label: claim });
        say('you', `The password, from "${claim}"`);
        say('site', (await answerOf(s.begin())).text);
      }
      return [false, 'A known device is not a name. It is 256 random bits in a cookie that page scripts can’t read.'];
    },
  },
  {
    title: 'Use a backup code twice',
    async run(say, s) {
      s.attacker();
      for (let i = 0; i < 2; i++) {
        s.engine.from({ network: `198.51.${100 + i}.0/24` });
        const start = await answerOf(s.begin());
        say(i ? 'you' : 'note', i ? `The password, then ${s.backup[0]}` : `Nafi has lost the phone and signs in with backup code ${s.backup[0]}. The paper ends up in the bin, and you find it.`);
        const end = await answerOf(s.engine.call('finish', { challenge: start.challenge, kind: 'backup', value: s.backup[0] }));
        if (i) say('site', end.text);
      }
      return [false, 'Using a code and crossing it out is one step in the database, so two people at the same moment can’t both win.'];
    },
  },
  {
    title: 'Come back to an old sign-in page',
    async run(say, s) {
      s.attacker();
      const start = await answerOf(s.begin());
      say('note', 'Nafi types the password on a shared computer, gets called away, and leaves the page open. Ten minutes later you sit down.');
      s.later(600);
      say('you', 'The right code');
      say('site', (await answerOf(s.engine.call('finish', { challenge: start.challenge, kind: 'code', value: await s.engine.codeFor('nafi') }))).text);
      return [false, 'The question expires after five minutes.'];
    },
  },
  {
    title: 'Guess the password',
    async run(say, s) {
      s.attacker();
      for (const guess of ['nafi123', 'password1', 'dhaka2026', 'cricket', 'iloveyou']) {
        say('you', guess);
        say('site', (await answerOf(s.engine.call('begin', { username: 'nafi', password: guess }))).text);
      }
      say('you', 'The right one, by luck');
      say('site', (await answerOf(s.begin())).text);
      s.owner();
      say('note', 'Meanwhile Nafi signs in on the laptop that is known.');
      const own = await answerOf(s.begin());
      say('site', own.text);
      return [false, 'Strangers are locked out for 15 minutes. Nafi is not: a known device has its own count, so you can’t lock the owner out either.'];
    },
  },
  {
    title: 'Find out who has an account',
    rounds: 600_000, // the real number, so that the times mean something
    async run(say, s) {
      s.attacker();
      for (const username of ['nafi', 'nobody']) {
        say('you', `${username}, with a wrong password`);
        const from = performance.now();
        const answer = await answerOf(s.engine.call('begin', { username, password: 'wrong password' }));
        say('site', `${answer.text} (${(performance.now() - from).toFixed(0)} ms)`);
      }
      return [false, 'The same words, after the same work. For a name that doesn’t exist, the server checks the password against a made-up hash.'];
    },
  },
  {
    title: 'Steal the database',
    async run(say, s) {
      const [user] = s.engine.peek().users, [code] = s.engine.peek().codes;
      say('you', 'A full copy of the accounts file');
      say('site', `password: ${user.password.slice(0, 46)}…`);
      say('site', `authenticator: ${user.nonce.slice(0, 30)}…`);
      say('site', `backup code: ${code.hash.slice(0, 30)}…`);
      const guess = await c.codeAt(await c.secretFor(new TextEncoder().encode('a key you have to guess'), user.id, user.nonce), Math.floor(Date.now() / 30000));
      say('you', `The password, then ${guess}, worked out from that authenticator value`);
      s.attacker();
      const start = await answerOf(s.begin());
      say('site', (await answerOf(s.engine.call('finish', { challenge: start.challenge, kind: 'code', value: guess }))).text);
      return [false, 'The authenticator secret is not in the database. It is worked out from this value and a key in another file, and you only have one of the two.'];
    },
  },
  {
    title: 'Copy the site, and wait for a passkey',
    async run(say, s) {
      const key = await softPasskey('https://second-key.example');
      const start = await s.engine.call('start-passkey');
      await s.engine.call('add-passkey', { token: start.token, answer: await key.make(start.challenge), name: 'Phone' });
      s.attacker();
      const begun = await answerOf(s.begin());
      say('note', 'Nafi gets a message, opens second-key-login.example, and sees the page he knows. Your copy passes every question on to the real site.');
      say('you', "Nafi's passkey answer, passed on");
      const answer = await key.use(begun.passkey.challenge, 'https://second-key-login.example');
      say('site', (await answerOf(s.engine.call('finish', { challenge: begun.challenge, kind: 'passkey', value: answer }))).text);
      return [false, 'The browser signs the address of the page it is really on. Nafi can be fooled by a copy. The passkey can’t.'];
    },
  },
  {
    title: 'Copy the site, and wait for six digits',
    async run(say, s) {
      s.attacker();
      const start = await answerOf(s.begin());
      const code = await s.engine.codeFor('nafi');
      say('note', `The same copy of the site, but Nafi uses an authenticator app and types ${code} into your page.`);
      say('you', `${code}, passed on within a few seconds`);
      const end = await answerOf(s.engine.call('finish', { challenge: start.challenge, kind: 'code', value: code }));
      say('site', end.text);
      const account = await s.engine.call('account');
      say('you', 'New backup codes, so that I can come back');
      say('site', (await answerOf(s.engine.call('new-codes'))).text);
      return [end.in === true && account.limited, 'This one works, here and on every site that uses six digits. What helps: the sign-in scored 60, so for a day it can’t change the locks. What fixes it: a passkey.'];
    },
  },
];

export async function attack(index, say) {
  const [inside, lesson] = await ATTACKS[index].run(say, await scene(ATTACKS[index].rounds));
  return { inside, lesson };
}

// A passkey without the chip, so that the page can play both sides
async function softPasskey(home) {
  const keys = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign']);
  const id = c.token();
  let counter = 0;
  const site = Uint8Array.from((await c.fingerprint(new URL(home).hostname)).match(/../g), (byte) => parseInt(byte, 16));
  const auth = () => new Uint8Array([...site, 5, 0, 0, 0, ++counter]);
  const client = (type, challenge, origin) => new TextEncoder().encode(JSON.stringify({ type, challenge, origin }));
  const number = (bytes) => {
    const n = [...bytes];
    while (n.length > 1 && n[0] === 0 && n[1] < 128) n.shift();
    if (n[0] > 127) n.unshift(0);
    return [2, n.length, ...n];
  };
  return {
    async make(challenge) {
      const spki = await crypto.subtle.exportKey('spki', keys.publicKey);
      return { id, clientData: c.b64url(client('webauthn.create', challenge, home)), authData: c.b64url(auth()), publicKey: c.b64url(spki) };
    },
    async use(challenge, origin) {
      const said = client('webauthn.get', challenge, origin), data = auth();
      const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', said));
      const raw = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, keys.privateKey, new Uint8Array([...data, ...hash])));
      const body = [...number(raw.slice(0, 32)), ...number(raw.slice(32))];
      return { id, clientData: c.b64url(said), authData: c.b64url(data), signature: c.b64url(new Uint8Array([0x30, body.length, ...body])) };
    },
  };
}
