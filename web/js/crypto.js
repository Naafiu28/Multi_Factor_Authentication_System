// The same building blocks as mfa/hashing.py, mfa/totp.py and mfa/passkey.py,
// with the browser's own cryptography.

const text = new TextEncoder();
const { subtle } = crypto;

export const hex = (bytes) => [...new Uint8Array(bytes)].map((b) => b.toString(16).padStart(2, '0')).join('');
export const b64url = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes))).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
export const fromB64url = (value) => Uint8Array.from(atob(String(value).replaceAll('-', '+').replaceAll('_', '/')), (c) => c.charCodeAt(0));
export const token = () => b64url(crypto.getRandomValues(new Uint8Array(32)));
export const fingerprint = async (value) => hex(await subtle.digest('SHA-256', text.encode(value)));

async function hmac(hash, key, data) {
  const imported = await subtle.importKey('raw', key, { name: 'HMAC', hash }, false, ['sign']);
  return new Uint8Array(await subtle.sign('HMAC', imported, data));
}

// Passwords ----------------------------------------------------------------------

async function pbkdf2(password, salt, rounds) {
  const key = await subtle.importKey('raw', text.encode(password), 'PBKDF2', false, ['deriveBits']);
  return hex(await subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: text.encode(salt), iterations: rounds }, key, 256));
}
export async function hashPassword(password, rounds) {
  const salt = token();
  return `pbkdf2_sha256$${rounds}$${salt}$${await pbkdf2(password, salt, rounds)}`;
}
export async function checkPassword(password, stored) {
  const [, rounds, salt, digest] = stored.split('$');
  return (await pbkdf2(password, salt, Number(rounds))) === digest;
}

// Backup codes -------------------------------------------------------------------

const LETTERS = '23456789ABCDEFGHJKMNPQRSTVWXYZ';
export function backupCode() {
  let code = '';
  while (code.length < 10) {
    const [n] = crypto.getRandomValues(new Uint8Array(1));
    if (n < 240) code += LETTERS[n % 30]; // 240 = 8 x 30, so every letter is as likely
  }
  return `${code.slice(0, 5)}-${code.slice(5)}`;
}
export const backupHash = async (key, user, code) =>
  hex(await hmac('SHA-256', key, text.encode(`backup/${user}/${String(code).toUpperCase().replace(/[^\p{L}\p{N}]/gu, '')}`)));

// Six digits ---------------------------------------------------------------------

export const STEP = 30;
export const secretFor = (key, user, nonce) => hmac('SHA-1', key, text.encode(`totp/${user}/${nonce}`));

export async function codeAt(secret, step) {
  const counter = new DataView(new ArrayBuffer(8));
  counter.setBigUint64(0, BigInt(step));
  const digest = await hmac('SHA-1', secret, counter.buffer);
  const offset = digest[19] & 15;
  const number = new DataView(digest.buffer).getUint32(offset) & 0x7fffffff;
  return String(number % 1_000_000).padStart(6, '0');
}

export async function matchingStep(secret, code, now, lastUsed = 0) {
  const digits = String(code).replace(/\s/g, '');
  if (!/^[0-9]{6}$/.test(digits)) return null;
  const here = Math.floor(now / STEP);
  let found = null;
  for (const step of [here - 1, here, here + 1]) {
    if ((await codeAt(secret, step)) === digits && step > lastUsed) found = step;
  }
  return found;
}

export function base32(bytes) {
  const letters = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = '';
  for (const b of bytes) bits += b.toString(2).padStart(8, '0');
  return bits.match(/.{1,5}/g).map((five) => letters[parseInt(five.padEnd(5, '0'), 2)]).join('');
}
export const otpLink = (secret, name) =>
  `otpauth://totp/Second%20Key:${encodeURIComponent(name)}?secret=${base32(secret)}&issuer=Second%20Key`;

// Passkeys -----------------------------------------------------------------------

const bad = (why) => { throw Object.assign(new Error(why), { passkey: true }); };
const P256 = '3059301306072a8648ce3d020106082a8648ce3d03010703420004';
const RSA = '06092a864886f70d010101'; // many Windows computers only make these

async function readKey(spki) {
  const how = spki.length === 91 && hex(spki).startsWith(P256) ? { name: 'ECDSA', namedCurve: 'P-256' }
    : hex(spki.slice(0, 40)).includes(RSA) ? { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' } : bad("we can't read this kind of passkey");
  const key = await subtle.importKey('spki', spki, how, false, ['verify']).catch(() => bad("we can't read this kind of passkey"));
  if (key.algorithm.modulusLength < 2048) bad("we can't read this kind of passkey");
  return key;
}

function checkClient(bytes, kind, challenge, origin) {
  let said;
  try {
    said = JSON.parse(new TextDecoder().decode(bytes));
  } catch {
    bad('unreadable passkey data');
  }
  if (said.type !== kind) bad('wrong kind of passkey answer');
  if (said.challenge !== challenge) bad('the passkey answered an old question');
  if (said.origin !== origin) bad(`the passkey was used on ${said.origin}, not here`);
}
async function checkDevice(data, rpId) {
  if (data.length < 37 || hex(data.slice(0, 32)) !== (await fingerprint(rpId))) bad('the passkey belongs to another site');
  if ((data[32] & 5) !== 5) bad('nobody confirmed it on the device');
  return new DataView(data.buffer, data.byteOffset).getUint32(33);
}

export async function checkNewPasskey(answer, challenge, origin, rpId) {
  checkClient(fromB64url(answer.clientData), 'webauthn.create', challenge, origin);
  const counter = await checkDevice(fromB64url(answer.authData), rpId);
  const key = fromB64url(answer.publicKey);
  await readKey(key);
  return { key: b64url(key), counter };
}

// The browser wants r and s as 64 plain bytes, and authenticators send them in DER
function plainSignature(der) {
  const out = new Uint8Array(64);
  let at = 2;
  if (der[0] !== 0x30 || der[1] !== der.length - 2) bad('not an ECDSA signature');
  for (const end of [32, 64]) {
    const size = der[at + 1];
    if (der[at] !== 2 || !size || size > 33) bad('not an ECDSA signature');
    const number = der.slice(at + 2, at + 2 + size).slice(-32);
    out.set(number, end - number.length);
    at += 2 + size;
  }
  if (at !== der.length) bad('not an ECDSA signature');
  return out;
}

export async function checkPasskey(answer, publicKey, lastCounter, challenge, origin, rpId) {
  const client = fromB64url(answer.clientData), data = fromB64url(answer.authData);
  checkClient(client, 'webauthn.get', challenge, origin);
  const counter = await checkDevice(data, rpId);
  const key = await readKey(fromB64url(publicKey));
  const sent = fromB64url(answer.signature);
  const signature = key.algorithm.name === 'ECDSA' ? plainSignature(sent) : sent;
  const signed = new Uint8Array([...data, ...new Uint8Array(await subtle.digest('SHA-256', client))]);
  if (!(await subtle.verify({ name: key.algorithm.name, hash: 'SHA-256' }, key, signature, signed))) bad('the signature is wrong');
  if ((counter || lastCounter) && counter <= lastCounter) bad('the counter went backwards, so this passkey may have been copied');
  return counter;
}
