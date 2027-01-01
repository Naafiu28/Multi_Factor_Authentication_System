// Asks the browser for a passkey: a fingerprint, a face, a PIN or a security key.
import { b64url, fromB64url } from './crypto.js';

export const canUsePasskeys = () => typeof PublicKeyCredential === 'function' && window.isSecureContext;

const reasons = {
  NotAllowedError: 'The passkey was cancelled, or it took too long.',
  InvalidStateError: 'This device already has a passkey for the account.',
  SecurityError: "Passkeys need https, or the address localhost.",
  NotSupportedError: 'This device can’t make the kind of passkey we need.',
};
const explain = (error) => { throw new Error(reasons[error.name] ?? `The passkey didn't work: ${error.message}`); };

export async function makePasskey({ challenge, rpId, username, user, have }) {
  const made = await navigator.credentials.create({
    publicKey: {
      challenge: fromB64url(challenge),
      rp: { id: rpId, name: 'Second Key' },
      user: { id: fromB64url(user.slice(0, 43)), name: username, displayName: username },
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }], // P-256, and RSA for Windows Hello
      authenticatorSelection: { residentKey: 'preferred', userVerification: 'required' },
      excludeCredentials: have.map((id) => ({ type: 'public-key', id: fromB64url(id) })),
      attestation: 'none',
    },
  }).catch(explain);
  const { response } = made;
  return { id: b64url(made.rawId), clientData: b64url(response.clientDataJSON), authData: b64url(response.getAuthenticatorData()), publicKey: b64url(response.getPublicKey()) };
}

export async function usePasskey({ challenge, rpId, allow }) {
  const used = await navigator.credentials.get({
    publicKey: { challenge: fromB64url(challenge), rpId, allowCredentials: allow.map((id) => ({ type: 'public-key', id: fromB64url(id) })), userVerification: 'required' },
  }).catch(explain);
  const { response } = used;
  return { id: b64url(used.rawId), clientData: b64url(response.clientDataJSON), authData: b64url(response.authenticatorData), signature: b64url(response.signature) };
}
