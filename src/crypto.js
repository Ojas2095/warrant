import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign as edSign, verify as edVerify } from 'node:crypto';

// Object keys are sorted so that the same data always signs to the same bytes.
export function canonical(value) {
  if (value === undefined) throw new TypeError('undefined cannot be signed');
  if (typeof value === 'number' && !Number.isFinite(value)) throw new TypeError('non-finite number cannot be signed');
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonical(value[k])}`).join(',')}}`;
}

export const sha256 = (text) => createHash('sha256').update(text).digest('hex');

export function newKeyPair() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return {
    publicKey: publicKey.export({ type: 'spki', format: 'der' }).toString('base64url'),
    privateKey: privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64url'),
  };
}

export function publicKeyOf(privateKey) {
  const key = createPrivateKey({ key: Buffer.from(privateKey, 'base64url'), type: 'pkcs8', format: 'der' });
  return createPublicKey(key).export({ type: 'spki', format: 'der' }).toString('base64url');
}

export function sign(payload, privateKey) {
  const key = createPrivateKey({ key: Buffer.from(privateKey, 'base64url'), type: 'pkcs8', format: 'der' });
  return edSign(null, Buffer.from(canonical(payload)), key).toString('base64url');
}

export function verify(payload, signature, publicKey) {
  try {
    const key = createPublicKey({ key: Buffer.from(publicKey, 'base64url'), type: 'spki', format: 'der' });
    return edVerify(null, Buffer.from(canonical(payload)), key, Buffer.from(signature, 'base64url'));
  } catch {
    return false;
  }
}
