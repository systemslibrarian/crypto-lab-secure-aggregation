/** ECDSA P-256 / SHA-256 signing keys (the consistency check) and ECDH P-256 key agreement (the pairwise masks), on WebCrypto. */
import { canonical, type Json } from './canonical';

const ALG = { name: 'ECDSA', namedCurve: 'P-256' } as const;
const SIGN = { name: 'ECDSA', hash: 'SHA-256' } as const;
const enc = new TextEncoder();

export const toHex = (bytes: Uint8Array): string => [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('');
export const fromHex = (hex: string): Uint8Array<ArrayBuffer> => {
  if (!/^(?:[0-9a-f]{2})*$/.test(hex)) throw new TypeError('Not lowercase hex.');
  return Uint8Array.from(hex.match(/../g) ?? [], (b) => parseInt(b, 16));
};

export async function sha256Hex(data: string | Uint8Array<ArrayBuffer>): Promise<string> {
  return toHex(new Uint8Array(await crypto.subtle.digest('SHA-256', typeof data === 'string' ? enc.encode(data) : data)));
}

export interface PublicKey {
  readonly keytype: 'ecdsa';
  readonly scheme: 'ecdsa-sha2-nistp256';
  readonly keyval: { readonly public: string };
}

export interface KeyPair {
  readonly keyid: string;
  readonly name: string;
  readonly publicKey: PublicKey;
  readonly cryptoPublic: CryptoKey;
  readonly cryptoPrivate: CryptoKey;
}

/** A key's id is the SHA-256 of the canonical JSON of its public part. */
export async function generateKey(name: string): Promise<KeyPair> {
  const pair = (await crypto.subtle.generateKey(ALG, true, ['sign', 'verify'])) as CryptoKeyPair;
  const raw = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey));
  const publicKey: PublicKey = { keytype: 'ecdsa', scheme: 'ecdsa-sha2-nistp256', keyval: { public: toHex(raw) } };
  const keyid = await sha256Hex(canonical(publicKey as unknown as Json));
  return { keyid, name, publicKey, cryptoPublic: pair.publicKey, cryptoPrivate: pair.privateKey };
}

export async function importPublic(pk: PublicKey): Promise<CryptoKey> {
  return crypto.subtle.importKey('raw', fromHex(pk.keyval.public), ALG, true, ['verify']);
}

export async function signCanonical(signed: Json, key: KeyPair): Promise<string> {
  return toHex(new Uint8Array(await crypto.subtle.sign(SIGN, key.cryptoPrivate, enc.encode(canonical(signed)))));
}

export async function verifyCanonical(signed: Json, sigHex: string, key: CryptoKey): Promise<boolean> {
  let sig: Uint8Array<ArrayBuffer>;
  try {
    sig = fromHex(sigHex);
  } catch {
    return false;
  }
  if (sig.length !== 64) return false;
  return crypto.subtle.verify(SIGN, key, sig, enc.encode(canonical(signed)));
}

// ── ECDH P-256: the key agreement behind each pairwise mask ──────────────────

const ECDH = { name: 'ECDH', namedCurve: 'P-256' } as const;
const b64u = (bytes: Uint8Array): string => btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64u = (s: string): Uint8Array<ArrayBuffer> => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
export const bytesToBig = (bytes: Uint8Array): bigint => BigInt(`0x${toHex(bytes) || '0'}`);
export const bigToBytes = (x: bigint, length: number): Uint8Array<ArrayBuffer> => fromHex(x.toString(16).padStart(length * 2, '0'));

/** A masking key pair. The private scalar d is kept so that it can be secret-shared. */
export interface MaskKey {
  readonly publicHex: string;
  readonly d: bigint;
  readonly privateKey: CryptoKey;
}

export async function generateMaskKey(): Promise<MaskKey> {
  const pair = (await crypto.subtle.generateKey(ECDH, true, ['deriveBits'])) as CryptoKeyPair;
  const publicHex = toHex(new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey)));
  const jwk = await crypto.subtle.exportKey('jwk', pair.privateKey);
  return { publicHex, d: bytesToBig(unb64u(jwk.d!)), privateKey: pair.privateKey };
}

/** Rebuild a private key from a reconstructed scalar and the public key it was advertised with. */
export async function maskKeyFromScalar(d: bigint, publicHex: string): Promise<CryptoKey> {
  const raw = fromHex(publicHex);
  const jwk: JsonWebKey = { kty: 'EC', crv: 'P-256', x: b64u(raw.subarray(1, 33)), y: b64u(raw.subarray(33, 65)), d: b64u(bigToBytes(d, 32)), ext: true };
  return crypto.subtle.importKey('jwk', jwk, ECDH, true, ['deriveBits']);
}

/** The shared secret of an ECDH agreement: the 32-byte x-coordinate, as hex. */
export async function agree(privateKey: CryptoKey, peerPublicHex: string): Promise<string> {
  const peer = await crypto.subtle.importKey('raw', fromHex(peerPublicHex), ECDH, true, []);
  return toHex(new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: peer }, privateKey, 256)));
}
