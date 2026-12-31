/**
 * The pseudorandom generator that expands a 32-byte seed into a mask vector:
 * block j is SHA-256(seed ‖ j as 4 big-endian bytes), read as eight
 * big-endian 32-bit words. Python's kit reproduces it byte for byte.
 */
import { fromHex, sha256Bytes } from './sha';
import type { Vec } from './field';

export function prg(seedHex: string, length: number): number[] {
  const seed = fromHex(seedHex);
  if (seed.length !== 32) throw new TypeError('A PRG seed is 32 bytes.');
  const out: number[] = [];
  for (let j = 0; out.length < length; j++) {
    const block = new Uint8Array(36);
    block.set(seed);
    new DataView(block.buffer).setUint32(32, j);
    const d = new DataView(sha256Bytes(block).buffer);
    for (let w = 0; w < 8 && out.length < length; w++) out.push(d.getUint32(w * 4));
  }
  return out;
}

/** The mask u adds for its pair with v: +PRG(s_uv) if u > v, −PRG(s_uv) if u < v (Bonawitz et al., Δ). */
export const pairSign = (u: number, v: number): 1 | -1 => (u > v ? 1 : -1);
export const signedMask = (u: number, v: number, seedHex: string, length: number): Vec => prg(seedHex, length).map((x) => (pairSign(u, v) === 1 ? x : (2 ** 32 - x) % 2 ** 32));
