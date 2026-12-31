/**
 * Shamir t-of-n secret sharing (Shamir 1979) over the prime field
 * GF(2^521 − 1), wide enough for a 32-byte seed or a P-256 private scalar.
 * Share x is the polynomial's value at x = 1, 2, …; any t shares fix the
 * polynomial and its constant term, the secret; t − 1 shares say nothing.
 */
export const P = (1n << 521n) - 1n;
export interface Share { readonly x: number; readonly y: bigint }

const m = (a: bigint): bigint => ((a % P) + P) % P;
function inv(a: bigint): bigint {
  let [r0, r1, s0, s1] = [m(a), P, 1n, 0n];
  while (r1 !== 0n) {
    const q = r0 / r1;
    [r0, r1] = [r1, r0 - q * r1];
    [s0, s1] = [s1, s0 - q * s1];
  }
  if (r0 !== 1n) throw new RangeError('not invertible');
  return m(s0);
}

/** Split `secret` into shares for holders x = xs, any t of which reconstruct it. `coeff` supplies the t − 1 random coefficients. */
export function split(secret: bigint, t: number, xs: readonly number[], coeff: () => bigint): Share[] {
  if (secret < 0n || secret >= P) throw new RangeError('secret out of range');
  if (t < 1 || t > xs.length) throw new RangeError('threshold out of range');
  const a = [secret, ...Array.from({ length: t - 1 }, () => m(coeff()))];
  return xs.map((x) => ({ x, y: a.reduceRight((acc, c) => m(acc * BigInt(x) + c), 0n) }));
}

/** Lagrange interpolation at 0 from exactly the shares given (callers check there are at least t). */
export function reconstruct(shares: readonly Share[]): bigint {
  const xs = shares.map((s) => BigInt(s.x));
  if (new Set(xs).size !== xs.length || shares.length === 0) throw new RangeError('shares must have distinct x');
  return shares.reduce((acc, s, i) => {
    let num = 1n, den = 1n;
    xs.forEach((xj, j) => {
      if (j === i) return;
      num = m(num * -xj);
      den = m(den * (BigInt(s.x) - xj));
    });
    return m(acc + s.y * num * inv(den));
  }, 0n);
}
