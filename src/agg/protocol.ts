/**
 * Secure aggregation in the manner of Bonawitz et al. (CCS 2017), the
 * honest-but-curious protocol with double masking, for one cohort:
 *
 *   0  AdvertiseKeys  every user publishes an ECDH P-256 masking public key;
 *   1  ShareKeys      every user Shamir-shares its masking private scalar s_u
 *                     and a self-mask seed b_u among the others (t of n);
 *   2  MaskedInput    y_u = x_u + PRG(b_u) + Σ_v Δ(u,v)·PRG(s_uv)  (mod 2^32),
 *                     s_uv from ECDH(s_u, s_v), Δ = +1 if u > v else −1;
 *   3  Unmasking      for each user, a survivor reveals EITHER its share of b_u
 *                     (u sent its input) OR its share of s_u (u dropped) —
 *                     never both — and the server removes every mask.
 *
 * Simplified: shares are handed to their holders directly (the protocol
 * encrypts them under a second key pair), and the actively secure version's
 * consistency round is not run.
 */
import { agree, bigToBytes, bytesToBig, generateMaskKey, maskKeyFromScalar, type MaskKey } from './crypto';
import { addVec, sumVecs, subVec, eqVec, type Vec } from './field';
import { prg, signedMask } from './prg';
import { reconstruct, split, type Share } from './shamir';
import { fromHex, sha256Bytes, toHex } from './sha';

export type RandomBytes = (n: number) => Uint8Array;
export const webRandom: RandomBytes = (n) => crypto.getRandomValues(new Uint8Array(n));

export interface Options {
  /** Shamir threshold: shares needed to reconstruct a user's secret. */
  readonly t: number;
  /** Double masking: add a self mask PRG(b_u). Off: pairwise masks only. */
  readonly selfMask: boolean;
}

export interface User {
  readonly id: number;
  readonly input: Vec;
  readonly mask: MaskKey;
  /** b_u, 32 bytes as hex. */
  readonly selfSeed: string;
  /** Shares this user holds of the others' secrets: owner → {s, b}. */
  readonly held: Map<number, { readonly s: Share; readonly b: Share }>;
  /** What this user has revealed for each owner, so it never reveals both. */
  readonly revealed: Map<number, 's' | 'b'>;
}

/** The pairwise seed: SHA-256 of the 32-byte ECDH shared secret. */
export const seedOf = (shared: string): string => toHex(sha256Bytes(fromHex(shared)));

export class Cohort {
  private readonly seeds = new Map<string, string>();
  private constructor(readonly users: readonly User[], readonly opts: Options, readonly m: number) {}

  /** Rounds 0 and 1: keys advertised, both secrets shared among the other users. */
  static async create(inputs: readonly Vec[], opts: Options, random: RandomBytes = webRandom): Promise<Cohort> {
    const n = inputs.length;
    if (opts.t < 2 || opts.t > n - 1) throw new RangeError(`threshold must be 2 to ${n - 1}`);
    const m = inputs[0].length;
    const coeff = (): bigint => bytesToBig(random(66));
    const users: User[] = [];
    for (const [id, input] of inputs.entries()) users.push({ id, input, mask: await generateMaskKey(), selfSeed: toHex(random(32)), held: new Map(), revealed: new Map() });
    for (const u of users) {
      const holders = users.filter((v) => v.id !== u.id);
      const xs = holders.map((v) => v.id + 1);
      const sShares = split(u.mask.d, opts.t, xs, coeff);
      const bShares = split(bytesToBig(fromHex(u.selfSeed)), opts.t, xs, coeff);
      holders.forEach((v, i) => v.held.set(u.id, { s: sShares[i], b: bShares[i] }));
    }
    return new Cohort(users, opts, m);
  }

  /** s_uv, computed by u with its own private key and v's public key (and cached for the pair). */
  async pairSeed(u: number, v: number): Promise<string> {
    const key = u < v ? `${u}-${v}` : `${v}-${u}`;
    let seed = this.seeds.get(key);
    if (!seed) {
      seed = seedOf(await agree(this.users[u].mask.privateKey, this.users[v].mask.publicHex));
      this.seeds.set(key, seed);
    }
    return seed;
  }

  /** Round 2: the masked input of u, masked against every other member of `cohort`. */
  async maskedInput(u: number, cohort: readonly number[]): Promise<number[]> {
    let y = [...this.users[u].input];
    if (this.opts.selfMask) y = addVec(y, prg(this.users[u].selfSeed, this.m));
    for (const v of cohort) if (v !== u) y = addVec(y, signedMask(u, v, await this.pairSeed(u, v), this.m));
    return y;
  }

  /**
   * Round 3, one survivor: told which users survived, it reveals its share of b_u
   * for each survivor and of s_u for each user in `cohort` that dropped. It refuses
   * any share of a kind other than the one it already revealed for that user.
   */
  respond(holder: number, cohort: readonly number[], survivors: readonly number[]): { shares: Map<number, { kind: 's' | 'b'; share: Share }>; refusals: string[] } {
    const me = this.users[holder];
    const shares = new Map<number, { kind: 's' | 'b'; share: Share }>();
    const refusals: string[] = [];
    for (const owner of cohort) {
      if (owner === holder) continue;
      const kind: 's' | 'b' = survivors.includes(owner) ? 'b' : 's';
      if (kind === 'b' && !this.opts.selfMask) continue;
      const before = me.revealed.get(owner);
      if (before && before !== kind) {
        refusals.push(`user ${holder} already revealed its ${before}-share of user ${owner}, and will not reveal its ${kind}-share`);
        continue;
      }
      me.revealed.set(owner, kind);
      const held = me.held.get(owner)!;
      shares.set(owner, { kind, share: kind === 's' ? held.s : held.b });
    }
    return { shares, refusals };
  }

  /** A dropped user's pairwise seed with w, recomputed by the server from the reconstructed scalar. */
  async recoveredPairSeed(dropped: number, d: bigint, w: number): Promise<string> {
    const key = await maskKeyFromScalar(d, this.users[dropped].mask.publicHex);
    return seedOf(await agree(key, this.users[w].mask.publicHex));
  }
}

export interface CheckRow { readonly key: string; readonly ok: boolean; readonly enforced: boolean; readonly text: string }

export interface Aggregate {
  readonly ok: boolean;
  readonly sum?: number[];
  readonly rows: CheckRow[];
  readonly reason?: string;
  /** Secrets the server reconstructed: self-mask seeds of survivors, scalars of dropped users. */
  readonly selfSeeds: Map<number, string>;
  readonly scalars: Map<number, bigint>;
}

/**
 * Round 3, the honest server: collect the survivors' shares, reconstruct each
 * survivor's b_u and each dropped user's s_u, and strip every mask from the sum
 * of the masked inputs it received.
 */
export async function unmask(c: Cohort, cohort: readonly number[], received: ReadonlyMap<number, Vec>): Promise<Aggregate> {
  const rows: CheckRow[] = [];
  const add = (key: string, ok: boolean, text: string): void => {
    rows.push({ key, ok, enforced: true, text });
  };
  const survivors = cohort.filter((u) => received.has(u));
  const dropped = cohort.filter((u) => !received.has(u));
  const selfSeeds = new Map<number, string>();
  const scalars = new Map<number, bigint>();
  const fail = (): Aggregate => {
    const failed = rows.find((r) => !r.ok);
    return { ok: false, rows, reason: failed?.text, selfSeeds, scalars };
  };
  add('survivors', survivors.length >= c.opts.t, `${survivors.length} of ${cohort.length} users sent masked inputs; at least ${c.opts.t} are needed`);
  if (survivors.length < c.opts.t) return fail();
  const collected = new Map<number, { kind: 's' | 'b'; shares: Share[] }>();
  for (const v of survivors) {
    const r = c.respond(v, cohort, survivors);
    for (const [owner, { kind, share }] of r.shares) {
      const entry = collected.get(owner) ?? { kind, shares: [] };
      entry.shares.push(share);
      collected.set(owner, entry);
    }
  }
  for (const u of c.opts.selfMask ? survivors : []) {
    const got = collected.get(u)?.shares ?? [];
    add(`b-${u}`, got.length >= c.opts.t, `self-mask seed of user ${u}: ${got.length} shares, threshold ${c.opts.t}`);
    if (got.length >= c.opts.t) selfSeeds.set(u, toHex(bigToBytes(reconstruct(got.slice(0, c.opts.t)), 32)));
  }
  for (const u of dropped) {
    const got = collected.get(u)?.shares ?? [];
    add(`s-${u}`, got.length >= c.opts.t, `masking key of dropped user ${u}: ${got.length} shares, threshold ${c.opts.t}`);
    if (got.length >= c.opts.t) scalars.set(u, reconstruct(got.slice(0, c.opts.t)));
  }
  if (rows.some((r) => !r.ok)) return fail();
  let sum = sumVecs(survivors.map((u) => received.get(u)!), c.m);
  for (const seed of selfSeeds.values()) sum = subVec(sum, prg(seed, c.m));
  for (const [u, d] of scalars) {
    for (const w of survivors) sum = subVec(sum, signedMask(w, u, await c.recoveredPairSeed(u, d, w), c.m));
  }
  return { ok: true, sum, rows, selfSeeds, scalars };
}

export { eqVec };
