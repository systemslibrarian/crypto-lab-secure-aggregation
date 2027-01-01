/**
 * The exhibits' runs. Every key agreement is real ECDH P-256 on WebCrypto,
 * every secret is really Shamir-shared and reconstructed, and every sum is the
 * one the protocol computes from masked inputs alone.
 */
import { agree, bigToBytes } from './crypto';
import { reconstruct } from './shamir';
import { toHex } from './sha';
import { addVec, eqVec, R, subVec, sumVecs, zeros, type Vec } from './field';
import { prg, signedMask } from './prg';
import { Cohort, seedOf, unmask, type Aggregate, type CheckRow, type RandomBytes, webRandom } from './protocol';

export const NAMES = ['Ada', 'Ben', 'Cleo', 'Dev', 'Eve', 'Finn', 'Gus', 'Hana'];
/** What each phone counts today: how often four emoji were typed. */
export const EMOJI = ['😀', '❤️', '👍', '🎉'];
export const INPUTS: readonly Vec[] = [
  [12, 3, 7, 0], [4, 9, 2, 1], [0, 5, 11, 3], [8, 1, 0, 6], [6, 6, 4, 2], [3, 0, 9, 5], [10, 2, 1, 4], [1, 7, 3, 8],
];

// ── 01 Masks that cancel ─────────────────────────────────────────────────────

/** The page's input bound: each count is a whole number from 0 to INPUT_MAX. */
export const INPUT_MAX = 999_999;
/**
 * Cancellation guarantees the sum mod 2^32, not the ordinary sum. The two agree
 * whenever the ordinary total cannot reach 2^32: n users at most `max` each.
 */
export const boundHolds = (users: number, max = INPUT_MAX): boolean => users * max < R;
/**
 * A fixture outside that bound: five users whose first count is 10^9 each. The
 * ordinary total of that column, 5·10^9, exceeds 2^32 = 4 294 967 296; mod 2^32
 * it is 705 032 704.
 */
export const OVERFLOW_INPUTS: readonly Vec[] = [
  [1_000_000_000, 0, 1, 2], [1_000_000_000, 1, 0, 0], [1_000_000_000, 2, 1, 0], [1_000_000_000, 3, 0, 1], [1_000_000_000, 4, 1, 0],
];
/** The ordinary (unreduced) column totals; exact in a double up to 2^53. */
export const ordinarySums = (vs: readonly Vec[], m: number): number[] => vs.reduce<number[]>((acc, v) => acc.map((x, i) => x + v[i]), zeros(m));

export interface PairRow { readonly u: number; readonly v: number; readonly seedByU: string; readonly seedByV: string; readonly maskU: Vec; readonly maskV: Vec }
export interface CancelRun {
  readonly inputs: readonly Vec[];
  readonly masked: number[][];
  readonly pairs: PairRow[];
  readonly publicKeys: string[];
  readonly sumMasked: number[];
  readonly sumInputs: number[];
  /** The inputs' ordinary column totals, with no reduction mod 2^32. */
  readonly ordinary: number[];
  /** True when an ordinary total reached 2^32, so the modular sum is not the ordinary one. */
  readonly wrapped: boolean;
}

export async function cancel(inputs: readonly Vec[] = INPUTS.slice(0, 5)): Promise<CancelRun> {
  const c = await Cohort.create(inputs, { t: 2, selfMask: false });
  const cohort = inputs.map((_, i) => i);
  const masked: number[][] = [];
  for (const u of cohort) masked.push(await c.maskedInput(u, cohort));
  const pairs: PairRow[] = [];
  for (const u of cohort) {
    for (const v of cohort) {
      if (v <= u) continue;
      // Each side computes the seed on its own: u with its private key and v's public key, and v the other way round.
      const seedByU = seedOf(await agree(c.users[u].mask.privateKey, c.users[v].mask.publicHex));
      const seedByV = seedOf(await agree(c.users[v].mask.privateKey, c.users[u].mask.publicHex));
      pairs.push({ u, v, seedByU, seedByV, maskU: signedMask(u, v, seedByU, 4), maskV: signedMask(v, u, seedByV, 4) });
    }
  }
  const sumInputs = sumVecs(inputs, 4);
  const ordinary = ordinarySums(inputs, 4);
  return { inputs, masked, pairs, publicKeys: c.users.map((x) => x.mask.publicHex), sumMasked: sumVecs(masked, 4), sumInputs, ordinary, wrapped: !eqVec(ordinary, sumInputs) };
}

// ── 02 A user drops out ──────────────────────────────────────────────────────

export const DROPOUT_N = 6;
export const DROPOUT_T = 4;
export interface DropoutRun {
  readonly dropped: number[];
  readonly survivors: number[];
  readonly truth: number[];
  readonly naive: number[];
  readonly recovered: Aggregate;
  readonly scalarsMatch: boolean;
  readonly masked: Map<number, number[]>;
}

export async function dropout(dropped: readonly number[]): Promise<DropoutRun> {
  const inputs = INPUTS.slice(0, DROPOUT_N);
  const c = await Cohort.create(inputs, { t: DROPOUT_T, selfMask: false });
  const cohort = inputs.map((_, i) => i);
  const survivors = cohort.filter((u) => !dropped.includes(u));
  // Every user masked against the whole cohort; the dropped ones never send.
  const masked = new Map<number, number[]>();
  for (const u of survivors) masked.set(u, await c.maskedInput(u, cohort));
  const truth = sumVecs(survivors.map((u) => inputs[u]), 4);
  const naive = sumVecs([...masked.values()], 4);
  const recovered = await unmask(c, cohort, masked);
  const scalarsMatch = [...recovered.scalars].every(([u, d]) => c.users[u].mask.d === d);
  return { dropped: [...dropped], survivors, truth, naive, recovered, scalarsMatch, masked };
}

// ── 03 A message that arrives late ───────────────────────────────────────────

export const LATE_TARGET = 3;
export interface LateRun {
  readonly selfMask: boolean;
  readonly input: Vec;
  readonly masked: number[];
  readonly pairwiseRemoved: number[];
  readonly exposed: boolean;
  readonly refusals: string[];
  readonly aggregate: Aggregate;
  readonly selfMaskVec?: Vec;
  /** The masking scalar the server rebuilt for the late user, as hex, and every advertised public key. */
  readonly rebuiltScalar: string;
  readonly publicKeys: string[];
}

export async function lateMessage(selfMask: boolean): Promise<LateRun> {
  const inputs = INPUTS.slice(0, 5);
  const c = await Cohort.create(inputs, { t: 3, selfMask });
  const cohort = [0, 1, 2, 3, 4];
  const received = new Map<number, number[]>();
  for (const u of cohort) if (u !== LATE_TARGET) received.set(u, await c.maskedInput(u, cohort));
  // The server says user 3 dropped: the survivors reveal their shares of its masking key.
  const aggregate = await unmask(c, cohort, received);
  // Then user 3's masked input arrives after all.
  const masked = await c.maskedInput(LATE_TARGET, cohort);
  const d = aggregate.scalars.get(LATE_TARGET)!;
  let pairwiseRemoved = masked;
  for (const v of cohort) if (v !== LATE_TARGET) pairwiseRemoved = subVec(pairwiseRemoved, signedMask(LATE_TARGET, v, await c.recoveredPairSeed(LATE_TARGET, d, v), 4));
  // The server now asks for the self-mask shares as well, saying user 3 survived after all.
  const refusals = cohort.filter((v) => v !== LATE_TARGET).flatMap((v) => c.respond(v, cohort, cohort).refusals.filter((r) => r.endsWith(`user ${LATE_TARGET}, and will not reveal its b-share`)));
  return {
    selfMask, input: inputs[LATE_TARGET], masked, pairwiseRemoved, refusals, aggregate,
    exposed: eqVec(pairwiseRemoved, inputs[LATE_TARGET]),
    selfMaskVec: selfMask ? prg(c.users[LATE_TARGET].selfSeed, 4) : undefined,
    rebuiltScalar: d.toString(16).padStart(64, '0'),
    publicKeys: c.users.map((u) => u.mask.publicHex),
  };
}

// ── 04 A server that splits the survivors ────────────────────────────────────

export const SPLIT_N = 7;
export const SPLIT_TARGET = 0;
export interface SplitRun {
  readonly t: number;
  readonly colluders: number[];
  readonly toldDropped: number[];
  readonly toldSurvived: number[];
  readonly sShares: number;
  readonly bShares: number;
  readonly refusals: string[];
  readonly exposed: boolean;
  readonly estimate?: number[];
}

/**
 * The server tells one group of honest users that user 0 dropped (they reveal
 * shares of s_0) and the rest that it survived (they reveal shares of b_0).
 * Colluding users hand over both. With t of each, x_0 falls out.
 */
export async function splitAttack(t: number, collude: number): Promise<SplitRun> {
  const inputs = INPUTS.slice(0, SPLIT_N);
  const c = await Cohort.create(inputs, { t, selfMask: true });
  const cohort = inputs.map((_, i) => i);
  const others = cohort.filter((u) => u !== SPLIT_TARGET);
  const colluders = others.slice(0, collude);
  const honest = others.slice(collude);
  const half = Math.ceil(honest.length / 2);
  const toldDropped = honest.slice(0, half);
  const toldSurvived = honest.slice(half);
  const sShares = colluders.map((v) => c.users[v].held.get(SPLIT_TARGET)!.s);
  const bShares = colluders.map((v) => c.users[v].held.get(SPLIT_TARGET)!.b);
  const refusals: string[] = [];
  for (const v of toldDropped) {
    const r = c.respond(v, cohort, cohort.filter((u) => u !== SPLIT_TARGET));
    sShares.push(r.shares.get(SPLIT_TARGET)!.share);
  }
  for (const v of toldSurvived) bShares.push(c.respond(v, cohort, cohort).shares.get(SPLIT_TARGET)!.share);
  // An honest user asked again, the other way, refuses: double masking holds per user.
  for (const v of toldDropped) refusals.push(...c.respond(v, cohort, cohort).refusals.filter((x) => x.includes(`user ${SPLIT_TARGET},`)));
  const run = { t, colluders, toldDropped, toldSurvived, sShares: sShares.length, bShares: bShares.length, refusals };
  if (sShares.length < t || bShares.length < t) return { ...run, exposed: false };
  const d = reconstruct(sShares.slice(0, t));
  const b = toHex(bigToBytes(reconstruct(bShares.slice(0, t)), 32));
  let estimate = subVec(await c.maskedInput(SPLIT_TARGET, cohort), prg(b, 4));
  for (const v of others) estimate = subVec(estimate, signedMask(SPLIT_TARGET, v, await c.recoveredPairSeed(SPLIT_TARGET, d, v), 4));
  return { ...run, exposed: eqVec(estimate, inputs[SPLIT_TARGET]), estimate };
}

/** The condition the attack needs: t shares of each kind from |A| + c and |B| + c holders. */
export const splitPossible = (t: number, collude: number, n = SPLIT_N): boolean => {
  const honest = n - 1 - collude;
  return Math.ceil(honest / 2) + collude >= t && Math.floor(honest / 2) + collude >= t;
};

// ── 05 The sum is what leaks (the negative claim) ────────────────────────────

export const ROUNDS_T = 5;
/**
 * The contrast fixture: between the rounds Ben's counts change by CHANGE. Exact
 * subtraction needs every other member's input to be the same in both rounds.
 */
export const CHANGED_USER = 1;
export const CHANGE: Vec = [2, 0, 1, 0];
export interface Round {
  readonly cohort: number[];
  /** Each member's input in this round, in cohort order. */
  readonly inputs: Vec[];
  readonly aggregate: Aggregate;
  readonly rows: CheckRow[];
}
export interface TwoRoundsRun {
  readonly first: Round;
  readonly second: Round;
  readonly difference: number[];
  readonly target: number;
  readonly exposed: boolean;
  /** Whether the contrast fixture changed another member's input between the rounds. */
  readonly changed: boolean;
}

async function round(cohort: number[], random: RandomBytes, inputOf: (u: number) => Vec = (u) => INPUTS[u]): Promise<Round> {
  const inputs = cohort.map(inputOf);
  const c = await Cohort.create(inputs, { t: ROUNDS_T, selfMask: true }, random);
  const local = inputs.map((_, i) => i);
  const received = new Map<number, number[]>();
  for (const u of local) received.set(u, await c.maskedInput(u, local));
  const aggregate = await unmask(c, local, received);
  const rows: CheckRow[] = [
    { key: 'cohort', ok: cohort.length >= ROUNDS_T, enforced: true, text: `the cohort has ${cohort.length} users, at least the threshold ${ROUNDS_T}` },
    { key: 'double-masking', ok: c.opts.selfMask, enforced: true, text: 'every input carries a self mask as well as its pairwise masks' },
    // The round numbers its users 0 to n − 1; name them as the page does.
    ...aggregate.rows.map((row) => ({ ...row, key: row.key.replace(/-(\d+)$/, (_, i: string) => `-${cohort[Number(i)]}`), text: row.text.replace(/user (\d+)/g, (_, i: string) => `${NAMES[cohort[Number(i)]]} (${cohort[Number(i)]})`) })),
    { key: 'one-share-kind', ok: c.users.every((u) => [...u.revealed.values()].every((k) => k === 'b')), enforced: true, text: 'no user revealed a masking-key share: nobody dropped, so only self-mask shares were asked for' },
    { key: 'sum', ok: aggregate.ok && eqVec(aggregate.sum!, sumVecs(inputs, 4)), enforced: true, text: 'the unmasked totals are exactly the cohort’s true totals' },
  ];
  return { cohort, inputs, aggregate, rows };
}

/**
 * Two honest rounds, the second without `target`. With `changed`, Ben's input in
 * round 2 is his round-1 input plus CHANGE: the difference is then the target's
 * input minus that change, not the target's input.
 */
export async function twoRounds(target = 0, random: RandomBytes = webRandom, changed = false): Promise<TwoRoundsRun> {
  const everyone = INPUTS.map((_, i) => i);
  const first = await round(everyone, random);
  const later = (u: number): Vec => (changed && u === CHANGED_USER ? addVec(INPUTS[u], CHANGE) : INPUTS[u]);
  const second = await round(everyone.filter((u) => u !== target), random, later);
  const difference = subVec(first.aggregate.sum!, second.aggregate.sum!);
  return { first, second, difference, target, exposed: eqVec(difference, INPUTS[target]), changed };
}
