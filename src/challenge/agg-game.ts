/**
 * The Challenge: you are the aggregation server. Learn user 0's input.
 *
 * Eight users each hold one secret 16-bit number. oracle.run(dropped) runs one
 * real round of secure aggregation (fresh ECDH keys, real Shamir shares) in
 * which the server says the users in `dropped` dropped out. Their masked
 * inputs then arrive late anyway. The view holds every masked input, the
 * pairwise masks the server rebuilt for each "dropped" user, the self masks it
 * rebuilt for the others, and the sum. Return {"x0": <user 0's input>}.
 *
 * Exact best success: single-mask 1 (unmask the late message), double-mask 0
 * (the self mask is never revealed), two-rounds 1 (the difference of two
 * sums), fixed-cohort 0 (both rounds sum the same users).
 */
import type { StudentGame, StudentQuery, WireValue } from 'crypto-lab-hidden-bit/experiments';
import { prg, signedMask } from '../agg/prg';
import { Cohort, unmask } from '../agg/protocol';
import { R } from '../agg/field';

export const EXERCISES = {
  'single-mask': { selfMask: false, rounds: 1, fixedCohort: false, label: 'Pairwise masks only, one round' },
  'double-mask': { selfMask: true, rounds: 1, fixedCohort: false, label: 'Double masking, one round' },
  'two-rounds': { selfMask: true, rounds: 2, fixedCohort: false, label: 'Double masking, two rounds' },
  'fixed-cohort': { selfMask: true, rounds: 2, fixedCohort: true, label: 'Double masking, two rounds over one cohort' },
} as const satisfies Record<string, { selfMask: boolean; rounds: number; fixedCohort: boolean; label: string }>;
export type ExerciseId = keyof typeof EXERCISES;
export const USERS = 8;
export const THRESHOLD = 5;
export const MAX_DROPPED = USERS - THRESHOLD;
export const GAME_BYTES = 2 * USERS;

export interface GamePlatform {
  randomBytes(length: number): Uint8Array;
}
const webPlatform: GamePlatform = { randomBytes: (n) => crypto.getRandomValues(new Uint8Array(n)) };

export const RUN_MESSAGE = `run takes one list of distinct user ids from 0 to ${USERS - 1}, at most ${MAX_DROPPED} of them: the users the server says dropped.`;
export const ROUNDS_MESSAGE = 'No rounds left in this game.';
export const COHORT_MESSAGE = 'In this exercise every round must name the same dropped users.';
export const RETURN_MESSAGE = `Return {"x0": <an integer from 0 to ${R - 1}>}.`;
export const FIRST_MESSAGE = 'Run a round first: call oracle.run(dropped).';
export const CLOSED_MESSAGE = 'This game is already closed.';

export interface AggAnswer { readonly x0: number }

/** The users' inputs: two bytes each, big-endian. */
export const inputsOf = (bytes: Uint8Array): number[] => Array.from({ length: USERS }, (_, u) => bytes[2 * u] * 256 + bytes[2 * u + 1]);

const isDropList = (v: unknown): v is number[] =>
  Array.isArray(v) && v.length <= MAX_DROPPED && v.every((x) => Number.isInteger(x) && x >= 0 && x < USERS) && new Set(v).size === v.length;

export interface RoundView {
  readonly dropped: number[];
  readonly masked: Record<string, number>;
  readonly pairwiseMasks: Record<string, Record<string, number>>;
  readonly selfMasks: Record<string, number>;
  readonly sum: number;
}

/** One real round: masked inputs for everyone, the honest server's unmasking with `dropped` claimed. */
export async function playRound(inputs: readonly number[], selfMask: boolean, dropped: readonly number[]): Promise<RoundView> {
  const c = await Cohort.create(inputs.map((x) => [x]), { t: THRESHOLD, selfMask });
  const cohort = inputs.map((_, u) => u);
  const masked: Record<string, number> = {};
  const received = new Map<number, number[]>();
  for (const u of cohort) {
    const y = await c.maskedInput(u, cohort);
    masked[String(u)] = y[0];
    if (!dropped.includes(u)) received.set(u, y);
  }
  const agg = await unmask(c, cohort, received);
  if (!agg.ok) throw new Error(`the round failed: ${agg.reason}`);
  const pairwiseMasks: Record<string, Record<string, number>> = {};
  for (const [u, d] of agg.scalars) {
    const row: Record<string, number> = {};
    for (const v of cohort) if (v !== u) row[String(v)] = signedMask(u, v, await c.recoveredPairSeed(u, d, v), 1)[0];
    pairwiseMasks[String(u)] = row;
  }
  const selfMasks: Record<string, number> = {};
  for (const [u, seed] of agg.selfSeeds) selfMasks[String(u)] = prg(seed, 1)[0];
  return { dropped: [...dropped].sort((a, b) => a - b), masked, pairwiseMasks, selfMasks, sum: agg.sum![0] };
}

export async function createAggGame(id: ExerciseId, platform: GamePlatform = webPlatform): Promise<StudentGame<AggAnswer>> {
  const ex = EXERCISES[id];
  if (!ex) throw new TypeError('Unknown construction.');
  const bytes = platform.randomBytes(GAME_BYTES);
  if (!(bytes instanceof Uint8Array) || bytes.length !== GAME_BYTES) throw new Error('Random source returned an invalid byte string.');
  const inputs = inputsOf(bytes);
  const transcript: StudentQuery[] = [];
  const claims: number[][] = [];
  let closed = false;
  let failure: Error | undefined;
  const fail = (cause: unknown): never => {
    failure ??= cause instanceof Error ? cause : new Error('The oracle failed.');
    throw failure;
  };
  const checkOpen = (): void => {
    if (failure) throw failure;
    if (closed) throw new Error(CLOSED_MESSAGE);
  };
  const parseResult = (raw: unknown): AggAnswer => {
    checkOpen();
    if (claims.length === 0) return fail(new Error(FIRST_MESSAGE));
    const x0 = typeof raw === 'object' && raw !== null && !Array.isArray(raw) && Object.keys(raw).length === 1 ? (raw as Record<string, unknown>).x0 : undefined;
    if (!(typeof x0 === 'number' && Number.isInteger(x0) && x0 >= 0 && x0 < R)) return fail(new TypeError(RETURN_MESSAGE));
    return { x0 };
  };
  return {
    oracles: Object.freeze({
      run: async (argument: unknown) => {
        checkOpen();
        let dropped: number[];
        try {
          if (!isDropList(argument)) throw new TypeError(RUN_MESSAGE);
          if (claims.length >= ex.rounds) throw new RangeError(ROUNDS_MESSAGE);
          dropped = [...argument].sort((a, b) => a - b);
          if (ex.fixedCohort && claims.length > 0 && claims[0].join() !== dropped.join()) throw new RangeError(COHORT_MESSAGE);
          claims.push(dropped);
        } catch (error) {
          return fail(error);
        }
        const view = await playRound(inputs, ex.selfMask, dropped);
        checkOpen();
        transcript.push({ method: 'run', input: `dropped [${dropped.join(', ')}]`, output: `sum ${view.sum}` });
        return { ...view, roundsLeft: ex.rounds - claims.length, fixedCohort: ex.fixedCohort, selfMasked: ex.selfMask } as unknown as WireValue;
      },
    }),
    parseResult,
    finish: async (answer: AggAnswer) => {
      const a = parseResult(answer);
      closed = true;
      const won = a.x0 === inputs[0];
      return {
        won,
        title: won ? 'Exposed: user 0’s input' : 'Not exposed',
        detail: won ? `You named user 0’s input, ${inputs[0]}, from what the protocol showed the server.` : `You answered ${a.x0}; user 0’s input was ${inputs[0]}.`,
        queries: transcript.map((q) => ({ ...q })),
        record: { construction: id, rounds: claims.length, dropped: claims.map((c) => c.join(' ')).join(' | ') },
      };
    },
    dispose: () => {
      closed = true;
    },
  };
}
