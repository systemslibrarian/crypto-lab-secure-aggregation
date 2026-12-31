import { describe, expect, it } from 'vitest';
import { CLOSED_MESSAGE, COHORT_MESSAGE, EXERCISES, FIRST_MESSAGE, GAME_BYTES, RETURN_MESSAGE, ROUNDS_MESSAGE, RUN_MESSAGE, createAggGame, inputsOf, type ExerciseId } from './agg-game';
import { control, worked } from './strategies';

const fixed = (seed: number) => ({ randomBytes: (n: number) => Uint8Array.from({ length: n }, (_, i) => (seed * 37 + i * 11) & 255) });
async function play(id: ExerciseId, strategy: typeof worked, seed: number): Promise<boolean> {
  const game = await createAggGame(id, fixed(seed));
  return (await game.finish(await strategy(game.oracles as never))).won;
}

describe('The secure-aggregation Challenge', () => {
  it('the worked program wins exactly as predicted: single-mask 1, double-mask 0, two-rounds 1, fixed-cohort 0', async () => {
    const expected: Record<ExerciseId, boolean> = { 'single-mask': true, 'double-mask': false, 'two-rounds': true, 'fixed-cohort': false };
    for (const id of Object.keys(EXERCISES) as ExerciseId[]) for (const seed of [1, 2]) expect(await play(id, worked, seed), id).toBe(expected[id]);
  });

  it('the control — strip only the self mask — never wins', async () => {
    for (const id of Object.keys(EXERCISES) as ExerciseId[]) expect(await play(id, control, 3), id).toBe(false);
  });

  it('the view: every masked input, rebuilt masks only for claimed dropouts and self masks only for the rest, and the true sum', async () => {
    const game = await createAggGame('two-rounds', fixed(4));
    const inputs = inputsOf(fixed(4).randomBytes(GAME_BYTES));
    const v = (await game.oracles.run([0, 5])) as Record<string, any>;
    expect(Object.keys(v.masked)).toEqual(['0', '1', '2', '3', '4', '5', '6', '7']);
    expect(Object.keys(v.pairwiseMasks)).toEqual(['0', '5']);
    expect(Object.keys(v.pairwiseMasks['0'])).toEqual(['1', '2', '3', '4', '5', '6', '7']);
    expect(Object.keys(v.selfMasks)).toEqual(['1', '2', '3', '4', '6', '7']);
    expect(v.sum).toBe(inputs.filter((_, u) => u !== 0 && u !== 5).reduce((a, b) => a + b, 0));
    expect(v).toMatchObject({ dropped: [0, 5], roundsLeft: 1, fixedCohort: false, selfMasked: true });
    const single = (await (await createAggGame('single-mask', fixed(4))).oracles.run([])) as Record<string, any>;
    expect(single.selfMasks).toEqual({});
  });

  it('fails closed: a bad drop list, too many rounds, a changed cohort, an answer first, a malformed answer, sticky failure', async () => {
    for (const bad of [0, [8], [0, 0], [0, 1, 2, 3], [1.5], 'x', { 0: 1 }]) {
      const g = await createAggGame('two-rounds', fixed(1));
      await expect(g.oracles.run(bad)).rejects.toThrow(RUN_MESSAGE);
      await expect(g.oracles.run([])).rejects.toThrow(RUN_MESSAGE);
    }
    const once = await createAggGame('double-mask', fixed(1));
    await once.oracles.run([]);
    await expect(once.oracles.run([])).rejects.toThrow(ROUNDS_MESSAGE);
    await expect(once.finish({ x0: 1 })).rejects.toThrow(ROUNDS_MESSAGE);
    const fixedC = await createAggGame('fixed-cohort', fixed(1));
    await fixedC.oracles.run([0]);
    await expect(fixedC.oracles.run([])).rejects.toThrow(COHORT_MESSAGE);
    const same = await createAggGame('fixed-cohort', fixed(1));
    await same.oracles.run([2, 0]);
    await expect(same.oracles.run([0, 2])).resolves.toBeTruthy();
    const early = await createAggGame('single-mask', fixed(1));
    await expect(early.finish({ x0: 1 })).rejects.toThrow(FIRST_MESSAGE);
    for (const bad of [{ x0: -1 }, { x0: 2 ** 32 }, { x0: 1.5 }, { x0: '1' }, { x: 1 }, { x0: 1, y: 2 }, null, 5]) {
      const g = await createAggGame('single-mask', fixed(1));
      await g.oracles.run([]);
      await expect(g.finish(bad as never)).rejects.toThrow(RETURN_MESSAGE);
    }
    const done = await createAggGame('single-mask', fixed(1));
    await done.oracles.run([]);
    await done.finish({ x0: 0 });
    await expect(done.oracles.run([])).rejects.toThrow(CLOSED_MESSAGE);
  });

  it('draws exactly 16 random bytes per game, two per user, and refuses a bad random source', async () => {
    let calls = 0;
    await createAggGame('single-mask', { randomBytes: (n) => { calls++; expect(n).toBe(GAME_BYTES); return new Uint8Array(n); } });
    expect(calls).toBe(1);
    expect(GAME_BYTES).toBe(16);
    expect(inputsOf(Uint8Array.from([1, 2, ...new Array(14).fill(0)]))[0]).toBe(258);
    await expect(createAggGame('single-mask', { randomBytes: () => new Uint8Array(3) })).rejects.toThrow('invalid byte string');
  });
});
