/**
 * Shared browser/Python fixtures: real rounds the page ran (ECDH P-256 keys,
 * Shamir shares, unmasking) with the views the worked program and the control
 * were shown, their answers and whether they won; and PRG vectors. The Python
 * kit replays the views through its own programs and must give the same
 * answers, and its PRG must give the same words.
 * Regenerate with WRITE_FIXTURES=1 npx vitest run src/challenge/fixtures.test.ts.
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { EXERCISES, GAME_BYTES, createAggGame, inputsOf, type ExerciseId } from './agg-game';
import { control, worked } from './strategies';
import { prg } from '../agg/prg';
import { sha256 } from '../agg/sha';

const FILE = resolve('python/fixtures/cases.json');
const hex = (b: Uint8Array): string => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');

async function record(id: ExerciseId, strategy: typeof worked, bytes: Uint8Array) {
  const game = await createAggGame(id, { randomBytes: () => bytes });
  const views: unknown[] = [];
  const oracle = { run: async (d: number[]) => { const v = await game.oracles.run(d); views.push(v); return v; } };
  const answer = await strategy(oracle);
  return { views, answer: answer.x0, won: (await game.finish(answer)).won };
}

describe('shared browser/Python fixtures', () => {
  it('cases.json: real rounds, the views each program saw, its answer and the outcome', async () => {
    const prgVectors = [0, 1, 2].map((i) => ({ seed: sha256(`seed ${i}`), words: prg(sha256(`seed ${i}`), 10) }));
    if (process.env.WRITE_FIXTURES) {
      const cases = [];
      for (const id of Object.keys(EXERCISES) as ExerciseId[]) {
        for (const s of [1, 2]) {
          const bytes = Uint8Array.from({ length: GAME_BYTES }, (_, i) => (s * 101 + i * 29 + id.length * 7) & 255);
          const w = await record(id, worked, bytes);
          const c = await record(id, control, bytes);
          cases.push({ exercise: id, bytes: hex(bytes), x0: inputsOf(bytes)[0], worked: w, control: c });
        }
      }
      writeFileSync(FILE, `${JSON.stringify({ prg: prgVectors, cases }, null, 1)}\n`);
    }
    const data = JSON.parse(readFileSync(FILE, 'utf8')) as { prg: typeof prgVectors; cases: { exercise: ExerciseId; bytes: string; x0: number; worked: { views: unknown[]; answer: number; won: boolean }; control: { won: boolean } }[] };
    expect(data.prg).toEqual(prgVectors);
    expect(data.cases).toHaveLength(8);
    // Replaying the recorded views through the same programs gives the recorded answers.
    for (const c of data.cases) {
      let i = 0;
      const replay = { run: async () => c.worked.views[i++] };
      expect((await worked(replay)).x0, c.exercise).toBe(c.worked.answer);
      expect(c.worked.won).toBe(c.worked.answer === c.x0);
      expect(c.control.won).toBe(false);
    }
    expect(data.cases.map((c) => c.worked.won)).toEqual([true, true, false, false, true, true, false, false]);
  });
});
