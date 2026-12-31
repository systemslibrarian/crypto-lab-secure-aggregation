/**
 * The worked program and the control, written once in TypeScript so the unit
 * tests and the shared fixtures run exactly what python/solutions/*.py do.
 */
import { R } from '../agg/field';

type View = { masked: Record<string, number>; pairwiseMasks: Record<string, Record<string, number>>; selfMasks: Record<string, number>; sum: number; roundsLeft: number; fixedCohort: boolean };
type Oracle = { run(dropped: number[]): Promise<unknown> };
const m = (x: number): number => ((x % R) + R) % R;

/** Claim user 0 dropped; difference two rounds if allowed, else strip its rebuilt pairwise masks from its late message. */
export async function worked(oracle: Oracle): Promise<{ x0: number }> {
  const v = (await oracle.run([0])) as View;
  if (v.roundsLeft > 0 && !v.fixedCohort) {
    const w = (await oracle.run([])) as View;
    return { x0: m(w.sum - v.sum) };
  }
  return { x0: m(v.masked['0'] - Object.values(v.pairwiseMasks['0']).reduce((a, b) => a + b, 0)) };
}

/** Control: claim nobody dropped and strip user 0's self mask; its pairwise masks stay. */
export async function control(oracle: Oracle): Promise<{ x0: number }> {
  const v = (await oracle.run([])) as View;
  return { x0: m(v.masked['0'] - (v.selfMasks['0'] ?? 0)) };
}
