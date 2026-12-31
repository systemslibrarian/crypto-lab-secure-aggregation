/**
 * Inputs and masks are vectors over Z_R with R = 2^32, as in Bonawitz et al.:
 * any mask added mod R is cancelled exactly by the same mask subtracted.
 */
export const R = 2 ** 32;
export type Vec = readonly number[];

export const mod = (a: number): number => ((a % R) + R) % R;
export const addVec = (a: Vec, b: Vec): number[] => a.map((x, i) => mod(x + b[i]));
export const subVec = (a: Vec, b: Vec): number[] => a.map((x, i) => mod(x - b[i]));
export const zeros = (m: number): number[] => new Array<number>(m).fill(0);
export const sumVecs = (vs: readonly Vec[], m: number): number[] => vs.reduce<number[]>((acc, v) => addVec(acc, v), zeros(m));
export const negVec = (a: Vec): number[] => a.map((x) => mod(-x));
export const eqVec = (a: Vec, b: Vec): boolean => a.length === b.length && a.every((x, i) => x === b[i]);
