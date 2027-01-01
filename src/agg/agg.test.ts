import { createECDH, createHash, randomBytes } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { agree, generateMaskKey, maskKeyFromScalar } from './crypto';
import { R, sumVecs, addVec } from './field';
import { pairSign, prg, signedMask } from './prg';
import { P, reconstruct, split } from './shamir';
import { sha256, sha256Bytes, toHex } from './sha';
import { boundHolds, cancel, dropout, DROPOUT_T, INPUT_MAX, INPUTS, lateMessage, LATE_TARGET, OVERFLOW_INPUTS, splitAttack, splitPossible, twoRounds } from './scenarios';

const nodeSha = (b: Buffer | string): string => createHash('sha256').update(b).digest('hex');
const rand = (): bigint => BigInt(`0x${randomBytes(66).toString('hex')}`);

describe('primitives', () => {
  it('SHA-256 matches node:crypto on the FIPS 180-4 vectors and across block boundaries', () => {
    expect(sha256('abc')).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
    for (const n of [0, 55, 56, 63, 64, 65, 200]) {
      const b = randomBytes(n);
      expect(toHex(sha256Bytes(new Uint8Array(b)))).toBe(nodeSha(b));
    }
  });

  it('the PRG is SHA-256(seed ‖ counter) read as big-endian words, and Δ makes each pair’s masks opposite', () => {
    const seed = nodeSha('seed');
    const block = (j: number): Buffer => createHash('sha256').update(Buffer.concat([Buffer.from(seed, 'hex'), Buffer.from([0, 0, 0, j])])).digest();
    const want = [...block(0), ...block(1)];
    const words = Array.from({ length: 12 }, (_, i) => Buffer.from(want.slice(i * 4, i * 4 + 4)).readUInt32BE(0));
    expect(prg(seed, 12)).toEqual(words);
    expect(pairSign(3, 1)).toBe(1);
    expect(pairSign(1, 3)).toBe(-1);
    expect(addVec(signedMask(3, 1, seed, 12), signedMask(1, 3, seed, 12))).toEqual(new Array(12).fill(0));
    expect(R).toBe(2 ** 32);
  });

  it('Shamir: any t shares reconstruct the secret; t − 1 shares interpolate to something else', () => {
    const secret = BigInt(`0x${randomBytes(32).toString('hex')}`);
    const shares = split(secret, 3, [1, 2, 3, 4, 5], rand);
    for (const pick of [[0, 1, 2], [0, 2, 4], [1, 3, 4], [2, 3, 4]]) expect(reconstruct(pick.map((i) => shares[i]))).toBe(secret);
    expect(reconstruct(shares.slice(0, 2))).not.toBe(secret);
    // Every threshold the lab uses, odd and even.
    for (let t = 2; t <= 7; t++) {
      const all = split(secret, t, [1, 2, 3, 4, 5, 6, 7], rand);
      expect(reconstruct(all.slice(7 - t)), `t=${t}`).toBe(secret);
    }
    expect(P).toBe(2n ** 521n - 1n);
    expect(() => split(secret, 6, [1, 2, 3, 4, 5], rand)).toThrow('threshold out of range');
  });

  it('ECDH P-256: both sides agree, node:crypto agrees, and a key rebuilt from its reconstructed scalar agrees too', async () => {
    const a = await generateMaskKey();
    const b = await generateMaskKey();
    const ab = await agree(a.privateKey, b.publicHex);
    expect(await agree(b.privateKey, a.publicHex)).toBe(ab);
    const node = createECDH('prime256v1');
    node.setPrivateKey(Buffer.from(a.d.toString(16).padStart(64, '0'), 'hex'));
    expect(node.getPublicKey('hex')).toBe(a.publicHex);
    expect(node.computeSecret(Buffer.from(b.publicHex, 'hex')).toString('hex')).toBe(ab);
    const shares = split(a.d, 2, [1, 2, 3], rand);
    const rebuilt = await maskKeyFromScalar(reconstruct([shares[2], shares[0]]), a.publicHex);
    expect(await agree(rebuilt, b.publicHex)).toBe(ab);
  });
});

describe('exhibits', () => {
  it('masks that cancel: each pair’s two sides derive one seed, their masks are opposite, and the masked inputs sum to the true sum', async () => {
    const run = await cancel();
    expect(run.pairs).toHaveLength(10);
    for (const p of run.pairs) {
      expect(p.seedByU).toBe(p.seedByV);
      expect(addVec(p.maskU, p.maskV)).toEqual([0, 0, 0, 0]);
    }
    expect(run.sumMasked).toEqual(run.sumInputs);
    expect(run.sumInputs).toEqual(sumVecs(INPUTS.slice(0, 5), 4));
    // No single masked input equals its input.
    run.masked.forEach((y, u) => expect(y).not.toEqual(run.inputs[u]));
  });

  it('a dropout: the naive sum is garbage; survivors’ shares rebuild the dropped key and the exact sum; below the threshold, refused', async () => {
    const one = await dropout([2]);
    expect(one.naive).not.toEqual(one.truth);
    expect(one.recovered.ok).toBe(true);
    expect(one.recovered.sum).toEqual(one.truth);
    expect(one.scalarsMatch).toBe(true);
    const two = await dropout([1, 4]);
    expect(two.recovered.sum).toEqual(two.truth);
    const three = await dropout([0, 2, 5]);
    expect(three.recovered.ok).toBe(false);
    expect(three.recovered.reason).toBe(`3 of 6 users sent masked inputs; at least ${DROPOUT_T} are needed`);
  });

  it('a late message: with pairwise masks only the server reads the input; with a self mask the survivors refuse and it reads noise', async () => {
    const single = await lateMessage(false);
    expect(single.exposed).toBe(true);
    expect(single.pairwiseRemoved).toEqual(INPUTS[LATE_TARGET]);
    expect(single.refusals).toEqual([]);
    const double = await lateMessage(true);
    expect(double.exposed).toBe(false);
    expect(double.pairwiseRemoved).toEqual(addVec(INPUTS[LATE_TARGET], double.selfMaskVec!));
    expect(double.refusals).toEqual([0, 1, 2, 4].map((v) => `user ${v} already revealed its s-share of user ${LATE_TARGET}, and will not reveal its b-share`));
  });

  it('splitting the survivors exposes x_0 exactly when t shares of each kind can be gathered', async () => {
    for (const c of [0, 1, 2]) {
      for (let t = 2; t <= 6; t++) {
        const run = await splitAttack(t, c);
        expect(run.exposed, `t=${t} c=${c}`).toBe(splitPossible(t, c));
        expect(run.sShares).toBe(run.toldDropped.length + c);
        expect(run.bShares).toBe(run.toldSurvived.length + c);
        expect(run.refusals).toHaveLength(run.toldDropped.length);
      }
    }
    expect([0, 1, 2].map((c) => [2, 3, 4, 5, 6].filter((t) => splitPossible(t, c)).at(-1))).toEqual([3, 3, 4]);
  });

  it('the negative claim: two rounds pass every check, and their difference is user 0’s input', async () => {
    const run = await twoRounds();
    for (const r of [run.first, run.second]) {
      expect(r.rows.every((row) => row.ok && row.enforced)).toBe(true);
      expect(r.aggregate.sum).toEqual(sumVecs(r.cohort.map((u) => INPUTS[u]), 4));
    }
    expect(run.first.cohort).toHaveLength(8);
    expect(run.second.cohort).toEqual([1, 2, 3, 4, 5, 6, 7]);
    expect(run.difference).toEqual(INPUTS[0]);
    expect(run.exposed).toBe(true);
  });

  // Review 2027-01-01, A1: exact subtraction needs the other members' inputs to repeat.
  it('review A1: when Ben’s counts change between the rounds every check still passes, but the difference is Ada’s counts minus the change', async () => {
    const run = await twoRounds(0, undefined, true);
    for (const r of [run.first, run.second]) expect(r.rows.every((row) => row.ok && row.enforced)).toBe(true);
    // By hand: Ben's round-2 counts are [4, 9, 2, 1] + [2, 0, 1, 0] = [6, 9, 3, 1];
    // Ada's counts [12, 3, 7, 0] minus that change [2, 0, 1, 0] = [10, 3, 6, 0].
    expect(run.second.inputs[0]).toEqual([6, 9, 3, 1]);
    expect(run.difference).toEqual([10, 3, 6, 0]);
    expect(run.exposed).toBe(false);
    expect(run.changed).toBe(true);
    // Unchanged: the same code path gives Ada's counts exactly.
    expect((await twoRounds(0, undefined, false)).difference).toEqual([12, 3, 7, 0]);
  });

  // Review 2027-01-01, A3: cancellation guarantees the sum mod 2^32, not the ordinary sum.
  it('review A3: past the input bound the masks still cancel mod 2^32 but the total wraps; inside it the two sums agree', async () => {
    expect(INPUT_MAX).toBe(999_999);
    expect(boundHolds(5)).toBe(true); // 5 × 999 999 = 4 999 995 < 4 294 967 296
    expect(boundHolds(4295)).toBe(false); // 4295 × 999 999 = 4 294 995 705 ≥ 2^32
    expect(boundHolds(4294)).toBe(true); // 4294 × 999 999 = 4 293 995 706 < 2^32
    const wrapped = await cancel(OVERFLOW_INPUTS);
    expect(wrapped.sumMasked).toEqual(wrapped.sumInputs);
    // By hand: 5 × 10^9 = 5 000 000 000; minus 2^32 = 4 294 967 296 leaves 705 032 704.
    expect(wrapped.ordinary).toEqual([5_000_000_000, 10, 3, 3]);
    expect(wrapped.sumMasked).toEqual([705_032_704, 10, 3, 3]);
    expect(wrapped.wrapped).toBe(true);
    const inside = await cancel(Array.from({ length: 5 }, () => [INPUT_MAX, INPUT_MAX, 0, 1]));
    expect(inside.ordinary).toEqual([4_999_995, 4_999_995, 0, 5]);
    expect(inside.sumMasked).toEqual(inside.ordinary);
    expect(inside.wrapped).toBe(false);
  });
});
