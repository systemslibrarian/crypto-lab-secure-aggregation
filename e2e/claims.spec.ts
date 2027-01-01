import { createECDH, createHash, createPublicKey } from 'node:crypto';
import { expect, test, type Page } from '@playwright/test';
import { boot } from './gate';

/**
 * The claims suite (§4.1b): what the page SAYS, re-derived here by separate code.
 * Every exhibit publishes its evidence as JSON. This file re-expands every mask
 * with a SHA-256 counter-mode PRG written here, re-adds every masked input mod
 * 2^32, checks every public key is a point on P-256, and — where the page
 * reveals a rebuilt private key — redoes the key agreement with node:crypto.
 */
const R = 2 ** 32;
const mod = (x: number): number => ((x % R) + R) % R;
const prg = (seedHex: string, n: number): number[] => {
  const out: number[] = [];
  for (let j = 0; out.length < n; j++) {
    const block = createHash('sha256').update(Buffer.concat([Buffer.from(seedHex, 'hex'), Buffer.from([j >>> 24, (j >>> 16) & 255, (j >>> 8) & 255, j & 255])])).digest();
    for (let w = 0; w < 8 && out.length < n; w++) out.push(block.readUInt32BE(w * 4));
  }
  return out;
};
// The mask u adds for its pair with v: +PRG if u > v, −PRG if u < v.
const signed = (u: number, v: number, seed: string, n: number): number[] => prg(seed, n).map((x) => (u > v ? x : mod(-x)));
const add = (a: number[], b: number[]): number[] => a.map((x, i) => mod(x + b[i]));
const sub = (a: number[], b: number[]): number[] => a.map((x, i) => mod(x - b[i]));
const sum = (vs: number[][], n = 4): number[] => vs.reduce((acc, v) => add(acc, v), new Array<number>(n).fill(0));
const onCurve = (hex: string): boolean => {
  const raw = Buffer.from(hex, 'hex');
  try {
    createPublicKey({ key: { kty: 'EC', crv: 'P-256', x: raw.subarray(1, 33).toString('base64url'), y: raw.subarray(33, 65).toString('base64url') }, format: 'jwk' });
    return raw.length === 65 && raw[0] === 4;
  } catch {
    return false;
  }
};
async function raw<T>(page: Page, id: string): Promise<T> {
  return JSON.parse((await page.locator(`#${id} pre`).textContent()) ?? 'null') as T;
}
async function openTab(page: Page, name: RegExp): Promise<void> {
  await page.getByRole('tab', { name }).click();
  await expect(page.getByRole('tab', { name })).toHaveAttribute('aria-selected', 'true');
}

test.describe('displayed claims', () => {
  test('masks that cancel: every mask re-expanded and every masked input re-added outside the page; the totals are exact', async ({ page }) => {
    await boot(page, 'dark');
    type Data = { inputs: number[][]; masked: number[][]; pairs: { u: number; v: number; seedByU: string; seedByV: string; maskU: number[]; maskV: number[] }[]; publicKeys: string[] };
    const check = async (): Promise<Data> => {
      await expect(page.locator('#mk-out .verdict[data-verdict="cancel"]')).toBeVisible();
      const d = await raw<Data>(page, 'mk-raw');
      expect(d.pairs).toHaveLength(10);
      for (const k of d.publicKeys) expect(onCurve(k)).toBe(true);
      expect(new Set(d.publicKeys).size).toBe(5);
      for (const p of d.pairs) {
        expect(p.seedByU).toBe(p.seedByV);
        expect(p.maskU).toEqual(signed(p.u, p.v, p.seedByU, 4));
        expect(p.maskV).toEqual(signed(p.v, p.u, p.seedByV, 4));
      }
      // y_u = x_u + every mask u added, from the pair table alone.
      d.masked.forEach((y, u) => {
        const masks = d.pairs.filter((p) => p.u === u || p.v === u).map((p) => (p.u === u ? p.maskU : p.maskV));
        expect(y).toEqual(sum([d.inputs[u], ...masks]));
        expect(y).not.toEqual(d.inputs[u]);
      });
      expect(sum(d.masked)).toEqual(sum(d.inputs));
      await expect(page.locator('#mk-table [data-field="sum-inputs"]')).toHaveText(sum(d.inputs).join(', '));
      return d;
    };
    const first = await check();
    expect(first.inputs[0]).toEqual([12, 3, 7, 0]);
    // Edited counts, fresh keys: still exact.
    await page.locator('#mk-in-0').fill('100, 200, 300, 400');
    await page.locator('#mk-run').click();
    await expect.poll(async () => (await raw<Data>(page, 'mk-raw')).inputs[0]).toEqual([100, 200, 300, 400]);
    const second = await check();
    expect(second.publicKeys[0]).not.toBe(first.publicKeys[0]);
    await page.locator('#mk-in-1').fill('1, 2, x, 4');
    await page.locator('#mk-run').click();
    await expect(page.locator('#mk-out .verdict[data-verdict="refused-input"]')).toBeVisible();
  });

  test('dropout recovery: the survivors’ exact totals after one or two dropouts; three dropouts refused below the threshold', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /A user drops out/);
    type Data = { inputs: number[][]; dropped: number[]; survivors: number[]; truth: number[]; naive: number[]; recovered: number[] | null };
    for (const dropped of [[2], [1, 4], [0, 2, 5]]) {
      for (let u = 0; u < 6; u++) await page.locator(`#dr-drop-${u}`).setChecked(dropped.includes(u));
      await page.locator('#dr-run').click();
      await expect.poll(async () => (await raw<Data>(page, 'dr-raw')).dropped).toEqual(dropped);
      const d = await raw<Data>(page, 'dr-raw');
      const truth = sum(d.inputs.filter((_, u) => !dropped.includes(u)));
      expect(d.truth).toEqual(truth);
      expect(d.naive).not.toEqual(truth);
      if (dropped.length <= 2) {
        expect(d.recovered).toEqual(truth);
        await expect(page.locator('#dr-out .verdict[data-verdict="recovered"]')).toBeVisible();
        await expect(page.locator('#dr-keys')).toContainText('✓');
      } else {
        expect(d.recovered).toBeNull();
        await expect(page.locator('#dr-out .verdict[data-verdict="below-threshold"]')).toContainText('3 of 6 users sent masked inputs; at least 4 are needed');
      }
    }
  });

  test('the late message: the rebuilt key is the advertised one, and node:crypto’s key agreement strips the same masks', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /A message that arrives late/);
    type Data = { selfMask: boolean; target: number; input: number[]; masked: number[]; rebuiltScalar: string; publicKeys: string[]; pairwiseRemoved: number[]; selfMaskVec: number[] | null; refusals: string[] };
    for (const mode of ['single', 'double'] as const) {
      await page.locator('#lt-mode').selectOption(mode);
      await expect.poll(async () => (await raw<Data>(page, 'lt-raw')).selfMask).toBe(mode === 'double');
      const d = await raw<Data>(page, 'lt-raw');
      const ecdh = createECDH('prime256v1');
      ecdh.setPrivateKey(Buffer.from(d.rebuiltScalar, 'hex'));
      // The scalar the survivors' shares rebuilt is the private half of the key user 3 advertised.
      expect(ecdh.getPublicKey('hex')).toBe(d.publicKeys[d.target]);
      let removed = d.masked;
      d.publicKeys.forEach((pk, v) => {
        if (v === d.target) return;
        const seed = createHash('sha256').update(ecdh.computeSecret(Buffer.from(pk, 'hex'))).digest('hex');
        removed = sub(removed, signed(d.target, v, seed, 4));
      });
      expect(removed).toEqual(d.pairwiseRemoved);
      if (mode === 'single') {
        expect(removed).toEqual(d.input);
        await expect(page.locator('#lt-out .verdict[data-verdict="exposed"]')).toBeVisible();
      } else {
        expect(removed).toEqual(add(d.input, d.selfMaskVec!));
        expect(d.refusals).toEqual([0, 1, 2, 4].map((v) => `user ${v} already revealed its s-share of user 3, and will not reveal its b-share`));
        await expect(page.locator('#lt-out .verdict[data-verdict="hidden"]')).toBeVisible();
      }
    }
  });

  test('splitting the survivors: every cell of the real-run grid matches the share-counting rule', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /Splitting the survivors/);
    await expect(page.locator('#sp-out .verdict[data-verdict="exposed"]')).toBeVisible();
    await page.locator('#sp-t').selectOption('4');
    await expect(page.locator('#sp-out .verdict[data-verdict="hidden"]')).toBeVisible();
    await page.locator('#sp-grid-run').click();
    await expect(page.locator('#sp-grid td[data-exposed]')).toHaveCount(15, { timeout: 60_000 });
    // Six users hold shares of user 0's secrets; h honest ones are split into halves; c colluders give both kinds.
    const rule = (t: number, c: number): boolean => Math.floor((6 - c) / 2) + c >= t;
    for (const c of [0, 1, 2]) for (const t of [2, 3, 4, 5, 6]) {
      await expect(page.locator(`#sp-grid tr[data-colluders="${c}"] td[data-t="${t}"]`), `t=${t} c=${c}`).toHaveAttribute('data-exposed', String(rule(t, c)));
    }
  });

  test('the negative claim: two honest rounds pass every check and their difference is Ada’s input', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /The sum is what leaks/);
    await page.locator('#rd-run').click();
    const out = page.locator('#rd-out');
    // 1. Reached.
    await expect(out.locator('.verdict[data-verdict="all-checks-passed-input-exposed"]')).toBeVisible({ timeout: 30_000 });
    // 2. Every check of both rounds is enforced and green.
    for (const id of ['rd-1-checks', 'rd-2-checks']) {
      const keys = await out.locator(`#${id} [data-check]`).evaluateAll((n) => n.map((e) => `${(e as HTMLElement).dataset.check}:${(e as HTMLElement).dataset.ok}`));
      expect(keys.length).toBeGreaterThanOrEqual(9);
      for (const k of keys) expect(k.endsWith(':true'), k).toBe(true);
      await expect(out.locator(`#${id} [data-enforced="false"]`)).toHaveCount(0);
    }
    type Data = { target: number; first: { cohort: number[]; sum: number[] }; second: { cohort: number[]; sum: number[] }; difference: number[]; inputs: number[][] };
    const d = await raw<Data>(page, 'rd-raw');
    expect(d.first.cohort).toEqual([0, 1, 2, 3, 4, 5, 6, 7]);
    expect(d.second.cohort).toEqual([1, 2, 3, 4, 5, 6, 7]);
    expect(d.first.sum).toEqual(sum(d.inputs));
    expect(d.second.sum).toEqual(sum(d.inputs.slice(1)));
    expect(sub(d.first.sum, d.second.sum)).toEqual(d.inputs[0]);
    expect(d.difference).toEqual(d.inputs[0]);
    // 3. The limitation is stated, visibly.
    const claim = out.locator('.negative-claim[data-claim="negative"]');
    await expect(claim).toBeVisible();
    await expect(claim).toContainText('Secure aggregation hides each input inside the sum; it does not hide what the sum itself reveals.');
    await expect(claim).toContainText('every check of the protocol passes');
  });

  // ── Review 2027-01-01 ──────────────────────────────────────────────────────
  test('review A1: the repeated-input assumption is stated, and with Ben’s counts changed every check passes but the difference is not Ada’s input', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /The sum is what leaks/);
    await expect(page.locator('#rd-assumption')).toBeVisible();
    await expect(page.locator('#rd-assumption')).toContainText('only if every other phone reports the same counts in both rounds');
    await page.locator('#rd-changed').check();
    await page.locator('#rd-run').click();
    const out = page.locator('#rd-out');
    await expect(out.locator('.verdict[data-verdict="all-checks-passed-difference-mixed"]')).toBeVisible({ timeout: 30_000 });
    for (const id of ['rd-1-checks', 'rd-2-checks']) {
      const oks = await out.locator(`#${id} [data-check]`).evaluateAll((n) => n.map((e) => (e as HTMLElement).dataset.ok));
      expect(oks.length).toBeGreaterThanOrEqual(9);
      expect(oks.every((x) => x === 'true')).toBe(true);
      await expect(out.locator(`#${id} [data-enforced="false"]`)).toHaveCount(0);
    }
    type Data = { changed: boolean; first: { cohort: number[]; inputs: number[][]; sum: number[] }; second: { cohort: number[]; inputs: number[][]; sum: number[] }; difference: number[]; inputs: number[][] };
    const d = await raw<Data>(page, 'rd-raw');
    expect(d.changed).toBe(true);
    // Re-derived here: round 1 is the page's eight inputs; round 2 drops Ada and gives Ben his counts plus [2, 0, 1, 0].
    expect(d.first.inputs).toEqual(d.inputs);
    const ben2 = add(d.inputs[1], [2, 0, 1, 0]);
    expect(d.second.inputs).toEqual([ben2, ...d.inputs.slice(2)]);
    expect(d.first.sum).toEqual(sum(d.inputs));
    expect(d.second.sum).toEqual(sum([ben2, ...d.inputs.slice(2)]));
    const diff = sub(d.first.sum, d.second.sum);
    expect(diff).toEqual(d.difference);
    expect(diff).toEqual(sub(d.inputs[0], [2, 0, 1, 0]));
    expect(diff).not.toEqual(d.inputs[0]);
    await expect(page.locator('#rd-approx')).toContainText('approximate, statistical disclosure rather than exact recovery');
    // The exact-recovery statement belongs to the unchanged fixture only.
    await expect(out.locator('.negative-claim')).toHaveCount(0);
    await page.locator('#rd-changed').uncheck();
    await page.locator('#rd-run').click();
    await expect(out.locator('.verdict[data-verdict="all-checks-passed-input-exposed"]')).toBeVisible({ timeout: 30_000 });
    await expect(out.locator('.negative-claim')).toContainText('while every other member’s input stays the same');
  });

  test('review A2: the dropout and split panels carry a visible simplified-protocol label', async ({ page }) => {
    await boot(page, 'dark');
    for (const [tab, id] of [[/A user drops out/, 'dr-simplified'], [/Splitting the survivors/, 'sp-simplified']] as const) {
      await openTab(page, tab);
      const label = page.locator(`#${id}[data-label="simplified-protocol"]`);
      await expect(label).toBeVisible();
      await expect(label).toContainText('Simplified protocol — not the complete production protocol.');
      await expect(label).toContainText('Shares are handed to their holders directly.');
      await expect(label).toContainText('consistency round');
      await expect(label).toContainText('is not implemented either');
    }
  });

  test('review A3: the arithmetic is mod 2^32 with a stated input bound; the overflow fixture cancels mod 2^32 but its ordinary total wraps', async ({ page }) => {
    await boot(page, 'dark');
    await expect(page.locator('#mk-arith')).toContainText('Cancellation guarantees the sum mod 2³², not the ordinary sum');
    await expect(page.locator('#mk-arith')).toContainText('from 0 to 999,999, so 5 users total at most 4,999,995 per emoji and the bound holds');
    await expect(page.locator('#mk-ordinary')).toHaveAttribute('data-wrapped', 'false');
    await page.locator('#mk-overflow').click();
    await expect(page.locator('#mk-out .verdict[data-verdict="cancel-wrapped"]')).toBeVisible();
    type Data = { inputs: number[][]; masked: number[][]; ordinary: number[]; wrapped: boolean; fixture: boolean };
    const d = await raw<Data>(page, 'mk-raw');
    expect(d.fixture).toBe(true);
    // Ordinary totals in BigInt, written here; the modular sum of the masked inputs from this file's own mod-2^32 adder.
    const ordinary = [0, 1, 2, 3].map((i) => d.inputs.reduce((acc, v) => acc + BigInt(v[i]), 0n));
    expect(ordinary[0]).toBe(5_000_000_000n);
    expect(ordinary[0] >= 2n ** 32n).toBe(true);
    expect(d.ordinary.map(BigInt)).toEqual(ordinary);
    const modular = sum(d.masked);
    expect(modular.map(BigInt)).toEqual(ordinary.map((x) => x % 2n ** 32n));
    expect(modular[0]).toBe(705_032_704);
    expect(d.wrapped).toBe(true);
    await expect(page.locator('#mk-ordinary')).toHaveAttribute('data-wrapped', 'true');
    await expect(page.locator('#mk-out .verdict')).toContainText('Cancellation guarantees the sum mod 2³², not the ordinary sum.');
    // Back inside the bound: the ordinary and modular totals agree again.
    await page.locator('#mk-run').click();
    await expect(page.locator('#mk-out .verdict[data-verdict="cancel"]')).toBeVisible();
    await expect(page.locator('#mk-ordinary')).toHaveAttribute('data-wrapped', 'false');
  });
});
