import { boundHolds, cancel, EMOJI, INPUT_MAX, INPUTS, NAMES, OVERFLOW_INPUTS, type CancelRun } from '../agg/scenarios';
import { h, note, numberInput, panelIntro, rawData, threatModel, verdict } from './dom';
import { vecDec, vecHex, w8, who } from './fmt';

const N = 5;

function parse(text: string): number[] | null {
  const parts = text.split(',').map((p) => p.trim());
  if (parts.length !== 4 || !parts.every((p) => /^\d{1,6}$/.test(p))) return null;
  return parts.map(Number);
}

export function renderMasksPanel(root: HTMLElement): void {
  const fields = INPUTS.slice(0, N).map((v, u) => {
    const input = numberInput(`mk-in-${u}`, vecDec(v), 14);
    input.setAttribute('inputmode', 'text');
    return { input, wrap: h('div', { class: 'control' }, h('label', { for: `mk-in-${u}` }, `${NAMES[u]}’s counts (${EMOJI.join(' ')})`), input) };
  });
  const run = h('button', { type: 'button', class: 'btn btn-primary', id: 'mk-run' }, 'Draw new keys, mask and sum');
  const overflow = h('button', { type: 'button', class: 'btn', id: 'mk-overflow' }, 'Fixture: totals past 2³²');
  const out = h('div', { id: 'mk-out', 'aria-live': 'polite' });
  let generation = 0;
  async function render(fixture = false): Promise<void> {
    const inputs = fixture ? OVERFLOW_INPUTS.map((v) => [...v]) : fields.map((f) => parse(f.input.value));
    if (!fixture) fields.forEach((f, u) => (inputs[u] ? f.input.removeAttribute('aria-invalid') : f.input.setAttribute('aria-invalid', 'true')));
    if (inputs.some((v) => v === null)) {
      out.replaceChildren(verdict('fail', 'INPUT REFUSED — give each user four whole numbers from 0 to 999999, separated by commas.'));
      out.querySelector('.verdict')?.setAttribute('data-verdict', 'refused-input');
      return;
    }
    const mine = ++generation;
    out.setAttribute('aria-busy', 'true');
    const r: CancelRun = await cancel(inputs as number[][]);
    if (mine !== generation) return;
    out.removeAttribute('aria-busy');
    const ok = r.sumMasked.every((x, i) => x === r.sumInputs[i]);
    out.replaceChildren(
      h(
        'div',
        { class: 'table-wrap', role: 'region', 'aria-label': 'Each user’s input and what it sends', tabindex: '0' },
        h(
          'table',
          { class: 'compare-table', id: 'mk-table' },
          h('caption', { class: 'sr-caption' }, 'Each user’s input, and the masked input it sends to the server'),
          h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'User'), h('th', { scope: 'col' }, 'Input (kept on the phone)'), h('th', { scope: 'col' }, 'Masked input sent, as 32-bit hex words'))),
          h('tbody', {},
            ...r.masked.map((y, u) => h('tr', { 'data-user': String(u) }, h('th', { scope: 'row' }, who(u)), h('td', { class: 'num' }, vecDec(r.inputs[u])), h('td', {}, h('code', {}, vecHex(y))))),
            h('tr', { class: 'row-mine', 'data-row': 'sum' }, h('th', { scope: 'row' }, 'Sum (mod 2³²)'), h('td', { class: 'num', 'data-field': 'sum-inputs' }, vecDec(r.sumInputs)), h('td', { 'data-field': 'sum-masked' }, h('code', {}, vecHex(r.sumMasked)), ` = ${vecDec(r.sumMasked)}`)),
          ),
        ),
      ),
      fixture ? h('p', { class: 'help', id: 'mk-fixture' }, `Fixture inputs, outside the bound the fields enforce: each user’s first count is ${OVERFLOW_INPUTS[0][0].toLocaleString('en-US')}.`) : '',
      !ok
        ? verdict('fail', 'THE MASKS DID NOT CANCEL.')
        : r.wrapped
          ? verdict('alarm', `THE MASKS CANCEL — BUT ONLY MOD 2³². The ordinary totals are ${vecDec(r.ordinary)}; the server gets ${vecDec(r.sumMasked)}. Cancellation guarantees the sum mod 2³², not the ordinary sum.`)
          : verdict('pass', 'THE MASKS CANCEL — the server adds five messages that each look random and gets the true totals, to the last unit.'),
      h('p', { class: 'help', id: 'mk-ordinary', 'data-wrapped': String(r.wrapped) }, 'Ordinary totals, with no reduction: ', h('span', { 'data-field': 'sum-ordinary' }, vecDec(r.ordinary)), r.wrapped ? ' — at least one reached 2³², so the modular sum is not the ordinary one.' : ' — every one below 2³², so the modular sum is the ordinary sum.'),
      h('h3', {}, 'The ten pairs'),
      h('p', { class: 'help' }, 'Each pair agrees on a seed by ECDH P-256 — each side with its own private key and the other’s public key — and expands it into a mask. The higher-numbered user adds the mask, the lower one subtracts it.'),
      h(
        'div',
        { class: 'table-wrap', role: 'region', 'aria-label': 'Each pair’s seed and masks', tabindex: '0' },
        h(
          'table',
          { class: 'compare-table', id: 'mk-pairs' },
          h('caption', { class: 'sr-caption' }, 'Each pair: the seed each side derived, and the first word of each side’s mask'),
          h('thead', {}, h('tr', {}, ...['Pair', 'Seed derived by the first', 'Seed derived by the second', 'First word of each side’s mask', 'Sum'].map((c) => h('th', { scope: 'col' }, c)))),
          h('tbody', {}, ...r.pairs.map((p) => h('tr', { 'data-pair': `${p.u}-${p.v}`, 'data-agree': String(p.seedByU === p.seedByV) },
            h('th', { scope: 'row' }, `${NAMES[p.u]} – ${NAMES[p.v]}`),
            h('td', {}, h('code', {}, `${p.seedByU.slice(0, 16)}…`)),
            h('td', {}, h('code', {}, `${p.seedByV.slice(0, 16)}…`), p.seedByU === p.seedByV ? ' ✓' : ' ✕'),
            h('td', {}, h('code', {}, `${w8(p.maskU[0])} + ${w8(p.maskV[0])}`)),
            h('td', {}, h('code', {}, w8((p.maskU[0] + p.maskV[0]) % 2 ** 32))),
          ))),
        ),
      ),
      rawData('mk-raw', 'The inputs, masked inputs, pair seeds and public keys as data', { inputs: r.inputs, masked: r.masked, pairs: r.pairs, publicKeys: r.publicKeys, ordinary: r.ordinary, wrapped: r.wrapped, fixture }),
    );
    out.querySelector('.verdict')?.setAttribute('data-verdict', !ok ? 'no-cancel' : r.wrapped ? 'cancel-wrapped' : 'cancel');
  }
  run.addEventListener('click', () => void render());
  overflow.addEventListener('click', () => void render(true));
  root.replaceChildren(
    panelIntro(
      'Masks that cancel',
      'Five phones each count how often four emoji were typed today. The server wants the totals across all five — to suggest emoji, say — but each phone’s counts are its owner’s business. Secure aggregation (Bonawitz et al., 2017) lets the server learn the sums and nothing else.',
      'The trick is pairwise masks. Every two users agree on a random mask; one adds it to its counts, the other subtracts it. Each message the server receives looks random, but in the sum every mask meets its opposite and vanishes. The same idea runs the dining cryptographers of Chaum (1988).',
    ),
    Object.assign(note('info', h('strong', {}, 'Arithmetic mod 2³². '), `Every count, mask and sum is a word in Z/2³² — whole numbers mod 2³² = 4,294,967,296. Cancellation guarantees the sum mod 2³², not the ordinary sum; the two agree only while the true total stays below 2³². The fields accept counts from 0 to ${INPUT_MAX.toLocaleString('en-US')}, so ${N} users total at most ${(N * INPUT_MAX).toLocaleString('en-US')} per emoji and the bound ${boundHolds(N) ? 'holds' : 'fails'}. The fixture button breaks it on purpose.`), { id: 'mk-arith' }),
    h('fieldset', { class: 'controls' }, h('legend', {}, 'Each phone’s counts'), ...fields.map((f) => f.wrap), h('div', { class: 'action-row' }, run, overflow)),
    out,
    threatModel({
      attacker: 'The server, honest but curious: it follows the protocol and looks at everything it receives.',
      access: 'Every masked input, and every public key.',
      trusted: 'Each user’s private key and inputs; ECDH P-256; SHA-256 as the mask generator.',
      success: 'The server learns anything about one user’s counts beyond the totals.',
      notShown: 'Users who drop out (exhibit 02), messages that arrive late (03), a server that lies (04), and what the totals themselves reveal (05).',
    }),
  );
  void render();
}
