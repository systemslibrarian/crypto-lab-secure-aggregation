import { DROPOUT_N, DROPOUT_T, dropout, INPUTS, NAMES } from '../agg/scenarios';
import { subVec } from '../agg/field';
import { checkList } from './checks';
import { h, panelIntro, rawData, threatModel, verdict } from './dom';
import { vecDec, vecHex, who } from './fmt';
import { simplifiedProtocol } from './simplified';

export function renderDropoutPanel(root: HTMLElement): void {
  const boxes = Array.from({ length: DROPOUT_N }, (_, u) => {
    const input = h('input', { type: 'checkbox', id: `dr-drop-${u}`, checked: u === 2 }) as HTMLInputElement;
    return { input, wrap: h('div', { class: 'check-control' }, input, h('label', { for: `dr-drop-${u}` }, `${NAMES[u]} drops out`)) };
  });
  const run = h('button', { type: 'button', class: 'btn btn-primary', id: 'dr-run' }, 'Run the round');
  const out = h('div', { id: 'dr-out', 'aria-live': 'polite' });
  let generation = 0;
  async function render(): Promise<void> {
    const dropped = boxes.flatMap((b, u) => (b.input.checked ? [u] : []));
    const mine = ++generation;
    out.setAttribute('aria-busy', 'true');
    const r = await dropout(dropped);
    if (mine !== generation) return;
    out.removeAttribute('aria-busy');
    const leftover = subVec(r.naive, r.truth);
    const recovered = r.recovered.ok;
    out.replaceChildren(
      h(
        'div',
        { class: 'table-wrap', role: 'region', 'aria-label': 'What the server receives and what it can compute', tabindex: '0' },
        h(
          'table',
          { class: 'compare-table', id: 'dr-table' },
          h('caption', { class: 'sr-caption' }, 'The survivors’ sum, computed two ways'),
          h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, ''), h('th', { scope: 'col' }, 'Value'))),
          h('tbody', {},
            h('tr', { 'data-row': 'received' }, h('th', { scope: 'row' }, 'Masked inputs received'), h('td', {}, r.survivors.map(who).join(', '))),
            h('tr', { 'data-row': 'naive' }, h('th', { scope: 'row' }, 'Their sum, as received'), h('td', {}, h('code', {}, vecHex(r.naive)))),
            h('tr', { 'data-row': 'leftover' }, h('th', { scope: 'row' }, 'Left over: the dropped users’ masks'), h('td', {}, h('code', {}, vecHex(leftover)))),
            h('tr', { 'data-row': 'truth' }, h('th', { scope: 'row' }, 'The survivors’ true totals'), h('td', { class: 'num' }, vecDec(r.truth))),
            h('tr', { 'data-row': 'recovered', class: 'row-mine' }, h('th', { scope: 'row' }, 'After recovery'), h('td', { class: 'num' }, recovered ? vecDec(r.recovered.sum!) : 'not possible')),
          ),
        ),
      ),
      h('h3', {}, 'Recovery'),
      checkList('dr-checks', r.recovered.rows, 'The server’s recovery steps'),
      recovered
        ? verdict('pass', `RECOVERED — ${r.recovered.scalars.size === 0 ? 'nobody dropped, so every mask cancelled' : `${r.survivors.length} survivors’ shares rebuilt the masking key${r.recovered.scalars.size === 1 ? '' : 's'} of ${r.dropped.map((u) => NAMES[u]).join(' and ')}; the server removed the stray masks and has the exact total`}.`)
        : verdict('fail', `REFUSED — ${r.recovered.reason}. With fewer than ${DROPOUT_T} survivors no key can be rebuilt, and the round is abandoned.`),
      r.recovered.scalars.size > 0 ? h('p', { class: 'help', id: 'dr-keys' }, r.scalarsMatch ? 'Each rebuilt scalar is the one the dropped user generated: ✓' : 'A rebuilt scalar differs: ✕') : '',
      rawData('dr-raw', 'The round as data', { inputs: INPUTS.slice(0, DROPOUT_N), dropped: r.dropped, survivors: r.survivors, masked: Object.fromEntries(r.masked), truth: r.truth, naive: r.naive, recovered: r.recovered.sum ?? null }),
    );
    out.querySelector('.verdict')?.setAttribute('data-verdict', recovered ? 'recovered' : 'below-threshold');
  }
  run.addEventListener('click', () => void render());
  root.replaceChildren(
    panelIntro(
      'A user drops out',
      'Phones go offline. If a user drops after the others have masked against it, its partners’ masks have no opposite in the sum, and the total is garbage. Starting again each time someone drops would never finish.',
      `So before masking, each user splits its private masking key into Shamir shares (Shamir, 1979) and gives one to each other user. Any ${DROPOUT_T} shares rebuild the key; ${DROPOUT_T - 1} reveal nothing. When a user drops, the survivors hand the server their shares of its key, and the server recomputes the stray masks and removes them. Here ${DROPOUT_N} users, threshold ${DROPOUT_T}, pairwise masks only.`,
    ),
    simplifiedProtocol('dr-simplified', 'What this panel shows is the recovery arithmetic: Shamir shares rebuilding a dropped user’s key and the server stripping its stray masks. Authenticated share transport would stop a server or network from reading or substituting shares; consistent survivor lists would stop the server telling different users different stories about who dropped (exhibit 04).'),
    h('fieldset', { class: 'controls' }, h('legend', {}, 'Who drops out after masking'), ...boxes.map((b) => b.wrap), h('div', { class: 'action-row' }, run)),
    out,
    threatModel({
      attacker: 'The server, honest but curious.',
      access: 'Masked inputs from the survivors; the shares the survivors hand over.',
      trusted: 'At least the threshold of users stay online and honest; Shamir sharing over GF(2⁵²¹ − 1).',
      success: 'The server gets the survivors’ exact total — or, for the attacker, anything more.',
      notShown: 'Why a revealed key is dangerous when its owner was not really gone: exhibit 03.',
    }),
  );
  void render();
}
