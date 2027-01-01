import { NAMES, SPLIT_N, SPLIT_TARGET, splitAttack, splitPossible } from '../agg/scenarios';
import { control, h, note, panelIntro, rawData, select, selectWrap, threatModel, toneChip, verdict } from './dom';
import { vecDec } from './fmt';
import { simplifiedProtocol } from './simplified';

const TS = [2, 3, 4, 5, 6];
const CS = [0, 1, 2];
const names = (us: readonly number[]): string => (us.length ? us.map((u) => NAMES[u]).join(', ') : 'nobody');

export function renderSplitPanel(root: HTMLElement): void {
  const t = select('sp-t', TS.map((x) => [String(x), `${x} of ${SPLIT_N - 1}`]), '3');
  const c = select('sp-c', CS.map((x) => [String(x), x === 0 ? 'None' : `${x}`]), '0');
  const out = h('div', { id: 'sp-out', 'aria-live': 'polite' });
  const gridRun = h('button', { type: 'button', class: 'btn', id: 'sp-grid-run' }, 'Run the attack for every threshold and number of colluders');
  const grid = h('div', { id: 'sp-grid-out', 'aria-live': 'polite' });
  const target = NAMES[SPLIT_TARGET];
  let generation = 0;
  async function render(): Promise<void> {
    const mine = ++generation;
    out.setAttribute('aria-busy', 'true');
    const r = await splitAttack(Number(t.value), Number(c.value));
    if (mine !== generation) return;
    out.removeAttribute('aria-busy');
    out.replaceChildren(
      h('dl', { class: 'msg-fields', id: 'sp-groups' },
        h('dt', {}, 'Colluding users'), h('dd', { 'data-field': 'colluders' }, `${names(r.colluders)} — hand over both kinds of share`),
        h('dt', {}, `Told ${target} dropped`), h('dd', { 'data-field': 'told-dropped' }, `${names(r.toldDropped)} — reveal shares of ${target}’s masking key`),
        h('dt', {}, `Told ${target} survived`), h('dd', { 'data-field': 'told-survived' }, `${names(r.toldSurvived)} — reveal shares of ${target}’s self mask`),
        h('dt', {}, 'Masking-key shares'), h('dd', { 'data-field': 's-shares' }, `${r.sShares} (threshold ${r.t})`),
        h('dt', {}, 'Self-mask shares'), h('dd', { 'data-field': 'b-shares' }, `${r.bShares} (threshold ${r.t})`),
      ),
      r.exposed
        ? verdict('alarm', `EXPOSED — ${r.t} shares of each kind: the server rebuilt both of ${target}’s secrets and read ${target}’s counts, ${vecDec(r.estimate!)}. Every honest user revealed only one kind of share.`)
        : verdict('pass', `HIDDEN — the server needs ${r.t} shares of each kind and got ${r.sShares} and ${r.bShares}. Asked again the other way, each honest user refuses.`),
      rawData('sp-raw', 'The attack as data', r),
    );
    out.querySelector('.verdict')?.setAttribute('data-verdict', r.exposed ? 'exposed' : 'hidden');
  }
  async function runGrid(): Promise<void> {
    gridRun.setAttribute('disabled', '');
    grid.setAttribute('aria-busy', 'true');
    const cells: { t: number; c: number; exposed: boolean }[] = [];
    for (const cc of CS) for (const tt of TS) cells.push({ t: tt, c: cc, exposed: (await splitAttack(tt, cc)).exposed });
    grid.removeAttribute('aria-busy');
    gridRun.removeAttribute('disabled');
    grid.replaceChildren(
      h(
        'div',
        { class: 'table-wrap', role: 'region', 'aria-label': 'The split attack at every threshold and number of colluders', tabindex: '0' },
        h(
          'table',
          { class: 'compare-table', id: 'sp-grid' },
          h('caption', { class: 'sr-caption' }, `Whether the split attack exposes ${target}, by threshold and by number of colluding users`),
          h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'Colluders'), ...TS.map((x) => h('th', { scope: 'col' }, `t = ${x}`)))),
          h('tbody', {}, ...CS.map((cc) => h('tr', { 'data-colluders': String(cc) }, h('th', { scope: 'row' }, String(cc)), ...TS.map((tt) => {
            const cell = cells.find((x) => x.t === tt && x.c === cc)!;
            return h('td', { 'data-t': String(tt), 'data-exposed': String(cell.exposed), 'data-predicted': String(splitPossible(tt, cc)) }, cell.exposed ? toneChip('alarm', 'exposed', 'exposed') : toneChip('optimal', 'hidden', 'hidden'));
          })))),
        ),
      ),
      h('p', { class: 'help' }, `Every cell is a real run. The attack needs t shares of each kind; with h honest users split in two and c colluders counted on both sides, that is possible exactly when the smaller half plus c reaches t. With ${SPLIT_N - 1} users holding shares, a threshold above half of them plus the colluders closes it.`),
    );
  }
  t.addEventListener('change', () => void render());
  c.addEventListener('change', () => void render());
  gridRun.addEventListener('click', () => void runGrid());
  root.replaceChildren(
    panelIntro(
      'A server that splits the survivors',
      `Double masking rests on each honest user revealing only one kind of share per user. But the server decides what each user is told. Here it tells some users that ${target} dropped and the rest that ${target} survived — each group answers honestly, with a different kind of share. If both groups reach the threshold, the server rebuilds both of ${target}’s secrets.`,
      `Users that collude with the server hand over both kinds. ${SPLIT_N} users, so ${SPLIT_N - 1} hold shares of ${target}’s secrets. Choose the threshold and the number of colluders.`,
    ),
    simplifiedProtocol('sp-simplified', 'This attack is the one the consistency round exists for: with signed, checked survivor lists, honest users given different lists would notice and stop before revealing shares. It is run here against the honest-but-curious version, which has no such round.'),
    h('div', { class: 'controls' }, control('sp-t', 'Threshold t', selectWrap(t)), control('sp-c', 'Users colluding with the server', selectWrap(c))),
    out,
    h('div', { class: 'action-row' }, gridRun),
    grid,
    note('caveat', 'This is why the threshold must be high. Bonawitz et al. set it as a function of how many users may collude, and their actively secure version adds a consistency round in which users sign the list of survivors they were given; that round is not run here.'),
    threatModel({
      attacker: 'A server that lies about who dropped, possibly with some users on its side.',
      access: 'What it tells each user; the shares honest users give in reply; everything colluders hold.',
      trusted: 'Honest users never reveal both kinds of share for one user.',
      success: `The server rebuilds both of ${target}’s secrets and reads its input.`,
      notShown: 'The consistency round of the actively secure protocol, and Sybil users the server creates itself.',
    }),
  );
  void render();
}
