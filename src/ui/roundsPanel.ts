import { INPUTS, NAMES, twoRounds, type Round } from '../agg/scenarios';
import { checkList } from './checks';
import { h, panelIntro, rawData, threatModel, verdict } from './dom';
import { vecDec } from './fmt';

export const NEGATIVE_CLAIM =
  'Secure aggregation hides each input inside the sum; it does not hide what the sum itself reveals. A server that aggregates two cohorts differing by one user learns that user’s input from the difference, and every check of the protocol passes.';

const roundBlock = (title: string, id: string, r: Round): HTMLElement =>
  h('section', { class: 'round-block', 'aria-label': title },
    h('h3', {}, title),
    h('p', {}, `Cohort: ${r.cohort.map((u) => NAMES[u]).join(', ')}. The server learns the totals `, h('span', { 'data-field': `${id}-sum` }, vecDec(r.aggregate.sum ?? [])), '.'),
    checkList(`${id}-checks`, r.rows, `The checks of ${title.toLowerCase()}`),
  );

export function renderRoundsPanel(root: HTMLElement): void {
  const run = h('button', { type: 'button', class: 'btn btn-primary', id: 'rd-run' }, 'Run two rounds');
  const out = h('div', { id: 'rd-out', 'aria-live': 'polite' });
  async function render(): Promise<void> {
    out.setAttribute('aria-busy', 'true');
    run.setAttribute('disabled', '');
    const r = await twoRounds();
    out.removeAttribute('aria-busy');
    run.removeAttribute('disabled');
    const all = [...r.first.rows, ...r.second.rows].every((x) => x.ok && x.enforced);
    out.replaceChildren(
      roundBlock('Round 1', 'rd-1', r.first),
      roundBlock('Round 2', 'rd-2', r.second),
      h('p', {}, 'Round 1 minus round 2: ', h('strong', { 'data-field': 'difference' }, vecDec(r.difference)), `. ${NAMES[r.target]}’s counts on the phone: `, h('span', { 'data-field': 'input' }, vecDec(INPUTS[r.target])), '.'),
      all && r.exposed
        ? verdict('alarm', `EVERY CHECK PASSED — AND THE SERVER HAS ${NAMES[r.target].toUpperCase()}’S EXACT COUNTS.`)
        : verdict('fail', 'A CHECK FAILED.'),
      all && r.exposed ? h('div', { class: 'negative-claim', 'data-claim': 'negative' }, h('p', { class: 'negative-claim-title' }, 'What secure aggregation does NOT guarantee'), h('p', {}, NEGATIVE_CLAIM)) : '',
      rawData('rd-raw', 'Both rounds as data', { target: r.target, first: { cohort: r.first.cohort, sum: r.first.aggregate.sum }, second: { cohort: r.second.cohort, sum: r.second.aggregate.sum }, difference: r.difference, inputs: INPUTS }),
    );
    out.querySelector('.verdict')?.setAttribute('data-verdict', all && r.exposed ? 'all-checks-passed-input-exposed' : 'failed');
  }
  run.addEventListener('click', () => void render());
  root.replaceChildren(
    panelIntro(
      'The sum is what leaks',
      'Everything so far protects one round. A real service runs a round every day, and the server picks which users take part. Here it runs two honest rounds with double masking and threshold 5: one with all eight phones, one with every phone except Ada’s. It claims no dropouts, tells no lies, and reconstructs only what the protocol says it may.',
      'Each round reveals exactly one thing, its totals — as promised.',
    ),
    h('div', { class: 'action-row' }, run),
    out,
    threatModel({
      attacker: 'The server, choosing who takes part in each round — something the protocol leaves to it.',
      access: 'Each round’s totals, as the protocol intends.',
      trusted: 'Everything the protocol relies on, all working as designed.',
      success: 'The server learns one user’s input.',
      notShown: 'A remedy. The usual ones live outside the cryptography: noise added before aggregation (differential privacy), minimum cohort sizes, and limits on how cohorts may differ.',
    }),
  );
}
