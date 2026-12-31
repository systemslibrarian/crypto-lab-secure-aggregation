import { LATE_TARGET, lateMessage, NAMES } from '../agg/scenarios';
import { control, h, panelIntro, rawData, select, selectWrap, threatModel, verdict } from './dom';
import { vecDec, vecHex } from './fmt';

export function renderLatePanel(root: HTMLElement): void {
  const mode = select('lt-mode', [['single', 'Pairwise masks only'], ['double', 'Double masking: a self mask as well']], 'single');
  const out = h('div', { id: 'lt-out', 'aria-live': 'polite' });
  const name = NAMES[LATE_TARGET];
  let generation = 0;
  async function render(): Promise<void> {
    const mine = ++generation;
    out.setAttribute('aria-busy', 'true');
    const r = await lateMessage(mode.value === 'double');
    if (mine !== generation) return;
    out.removeAttribute('aria-busy');
    out.replaceChildren(
      h('ol', { class: 'steps', id: 'lt-steps' },
        h('li', {}, `The server tells the others that ${name} dropped out. Following the protocol, they hand over their shares of ${name}’s masking key; the server rebuilds it and finishes the round.`),
        h('li', {}, `Then ${name}’s masked input arrives — late, not lost: `, h('code', { 'data-field': 'masked' }, vecHex(r.masked)), '.'),
        h('li', {}, `The server subtracts every pairwise mask, rebuilt from that key: `, h('code', { 'data-field': 'unmasked' }, vecHex(r.pairwiseRemoved)), ` = ${vecDec(r.pairwiseRemoved)}.`),
        r.selfMask ? h('li', {}, `It asks the others for their shares of ${name}’s self mask too, now saying ${name} survived. Every one refuses:`) : null,
      ),
      r.selfMask ? h('ul', { class: 'plain-list', id: 'lt-refusals', role: 'list' }, ...r.refusals.map((x) => h('li', {}, x))) : '',
      h('p', {}, `${name}’s real counts: `, h('span', { 'data-field': 'input' }, vecDec(r.input)), '.'),
      r.exposed
        ? verdict('alarm', `EXPOSED — the server holds ${name}’s exact counts. Rebuilding the key of a user who was only slow unmasks its message.`)
        : verdict('pass', `HIDDEN — what is left is ${name}’s counts plus a self mask nobody would reveal: the shares of a user’s masking key and of its self mask are never both given out.`),
      rawData('lt-raw', 'The late message as data', { selfMask: r.selfMask, target: LATE_TARGET, input: r.input, masked: r.masked, rebuiltScalar: r.rebuiltScalar, publicKeys: r.publicKeys, pairwiseRemoved: r.pairwiseRemoved, selfMaskVec: r.selfMaskVec ?? null, refusals: r.refusals }),
    );
    out.querySelector('.verdict')?.setAttribute('data-verdict', r.exposed ? 'exposed' : 'hidden');
  }
  mode.addEventListener('change', () => void render());
  root.replaceChildren(
    panelIntro(
      'A message that arrives late',
      `Recovery has a cost. The server cannot tell a user who dropped from one who is merely slow — and a dishonest server can simply say a user dropped. Here it says so about ${name}, collects the shares of ${name}’s key, and then receives ${name}’s message after all.`,
      'Bonawitz et al. answer with double masking. Each user also adds a self mask from a second secret, also shared out. For each user, an honest survivor reveals one kind of share or the other: of the masking key if told the user dropped, of the self mask if told it survived — never both.',
    ),
    h('div', { class: 'controls' }, control('lt-mode', 'The protocol', selectWrap(mode), 'Five users, threshold 3.')),
    out,
    threatModel({
      attacker: 'The server, claiming a dropout that did not happen.',
      access: 'Every masked input, eventually; the shares survivors give when told a user dropped.',
      trusted: 'Honest users, who each remember which share they revealed for whom.',
      success: 'The server learns one user’s exact input.',
      notShown: 'A server that tells different users different stories: exhibit 04.',
    }),
  );
  void render();
}
