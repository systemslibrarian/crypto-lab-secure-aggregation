import { h } from './dom';

/**
 * The visible label on the exhibits that run dropout recovery (review A2,
 * 2027-01-01): what this page builds of Bonawitz et al. and what it leaves out.
 */
export function simplifiedProtocol(id: string, extra: string): HTMLElement {
  return h(
    'div',
    { class: 'callout callout-caveat simplified-protocol', id, 'data-label': 'simplified-protocol' },
    h('p', {}, h('strong', {}, 'Simplified protocol — not the complete production protocol. '), 'Shares are handed to their holders directly. In Bonawitz et al. each share travels through the server encrypted and authenticated under a second key pair, so the server can neither read nor alter a share in transit; that layer is not built here. The actively secure version’s consistency round — each user signs the list of survivors it was given, and the signatures are checked — is not implemented either.'),
    h('p', {}, extra),
  );
}
