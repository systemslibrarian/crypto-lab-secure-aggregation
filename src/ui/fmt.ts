import { EMOJI, NAMES } from '../agg/scenarios';
import type { Vec } from '../agg/field';
import { h } from './dom';

/** A 32-bit word as 8 hex digits. */
export const w8 = (x: number): string => x.toString(16).padStart(8, '0');
export const vecHex = (v: Vec): string => v.map(w8).join(' ');
export const vecDec = (v: Vec): string => v.join(', ');
export const who = (u: number): string => `${NAMES[u]} (${u})`;

/** Column headers for a four-emoji count vector. */
export const emojiHead = (): HTMLElement[] => EMOJI.map((e) => h('th', { scope: 'col', class: 'num' }, e));
