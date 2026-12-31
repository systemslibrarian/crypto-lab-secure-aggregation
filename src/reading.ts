import {
  readingEntries,
  withReadingNotes,
  type ReadingData,
  type ReadingPaper,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';
import readingList from './reading.json';

/** One record of src/reading.json, the page's Further reading list. That list is written into
 * index.html and README.md by scripts/reading-sync.mjs (npm run reading:write). */
export interface ReadingRecord {
  readonly label: string;
  readonly citation: string;
  readonly doi: string | null;
  readonly catalogId: string | null;
  readonly checkedUtc: string;
  readonly officialSource?: string;
  readonly linkLabel?: string;
  readonly noDoiReason?: string;
  readonly note: string;
}

export const READING_LIST: readonly ReadingRecord[] = readingList;

/** The Scope & sources panel and the Challenge card also point at papers from inside their own
 * panels. They name each paper by its DOI (or official source) in the Further reading list, with
 * the short name the card's links show. */

const BONAWITZ = '10.1145/3133956.3133982';
const SHAMIR = '10.1145/359168.359176';
const DH = '10.1109/TIT.1976.1055638';
const CHAUM = '10.1007/BF00206326';
const BELL = '10.1145/3372297.3417885';
const DWORK = '10.1007/11681878_14';
const KAIROUZ = '10.48550/arXiv.2102.06387';
const PASQUINI = '10.1145/3548606.3560557';
const SHORT_NAMES: Readonly<Record<string, string>> = {
  [BONAWITZ]: 'Bonawitz et al. (ACM CCS 2017)',
  [SHAMIR]: 'Shamir (CACM 1979)',
  [DH]: 'Diffie and Hellman (1976)',
  [CHAUM]: 'Chaum (J. Cryptology 1988)',
  [BELL]: 'Bell et al. (ACM CCS 2020)',
  [DWORK]: 'Dwork, McSherry, Nissim and Smith (TCC 2006)',
  [KAIROUZ]: 'Kairouz, Liu and Steinke (ICML 2021)',
  [PASQUINI]: 'Pasquini, Francati and Ateniese (ACM CCS 2022)',
};

const keyOf = (record: ReadingRecord): string => record.doi ?? record.officialSource ?? '';

function paperFromList(key: string): ReadingPaper {
  const record = READING_LIST.find((entry) => keyOf(entry) === key);
  const short = SHORT_NAMES[key];
  if (!record || !short) throw new Error(`An exhibit cites ${key}, which is not in src/reading.json.`);
  return {
    ...(record.doi ? { doi: record.doi } : { url: record.officialSource }),
    cite: record.citation.replace(/\.$/, ''),
    short,
    library: record.catalogId ?? key,
    checkedUtc: record.checkedUtc,
  };
}

/** Exhibit id (an element id on the page) to the Further reading entries its panel cites, with the
 * panel's own sentence. The same sentences, each after its exhibit label, make up those entries'
 * notes in src/reading.json. */
export const EXHIBIT_NOTES = {
  'panel-masks': [
    { paper: BONAWITZ, why: 'Pairwise masks from key agreement: each pair of users agrees on a seed, one adds the expanded mask and the other subtracts it, so every message the server sees is masked and their sum is exact.' },
    { paper: DH, why: 'The key agreement behind each pair’s seed: two users who have never met agree on a secret over an open channel. Here it runs on the P-256 curve.' },
    { paper: CHAUM, why: 'The dining cryptographers: keys shared in pairs that cancel when every participant’s output is combined — the idea secure aggregation scales up to thousands of phones.' },
  ],
  'panel-dropout': [
    { paper: BONAWITZ, why: 'Each user Shamir-shares its masking key among the others, so that survivors can rebuild the masks of users who drop; the paper proves security even if an arbitrarily chosen subset of users drop out at any time.' },
    { paper: SHAMIR, why: 'Sharing with a threshold: a secret is the constant term of a random polynomial of degree t − 1, and each share is one of its values. Any t shares fix it; fewer reveal nothing.' },
    { paper: BELL, why: 'Replaces the complete graph of pairs, whose cost for each user grows with the number of users, by a sparse graph of logarithmic degree, keeping security against a server that controls a fraction of the clients and correctness with a fraction of them dropping out.' },
  ],
  'panel-late': [
    { paper: BONAWITZ, why: 'Double masking: a second, self mask, also secret-shared, and the rule that an honest user reveals for each other user either its share of the masking key or its share of the self mask, never both. It defends against a server that calls a slow user dropped.' },
  ],
  'panel-split': [
    { paper: BONAWITZ, why: 'Security is proved in the honest-but-curious and active settings, with the threshold chosen against how many users may collude with the server. The actively secure version adds a consistency round in which users sign the list of survivors they were sent.' },
    { paper: SHAMIR, why: 'Fewer than t shares say nothing about a secret — which is why the server needs t shares of each kind, and why the threshold decides whether splitting the survivors works.' },
  ],
  'panel-rounds': [
    { paper: PASQUINI, why: 'Shows a malicious server learning about individual users’ training data whatever secure-aggregation protocol is used, by exploiting the federated learning around it — this exhibit’s lesson: the protocol guards the sum, not what the server does with sums.' },
    { paper: DWORK, why: 'Noise calibrated to how much one person can change a result — here, a whole user’s input — is the standard way to make a difference of two sums say little about anyone.' },
    { paper: KAIROUZ, why: 'Combines secure aggregation with discrete Gaussian noise that the users add themselves, so that the sum the server unmasks is already differentially private.' },
  ],
  challenge: [
    { paper: BONAWITZ, why: 'The protocol the game runs: real key agreement, real shares and the honest server’s unmasking, with the server choosing which users it says dropped.' },
    { paper: PASQUINI, why: 'The kind of freedom the two-round exercise uses: secure aggregation cannot stop a server that chooses what it aggregates.' },
  ],
} as const;

/** The exhibit names that head each note in the Further reading list. */
export const EXHIBIT_LABELS: Readonly<Record<keyof typeof EXHIBIT_NOTES, string>> = {
  'panel-masks': 'Masks that cancel',
  'panel-dropout': 'A user drops out',
  'panel-late': 'A message that arrives late',
  'panel-split': 'Splitting the survivors',
  'panel-rounds': 'The sum is what leaks',
  challenge: 'Challenge',
};

const EXHIBIT_READING: ReadingData = {
  papers: Object.fromEntries(Object.keys(SHORT_NAMES).map((key) => [key, paperFromList(key)])),
  exhibits: EXHIBIT_NOTES,
  labels: EXHIBIT_LABELS,
};

export function withReading(id: keyof typeof EXHIBIT_NOTES, card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(EXHIBIT_READING, id, card);
}

/** The papers the exhibits cite, each with its exhibit notes. */
export function readingSources() {
  return readingEntries(EXHIBIT_READING);
}
