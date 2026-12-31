import { mountStudentWorkspace, type StudentExercise } from 'crypto-lab-hidden-bit/experiments';
import 'crypto-lab-hidden-bit/experiments/style.css';
import { createAggGame, EXERCISES, type AggAnswer, type ExerciseId } from './challenge/agg-game';
import { withReading } from './reading';

export const PYTHON_WORKED = `R = 2 ** 32


def forge(oracle) -> dict:
    # Say user 0 dropped out. The survivors hand over shares of its masking key,
    # so the server rebuilds every pairwise mask in user 0's message, which
    # arrives late anyway.
    v = oracle.run([0])
    if v["roundsLeft"] > 0 and not v["fixedCohort"]:
        # A second round with user 0 included: the two sums differ by its input.
        w = oracle.run([])
        return {"x0": (w["sum"] - v["sum"]) % R}
    # One round only: strip the rebuilt pairwise masks from the late message.
    x = v["masked"]["0"] - sum(v["pairwiseMasks"]["0"].values())
    return {"x0": x % R}
`;

export const PYTHON_CONTROL = `R = 2 ** 32


def forge(oracle) -> dict:
    # Control: claim nobody dropped. The server rebuilds user 0's self mask,
    # but none of its pairwise masks, which still hide the input.
    v = oracle.run([])
    return {"x0": (v["masked"]["0"] - v["selfMasks"].get("0", 0)) % R}
`;

export const PYTHON_STARTER = `R = 2 ** 32


def forge(oracle) -> dict:
    # One round in which the server says nobody dropped out.
    v = oracle.run([])
    # v["masked"][u]: user u's masked input (mod 2^32), for all eight users.
    # v["pairwiseMasks"][u][w]: the mask u added for its pair with w — only for
    #   users you claimed dropped, rebuilt from the survivors' shares.
    # v["selfMasks"][u]: u's self mask, rebuilt — only for users you did not claim dropped.
    # v["sum"]: the sum of the inputs of the users you did not claim dropped.
    # v["roundsLeft"], v["fixedCohort"], v["selfMasked"]: the exercise's rules.
    # TODO: name user 0's input. This guesses the average.
    return {"x0": v["sum"] // 8}
`;

const JS_WORKED = `async function forge(oracle) {
  const R = 2 ** 32, m = (x) => ((x % R) + R) % R;
  const v = await oracle.run([0]);
  if (v.roundsLeft > 0 && !v.fixedCohort) {
    const w = await oracle.run([]);
    return { x0: m(w.sum - v.sum) };
  }
  return { x0: m(v.masked['0'] - Object.values(v.pairwiseMasks['0']).reduce((a, b) => a + b, 0)) };
}`;
const JS_CONTROL = `async function forge(oracle) {
  const R = 2 ** 32;
  const v = await oracle.run([]);
  return { x0: (((v.masked['0'] - (v.selfMasks['0'] ?? 0)) % R) + R) % R };
}`;
const starter = `async function forge(oracle) {
  const v = await oracle.run([]);
  return { x0: Math.floor(v.sum / 8) };
}`;

const apiHint = 'async function forge(oracle) returns { x0 }, an integer from 0 to 2^32 − 1. await oracle.run(dropped) runs one round with the listed users claimed to have dropped out.';
const pythonApiHint = 'def forge(oracle) -> dict: return {"x0": int}, user 0\'s input. Call oracle.run(dropped) once per round allowed, with a list of at most 3 distinct user ids from 0 to 7. It returns {"masked", "pairwiseMasks", "selfMasks", "sum", "dropped", "roundsLeft", "fixedCohort", "selfMasked"}; the dictionaries are keyed by user id as a string.';

const QUICK_REFERENCE: readonly [string, string][] = [
  ['Follow the starter', 'Your function is <code>def forge(oracle) -&gt; dict</code>. It returns <code>{"x0": ...}</code>: your answer for user 0\'s input, an integer mod 2<sup>32</sup>.'],
  ['Synchronous functions', 'Call the oracle without <code>await</code>: <code>v = oracle.run([0])</code>. A program that starts with <code>async def</code> must write <code>await oracle.run([0])</code>.'],
  ['Return shapes', 'The view is a dict. Its dictionaries are keyed by user id as a string: <code>v["masked"]["0"]</code>. Every value is an integer mod 2<sup>32</sup>; reduce with <code>% (2 ** 32)</code>.'],
  ['Bytes:', ''],
  ['Helpers:', ''],
  ['Compare bytes', ''],
];

function adaptQuickReference(panel: HTMLElement): void {
  const helpers = panel.querySelector<HTMLElement>('#student-python-helpers-help');
  if (helpers) {
    helpers.textContent = 'This game deals in integers mod 2^32, not bytes. The byte helpers the shared workspace offers are not needed here.';
    helpers.dataset.labReference = 'secure-aggregation';
  }
  for (const item of panel.querySelectorAll<HTMLLIElement>('#student-python-reference li')) {
    const text = item.textContent ?? '';
    const match = QUICK_REFERENCE.find(([start]) => text.startsWith(start));
    if (!match) continue;
    if (match[1]) {
      item.innerHTML = match[1];
      item.dataset.labReference = 'secure-aggregation';
    } else item.remove();
  }
}

const EXPLAIN: Readonly<Record<ExerciseId, { best: string; why: string; control: string }>> = {
  'single-mask': { best: '100%', why: 'Pairwise masks only. Claim user 0 dropped: the survivors rebuild its masking key for the server, and when its message arrives late, every mask in it can be removed.', control: 'Success 0%: with nobody claimed dropped, no pairwise mask is ever rebuilt.' },
  'double-mask': { best: '0%', why: 'Double masking. The survivors told user 0 dropped reveal shares of its masking key and refuse shares of its self mask, so the late message still carries PRG(b_0). One round shows the server nothing more.', control: 'Success 0%.' },
  'two-rounds': { best: '100%', why: 'Double masking holds within each round, but each round hands the server a sum. One sum with user 0 and one without differ by exactly its input — and every check in both rounds passes.', control: 'Success 0%.' },
  'fixed-cohort': { best: '0%', why: 'Two rounds, but both must name the same dropped users, so both sums cover the same people. Their difference is zero; the late-message trick fails as in double-mask.', control: 'Success 0%.' },
};

function exercise(id: ExerciseId): StudentExercise<AggAnswer> {
  const ex = EXERCISES[id];
  const e = EXPLAIN[id];
  return {
    id,
    label: ex.label,
    description: `Eight users each hold a secret 16-bit number. You run the aggregation server: ${ex.rounds === 1 ? 'one round' : 'two rounds'} of secure aggregation with ${ex.selfMask ? 'double masking' : 'pairwise masks only'}${ex.fixedCohort ? ', both naming the same dropouts' : ''}, threshold 5. Name user 0's input.`,
    inputHint: 'oracle.run(dropped) returns every masked input, the masks rebuilt for the users you claimed dropped, the self masks rebuilt for the rest, and the sum.',
    apiHint,
    metric: {
      kind: 'forgery',
      explanation: `Success rate = games in which your answer is user 0's input ÷ games. Each game draws new inputs and new keys. The 95% interval is the Wilson interval. The best possible success here is ${e.best}.`,
    },
    card: withReading('challenge', {
      construction: ex.label,
      game: `Each round is real: fresh ECDH P-256 keys for every pair, Shamir shares of every secret, and the honest server's unmasking. You may claim up to three users dropped out; the survivors then hand over the shares the protocol says they should.`,
      budget: `${ex.rounds} call${ex.rounds === 1 ? '' : 's'} of oracle.run in each game.`,
      predict: 'Before you run: in which exercises can the server learn user 0\'s input, and does any of them break a rule of the protocol?',
    }),
    starter,
    python: { starter: PYTHON_STARTER, apiHint: pythonApiHint },
    worked: {
      source: JS_WORKED,
      pythonSource: PYTHON_WORKED,
      title: 'Claim a dropout; difference two sums if you can',
      prediction: `Success ${e.best}.`,
      explanation: e.why,
      extension: {
        source: JS_CONTROL,
        pythonSource: PYTHON_CONTROL,
        title: 'Control: strip only the self mask',
        prediction: e.control,
        explanation: 'The control shows that the pairwise masks alone hide an input: without a claimed dropout, the server never learns them.',
      },
    },
    createGame: () => createAggGame(id),
  };
}

export const aggExercises: readonly StudentExercise<AggAnswer>[] = (Object.keys(EXERCISES) as ExerciseId[]).map(exercise);

export function mountAggChallenge(panel: HTMLElement): void {
  mountStudentWorkspace(panel, {
    exercises: aggExercises,
    kind: 'Forge',
    level: 'Intermediate',
    goal: 'Play the aggregation server: write a Python program that learns one user\'s input from rounds of secure aggregation — and find out which protections stop you and which only seem to.',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    intro: 'Secure aggregation lets a server learn the sum of many users\' inputs and nothing else. You are that server. You follow the protocol\'s steps, but you choose who you say dropped out, and in two exercises you run a second round.',
    rules: 'Your program may call oracle.run(dropped) as many times as the exercise allows, with a list of at most three distinct user ids from 0 to 7, and must return {"x0": int}. You win when it is user 0\'s input. Too many rounds, a bad list, a changed cohort where it is fixed, a malformed answer, an error or a timeout stops the whole batch.',
    runtimeHint: 'Each game runs your program again from the start, with new inputs and new keys. Python runs in a separate worker. A game that takes longer than 4 seconds stops the worker; the next Run starts a new one.',
    traceHint: 'The record shows, for each game, the users you claimed dropped in each round and the sum the round gave you.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Before running, predict for each exercise whether the server can learn user 0\'s input.',
        'Run the starter, the worked program and the control on each exercise. Do the results match your predictions?',
        'Explain why the self mask defeats the late-message trick but not the two-round difference.',
        'Exhibit 05 shows the same difference. Say what a deployment would need — outside the cryptography — to stop it.',
      ],
      handIn: 'Hand in your Python program, your predictions, the measured success rates, and one paragraph on what secure aggregation hides and what it cannot.',
      link: { href: 'https://github.com/systemslibrarian/crypto-lab-secure-aggregation/blob/main/docs/attack-challenge.md', label: 'Instructor and student worksheet' },
    },
    defaultTrials: 16,
    maxTrials: 1000,
    pythonKit: { href: 'secure-aggregation-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'secure-aggregation-server-experiment.json',
    onMount: adaptQuickReference,
  });
}
