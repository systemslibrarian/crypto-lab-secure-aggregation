# Claims and their evidence — Secure Aggregation

Every claim the page makes, how it is produced, the test that pins it, the source, and how far it can be read.

| Claim | Execution mode | Evidence (test name) | Source | Interpretation limit |
|---|---|---|---|---|
| SHA-256 agrees with node:crypto; the PRG is SHA-256(seed ‖ counter) read as big-endian words; a pair's two masks are opposite | computed | unit `SHA-256 matches node:crypto…`, `the PRG is SHA-256(seed ‖ counter)…` | FIPS 180-4; Bonawitz et al. 2017 | A teaching PRG, not a standardised one |
| Shamir sharing over GF(2^521 − 1): any t shares rebuild the secret at every threshold from 2 to 7; t − 1 do not | computed | unit `Shamir: any t shares reconstruct…` | Shamir 1979 | — |
| ECDH P-256 on WebCrypto agrees on both sides and with node:crypto, also from a private key rebuilt out of shares | computed (WebCrypto) | unit `ECDH P-256: both sides agree…` | Diffie and Hellman 1976 | — |
| Masks cancel: every pair derives one seed from both sides, every masked input re-adds from the pair table, and the masked inputs sum to the true totals | computed | unit `masks that cancel…`; claims `masks that cancel: every mask re-expanded…` | Bonawitz et al. 2017; Chaum 1988 | Seeds are re-checked from the published pair table, not from private keys |
| After one or two dropouts the survivors' shares rebuild each dropped key and the exact total; three dropouts of six, threshold four, are refused | computed | unit `a dropout…`; claims `dropout recovery…` | Bonawitz et al. 2017; Shamir 1979 | Shares are handed over directly, not encrypted |
| A late message: with pairwise masks only the server reads it; with double masking every survivor refuses the second share and the server reads noise | computed | unit `a late message…`; claims `the late message: the rebuilt key is the advertised one…` (node:crypto redoes the ECDH) | Bonawitz et al. 2017 | — |
| Splitting the survivors exposes the target exactly when the smaller half of the honest holders plus the colluders reaches t | computed | unit `splitting the survivors…`; claims `splitting the survivors: every cell of the real-run grid…` | Bonawitz et al. 2017 | Honest-but-curious protocol; the active version's consistency round is not run |
| Challenge: the worked program wins 1, 0, 1, 0; the control never wins; the kit replays eight of the page's rounds to the same answers | computed | unit `the worked program wins exactly as predicted…`, fixtures; Python `test_shared_browser_python_fixtures`, `test_worked_program_wins_exactly_as_predicted`; claims `the worked Python program wins exactly as predicted…` | Bonawitz et al. 2017 | Eight users, threshold 5 |
| Arithmetic is in Z/2³²: masked inputs cancel to the sum mod 2³², which is the ordinary sum inside the fields' bound (5 × 999,999 < 2³²); the overflow fixture (first counts 10⁹ each) cancels mod 2³² while its ordinary total, 5·10⁹, wraps to 705,032,704 | computed | unit `review A3: past the input bound…`; claims `review A3: the arithmetic is mod 2^32…` (BigInt totals written in the test) | Bonawitz et al. 2017 | A bound on inputs, not on model updates in general |
| Dropout and split exhibits are labelled a simplified protocol: direct share handover, no authenticated share transport, no consistency round | displayed | claims `review A2: the dropout and split panels carry a visible simplified-protocol label` | Bonawitz et al. 2017 | — |
| Exact subtraction needs the other members' inputs to repeat: with Ben's counts changed between rounds every check passes and the difference is Ada's counts minus the change | computed | unit `review A1: when Ben’s counts change…`; claims `review A1: the repeated-input assumption is stated…` | Dwork et al. 2006 | Approximate disclosure is described, not measured |
| Negative claim | computed | claims `the negative claim: two honest rounds pass every check and their difference is Ada’s input` | Pasquini et al. 2022; Dwork et al. 2006 | See below |

## Negative claim

> Secure aggregation hides each input inside the sum; it does not hide what the sum itself reveals. A server that aggregates two cohorts differing by one user, while every other member's input stays the same, learns that user's input exactly from the difference, and every check of the protocol passes.

Fixture: exhibit 05. Round 1 aggregates all eight phones; round 2 every phone but Ada's. In each: the cohort is at least the threshold 5 ✓, every input carries a self mask ✓, every user sent its masked input ✓, every self-mask seed is rebuilt from at least 5 shares ✓, no user revealed a masking-key share ✓, and the unmasked totals are the cohort's true totals ✓ — **EVERY CHECK PASSED — AND THE SERVER HAS ADA'S EXACT COUNTS**. The claims suite confirms that round 1 minus round 2 is Ada's input, from the published sums alone.

The claim needs every other member's input to be the same in both rounds (review A1, 2027-01-01). The contrast fixture changes Ben's counts by [2, 0, 1, 0] in round 2: every check still passes, and the difference is [10, 3, 6, 0], Ada's counts minus the change — still information about Ada, but approximate, not exact.

No change to the cryptography could stop this: the protocol promises the sum, and the server chose the cohorts. The usual defences sit outside it — differential-privacy noise added before aggregation, minimum cohort sizes, and limits on how cohorts may differ. A minimum cohort size alone is not enough (both cohorts here clear the threshold) and gives no differential-privacy guarantee.

## Mutations

`scripts/mutate.mjs`: 19 of 19 killed (`mutations/observed.json`). `mutations/check-student-challenge.mjs`: 12 of 12 killed (`docs/evidence/student-challenge-mutations.json`).
