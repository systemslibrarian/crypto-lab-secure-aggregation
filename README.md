# Secure Aggregation

**Pairwise masks · dropout recovery · double masking · thresholds**

Browser-based secure aggregation — pairwise masks, Shamir dropout recovery and double masking side by side, with real ECDH P-256 key agreement, a server that calls a slow user dropped or splits the survivors to unmask one input, and two honest rounds that pass every check and still give away one user's data

## What It Is

Federated learning trains a shared model on data that never leaves people's phones: each phone sends only an update. But an update can still say a lot about what was typed or spoken. Secure aggregation, as designed by Bonawitz et al. (2017), lets the server learn the sum of many users' updates and nothing else about any one of them — even when some users drop out halfway.

Every two users agree on a mask by Diffie–Hellman key agreement; one adds it, the other subtracts it, so the masks vanish from the sum (the idea of Chaum's dining cryptographers). Each user Shamir-shares its masking key, so the survivors can rebuild the masks of users who drop. A second, self mask — double masking — stops a server that calls a slow user dropped from reading its message.

This lab runs that protocol in the page. Key agreement is real ECDH P-256 on WebCrypto, every secret is really Shamir-shared over GF(2^521 − 1) and reconstructed, and masks come from a SHA-256 counter-mode generator in Z_{2^32}. What is simulated: the phones, the network and the server. **Not production software — a teaching demo.**

## Exhibits

1. **Masks that cancel** — five phones' emoji counts; every pair derives one seed from both sides; five messages that each look random sum to the exact totals. Edit the counts. The arithmetic is in Z/2³², and the page says so: cancellation guarantees the sum mod 2³², which equals the ordinary sum only while the total stays below 2³² — true for the fields' bound (five users, counts up to 999,999); an overflow fixture breaks the bound and shows the total wrapping.
2. **A user drops out** — pick who drops after masking; the naive sum is garbage; the survivors' shares rebuild the dropped keys and the exact total; below the threshold the round is refused. Labelled a simplified protocol: shares are handed over directly, not encrypted and authenticated, and the active version's consistency round is not run.
3. **A message that arrives late** — the server says a user dropped, collects its key, then receives its message: with pairwise masks only, the input is read; with double masking, every survivor refuses the second share.
4. **Splitting the survivors** — the server tells some users the target dropped and the rest that it survived; choose the threshold and the colluders, and run the attack in every combination. Carries the same simplified-protocol label: this is the attack the consistency round exists to stop.
5. **The sum is what leaks** — the negative claim: two honest rounds, every check passes, and their difference is one user's counts — provided every other user's counts are the same in both rounds, an assumption the page states. A contrast fixture changes Ben's counts between the rounds: every check still passes, and the difference is Ada's counts minus Ben's change — approximate disclosure, not exact recovery.
6. **Challenge** — `def forge(oracle) -> dict:` in Python: play the server and learn user 0's input.

## When to Use It

- To see why pairwise masks cancel, and why they need key agreement.
- To see how secret sharing lets a protocol survive dropouts — and what that recovery costs.
- To see what double masking and the threshold each protect against.
- **Do NOT** read secure aggregation as protecting what the sums reveal: exhibit 05.

## Live Demo

https://systemslibrarian.github.io/crypto-lab-secure-aggregation/

## What Can Go Wrong

With pairwise masks only, a server that falsely reports a dropout reads the "dropped" user's late message. With a threshold low enough for two groups of honest users plus colluders to each reach it, a server that tells different users different stories rebuilds both of a user's secrets. And whatever the protocol, a server that chooses its cohorts can learn a single user's input from two sums, exactly when the others' inputs repeat and approximately when they do not. A minimum cohort size alone does not stop this, and it is not differential privacy. Masked sums are sums mod 2³²: inputs must be bounded so that the total cannot wrap.

## Real-World Usage

- Bonawitz et al.'s protocol was designed for federated learning on mobile devices; later work (Bell et al., 2020) cut its cost from linear to logarithmic in the number of users.
- Deployed federated learning pairs secure aggregation with differential-privacy noise, as in Kairouz, Liu and Steinke (2021), precisely because the sum itself can leak.

## How to Run Locally

```bash
npm ci
npm run dev          # http://localhost:5173/crypto-lab-secure-aggregation/
npm test             # unit tests (Vitest)
npm run test:e2e:all # accessibility gate + claims suite (Playwright, builds first)
npm run test:python  # native Python kit and shared fixtures
npm run test:mutations
npm run test:student-mutations
```

## Build & Verify

- **Unit tests (Vitest): 25 tests in 5 files** — SHA-256 against node:crypto; the PRG block by block and the opposite masks of a pair; Shamir reconstruction at every threshold from 2 to 7; ECDH P-256 agreeing on both sides, with node:crypto, and from a key rebuilt out of its shares; masks that cancel; dropouts recovered and refused below the threshold; the late message with single and double masking; the split attack at every threshold and number of colluders; the negative claim and its changed-input contrast; the overflow fixture and the input bound; the Challenge game, its fail-closed paths and its shared fixtures; the reading list.
- **Native Python kit: 14 tests** — the same game, the PRG against the page's vectors, eight of the page's real rounds replayed through the kit's programs, the worked program and control, an oracle that offers `run` and nothing else in a separate process, caught misuse, answers sent as on the page, async programs, the 4-second limit and the `run_game.py` command. Passes on Python 3.14.
- **Claims suite (Playwright): 23 tests** — eight displayed-claim tests that re-derive the page from the evidence each exhibit publishes (every mask re-expanded with a PRG written in the test and every masked input re-added mod 2^32, every public key checked on P-256, the dropout totals, the late user's rebuilt key checked against its advertised public key and its masks recomputed with node:crypto ECDH, the split grid against the share-counting rule, the negative-claim fixture, and the three review checks of 2027-01-01: the changed-input contrast re-derived from the published inputs, the simplified-protocol labels, and the overflow fixture's ordinary totals computed in BigInt), the reading section, and the Challenge's identity, exact runs, fail-closed paths, lifecycle, sharing and accessibility states.
- **Maintenance controls: 12 tests** on the workflow, pinning and provenance, run before every build.
- **Mutation ledgers: 31 of 31 killed** — 19 in `scripts/mutate.mjs` (masks that do not cancel, a stuck PRG counter, a skipped pair, wrong Lagrange signs, a round below the threshold, both kinds of share revealed, no self mask, dropped masks removed with the wrong sign, a truncated ECDH secret, colluders giving one kind, a second round that includes the target, a wrong total shown, both §4.1d bites, an accessibility bite, and four from the review: wrapped totals never reported, the contrast fixture not changing Ben's counts, the negative claim losing its condition, and the simplified-protocol label hidden) and 12 in `mutations/check-student-challenge.mjs` (inverted scorer, an extra round, the self mask off, the cohort never fixed, late messages withheld, self masks shown for dropouts, too many and duplicate dropouts, sticky failure, any answer, an answer before a round, the random source). Evidence in `mutations/observed.json` and `docs/evidence/student-challenge-mutations.json`.
- **Accessibility gate: 4 full-drive tests** — axe-core WCAG 2.1 A/AA, arithmetic and non-text contrast, reflow at 380px, scroll-region and focus oracles over every driven state in dark and light.

## Claim-to-evidence table

The full table is in [claims.md](claims.md).

## Negative claim

> Secure aggregation hides each input inside the sum; it does not hide what the sum itself reveals. A server that aggregates two cohorts differing by one user, while every other member's input stays the same, learns that user's input exactly from the difference, and every check of the protocol passes.

Evidence fixture (exhibit 05): round 1 aggregates all eight phones and round 2 every phone but Ada's, each with double masking and threshold 5; in both, every self mask is rebuilt from at least 5 shares, no user reveals a masking-key share, and the server learns exactly the cohort's totals — **EVERY CHECK PASSED — AND THE SERVER HAS ADA'S EXACT COUNTS**. The contrast fixture (Ben's counts change) passes every check too, and its difference is not Ada's counts.

The review of 2027-01-01 and what changed: [docs/review-2027-01-01.md](docs/review-2027-01-01.md).

## Notes on the brief

The brief is in [docs/brief.md](docs/brief.md). The DOI checks are in [docs/doi-verification.json](docs/doi-verification.json).

## Performance

Everything runs on the main thread. A round of eight users is 8 key generations, 28 key agreements and 112 Shamir shares — a few tens of milliseconds. The split-attack grid runs 15 rounds and takes a second or two.

## Non-goals

The consistency round and signatures of the actively secure protocol, authenticated encryption of the shares, quantization of real-valued model updates, differential-privacy noise, sparse communication graphs, and real networks.

## Further Reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **The protocol.** Keith Bonawitz, Vladimir Ivanov, Ben Kreuter, Antonio Marcedone, H. Brendan McMahan, Sarvar Patel, Daniel Ramage, Aaron Segal and Karn Seth, “Practical Secure Aggregation for Privacy-Preserving Machine Learning,” ACM CCS 2017, pp. 1175–1191. [doi:10.1145/3133956.3133982](https://doi.org/10.1145/3133956.3133982). Masks that cancel: Pairwise masks from key agreement: each pair of users agrees on a seed, one adds the expanded mask and the other subtracts it, so every message the server sees is masked and their sum is exact. A user drops out: Each user Shamir-shares its masking key among the others, so that survivors can rebuild the masks of users who drop; the paper proves security even if an arbitrarily chosen subset of users drop out at any time. A message that arrives late: Double masking: a second, self mask, also secret-shared, and the rule that an honest user reveals for each other user either its share of the masking key or its share of the self mask, never both. It defends against a server that calls a slow user dropped. Splitting the survivors: Security is proved in the honest-but-curious and active settings, with the threshold chosen against how many users may collude with the server. The actively secure version adds a consistency round in which users sign the list of survivors they were sent. Challenge: The protocol the game runs: real key agreement, real shares and the honest server’s unmasking, with the server choosing which users it says dropped.
- **Secret sharing.** Adi Shamir, “How to Share a Secret,” Communications of the ACM 22(11), 1979, pp. 612–613. [doi:10.1145/359168.359176](https://doi.org/10.1145/359168.359176). A user drops out: Sharing with a threshold: a secret is the constant term of a random polynomial of degree t − 1, and each share is one of its values. Any t shares fix it; fewer reveal nothing. Splitting the survivors: Fewer than t shares say nothing about a secret — which is why the server needs t shares of each kind, and why the threshold decides whether splitting the survivors works.
- **Key agreement.** Whitfield Diffie and Martin E. Hellman, “New Directions in Cryptography,” IEEE Transactions on Information Theory 22(6), 1976, pp. 644–654. [doi:10.1109/TIT.1976.1055638](https://doi.org/10.1109/TIT.1976.1055638). Masks that cancel: The key agreement behind each pair’s seed: two users who have never met agree on a secret over an open channel. Here it runs on the P-256 curve.
- **Masks that cancel, first.** David Chaum, “The Dining Cryptographers Problem: Unconditional Sender and Recipient Untraceability,” Journal of Cryptology 1(1), 1988, pp. 65–75. [doi:10.1007/BF00206326](https://doi.org/10.1007/BF00206326). Masks that cancel: The dining cryptographers: keys shared in pairs that cancel when every participant’s output is combined — the idea secure aggregation scales up to thousands of phones.
- **Scaling up.** James Bell, Kallista Bonawitz, Adrià Gascón, Tancrède Lepoint and Mariana Raykova, “Secure Single-Server Aggregation with (Poly)Logarithmic Overhead,” ACM CCS 2020, pp. 1253–1269. [doi:10.1145/3372297.3417885](https://doi.org/10.1145/3372297.3417885). A user drops out: Replaces the complete graph of pairs, whose cost for each user grows with the number of users, by a sparse graph of logarithmic degree, keeping security against a server that controls a fraction of the clients and correctness with a fraction of them dropping out.
- **Differential privacy.** Cynthia Dwork, Frank McSherry, Kobbi Nissim and Adam Smith, “Calibrating Noise to Sensitivity in Private Data Analysis,” TCC 2006, LNCS 3876, pp. 265–284. [doi:10.1007/11681878_14](https://doi.org/10.1007/11681878_14). The sum is what leaks: Noise calibrated to how much one person can change a result — here, a whole user’s input — is the standard way to make a difference of two sums say little about anyone.
- **Noise inside the sum.** Peter Kairouz, Ziyu Liu and Thomas Steinke, “The Distributed Discrete Gaussian Mechanism for Federated Learning with Secure Aggregation,” ICML 2021, PMLR 139, pp. 5201–5212. [doi:10.48550/arXiv.2102.06387](https://doi.org/10.48550/arXiv.2102.06387). The sum is what leaks: Combines secure aggregation with discrete Gaussian noise that the users add themselves, so that the sum the server unmasks is already differentially private.
- **A server around the protocol.** Dario Pasquini, Danilo Francati and Giuseppe Ateniese, “Eluding Secure Aggregation in Federated Learning via Model Inconsistency,” ACM CCS 2022, pp. 2429–2443. [doi:10.1145/3548606.3560557](https://doi.org/10.1145/3548606.3560557). The sum is what leaks: Shows a malicious server learning about individual users’ training data whatever secure-aggregation protocol is used, by exploiting the federated learning around it — this exhibit’s lesson: the protocol guards the sum, not what the server does with sums. Challenge: The kind of freedom the two-round exercise uses: secure aggregation cannot stop a server that chooses what it aggregates.

<!-- END GENERATED FURTHER READING -->

## Related Demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [DC-net](https://systemslibrarian.github.io/crypto-lab-dc-net/)
- [Shamir Gate](https://systemslibrarian.github.io/crypto-lab-shamir-gate/)
- [Verifiable Ballot](https://systemslibrarian.github.io/crypto-lab-verifiable-ballot/)
- [PSI Gate](https://systemslibrarian.github.io/crypto-lab-psi-gate/)

<!-- END GENERATED RELATED DEMOS -->

## Challenge and Python kit

The final tab uses the shared Challenge component and self-hosted Pyodide. You are the server; your Python `forge(oracle)` calls `oracle.run(dropped)` once per round the exercise allows and returns `{"x0": int}`. You win when it is user 0's input.

- **Pairwise masks only, one round:** claim user 0 dropped and unmask its late message — success 1.
- **Double masking, one round:** the self mask stays hidden — success 0.
- **Double masking, two rounds:** the difference of two sums — success 1.
- **Double masking, two rounds over one cohort:** success 0.

Download `secure-aggregation-python-kit.zip` from the panel for `oracle.py`, `run_game.py`, the starter, worked solutions, shared fixtures and native tests. The contract and derivations are in [docs/attack-challenge.md](docs/attack-challenge.md).

---

*One of the browser demos in the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
