# Challenge: play the aggregation server

The Challenge tab and the Python kit run the same game. Eight users each hold
a secret 16-bit number. You run the server of a secure-aggregation protocol
in the manner of Bonawitz et al. You may say any users you like dropped out —
up to three — and the honest users respond exactly as the protocol tells
them to. Name user 0's input.

## Game contract

- **One game.** The page draws 16 random bytes with one
  `crypto.getRandomValues` call, the kit with one `secrets.token_bytes` call:
  two bytes, big-endian, for each user's input. Every round then draws fresh
  ECDH P-256 keys, self-mask seeds and Shamir coefficients.
- **Exercises.** `single-mask` (pairwise masks only, one round),
  `double-mask` (a self mask too, one round), `two-rounds` (double masking,
  two rounds) and `fixed-cohort` (double masking, two rounds that must name
  the same dropouts). Threshold 5 throughout.
- **A round.** `oracle.run(dropped)` with a list of at most three distinct
  user ids. Every user masks its input against all seven others. The honest
  server's unmasking runs with the listed users treated as dropped: the
  survivors reveal shares of the dropped users' masking keys and of everyone
  else's self masks. The listed users' messages then arrive late anyway.
- **The view.** `masked` (all eight masked inputs), `pairwiseMasks` (for each
  listed user, the mask it added for each pair, rebuilt from its key),
  `selfMasks` (for each other user, rebuilt), `sum` (of the unlisted users'
  inputs), `dropped`, `roundsLeft`, `fixedCohort` and `selfMasked`. All values
  mod 2^32; dictionaries keyed by user id as a string.
- **Answer.** `{"x0": int}` from 0 to 2^32 − 1. You win when it is user 0's
  input.
- **Fail-closed.** A bad list, a round too many, a changed cohort in
  `fixed-cohort`, an answer before any round, a malformed answer, an exception
  or a time-out (4 seconds per game) stops the batch, and the batch gives no
  success rate.

The page runs real rounds; the kit draws each pair's seed directly and gives
the server exactly what that unmasking yields. `python/fixtures/cases.json`
pins the PRG and replays eight of the page's own rounds through the kit's
programs.

## Predictions derived before implementation

- `single-mask`: claim user 0 dropped. Its masking key is rebuilt, and its
  late message minus every pairwise mask is its input. Success 1.
- `double-mask`: the late message still carries a self mask whose shares the
  survivors refuse to reveal once they revealed the masking key's. Success 0
  (a guess wins one time in 2^32).
- `two-rounds`: one round with user 0 claimed dropped, one without. The sums
  differ by its input, and neither round breaks a rule. Success 1.
- `fixed-cohort`: both rounds cover the same users, so the sums are equal;
  the late-message trick fails as in `double-mask`. Success 0.
- **Worked program** (claim user 0 dropped; difference two rounds when
  allowed, else unmask the late message) reaches 1, 0, 1, 0. **Control**
  (claim nobody dropped, strip user 0's self mask) reaches 0 everywhere.

The unit suite plays both programs through the real rounds; the Python suite
runs them through the separate-process runner.

## Negative controls and interpretation

- A broken rule ends the run and is never counted as a loss.
- A win in `single-mask` is the attack double masking was designed against.
  A win in `two-rounds` is not a flaw in the protocol: it is the lab's
  negative claim (exhibit 05). Every round reveals its sum, as promised, and
  the server chose the cohorts.
- These results concern this protocol, eight users and threshold 5.

## Further reading

- **Masks that cancel, first.** Chaum, “The Dining Cryptographers Problem,” Journal of Cryptology, 1988. [doi:10.1007/BF00206326](https://doi.org/10.1007/BF00206326)
- **Key agreement.** Diffie and Hellman, “New Directions in Cryptography,” IEEE Transactions on Information Theory, 1976. [doi:10.1109/TIT.1976.1055638](https://doi.org/10.1109/TIT.1976.1055638)
- **Secret sharing.** Shamir, “How to Share a Secret,” Communications of the ACM, 1979. [doi:10.1145/359168.359176](https://doi.org/10.1145/359168.359176)
- **Scaling up.** Bell, Bonawitz, Gascón, Lepoint and Raykova, “Secure Single-Server Aggregation with (Poly)Logarithmic Overhead,” ACM CCS 2020. [doi:10.1145/3372297.3417885](https://doi.org/10.1145/3372297.3417885)
- **Differential privacy.** Dwork, McSherry, Nissim and Smith, “Calibrating Noise to Sensitivity in Private Data Analysis,” TCC 2006. [doi:10.1007/11681878_14](https://doi.org/10.1007/11681878_14)
- **Noise inside the sum.** Kairouz, Liu and Steinke, “The Distributed Discrete Gaussian Mechanism for Federated Learning with Secure Aggregation,” ICML 2021. [doi:10.48550/arXiv.2102.06387](https://doi.org/10.48550/arXiv.2102.06387)
- **A server around the protocol.** Pasquini, Francati and Ateniese, “Eluding Secure Aggregation in Federated Learning via Model Inconsistency,” ACM CCS 2022. [doi:10.1145/3548606.3560557](https://doi.org/10.1145/3548606.3560557)
- **The protocol.** Bonawitz et al., “Practical Secure Aggregation for Privacy-Preserving Machine Learning,” ACM CCS 2017. [doi:10.1145/3133956.3133982](https://doi.org/10.1145/3133956.3133982)
