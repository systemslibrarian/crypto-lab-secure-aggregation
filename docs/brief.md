# NEW DEMO BRIEF — Secure Aggregation

| Field | Value |
|---|---|
| Repo | `crypto-lab-secure-aggregation` |
| Title | Secure Aggregation |
| Subtitle | Pairwise masks · dropout recovery · double masking · thresholds |
| Category | Protocols / privacy-preserving computation |
| Port | 4766 |
| Accent | dark `#c58cf5`, light `#8445bd` |
| Primary sources | Bonawitz et al., ACM CCS 2017; Shamir 1979; Diffie and Hellman 1976; Chaum 1988; Bell et al., ACM CCS 2020; Dwork et al., TCC 2006; Kairouz, Liu and Steinke, ICML 2021; Pasquini, Francati and Ateniese, ACM CCS 2022 |

No brief for this lab existed in the 2026-11-23 brief set; this one was written before the build, from the roadmap line "pairwise masks, dropout recovery".

## 1. Scope

- The honest-but-curious protocol of Bonawitz et al. for one cohort: ECDH P-256 masking keys (WebCrypto), pairwise seeds = SHA-256 of the ECDH shared secret, masks expanded by a SHA-256 counter-mode PRG into 32-bit words, inputs and masks in Z_{2^32}, Δ = +1 if u > v else −1.
- Shamir t-of-n sharing over GF(2^521 − 1) of each user's masking scalar and 32-byte self-mask seed, one share to each other user.
- Unmasking: a survivor reveals, for each other user, a share of its self-mask seed if told the user survived and of its masking scalar if told it dropped, and refuses the other kind afterwards. The server rebuilds dropped users' private keys from their scalars and recomputes their pairwise masks with each survivor.
- Simplified: shares are handed over directly (the protocol encrypts them under a second key pair), and the actively secure version's consistency round is described, not run.

## 2. Security / correctness invariants

- Each pair's two sides derive the same seed; their masks sum to zero; the masked inputs sum to the true total.
- After dropouts, the honest server's result equals the survivors' true total when at least t survive, and the round is refused otherwise.
- With pairwise masks only, claiming a user dropped and then receiving its message reveals its input; with double masking it does not, and every honest survivor refuses the second kind of share.
- Splitting the honest users into a "dropped" and a "survived" group exposes the target exactly when each group plus the colluders reaches t.
- Two rounds over cohorts differing by one user reveal that user's input from the difference, with every check passing.

## 3. Exhibits

1. Masks that cancel — five users, editable inputs, every pair's seed derived on both sides.
2. A user drops out — choose dropouts; naive sum versus recovery; below the threshold, refused.
3. A message that arrives late — single versus double masking.
4. Splitting the survivors — threshold and colluders; a grid of real runs.
5. The sum is what leaks — the negative claim.
6. Challenge — play the server.

## 4. Negative claim

Secure aggregation hides each input inside the sum; it does not hide what the sum itself reveals. A server that aggregates two cohorts differing by one user learns that user's input from the difference, and every check of the protocol passes.

*Amended 2027-01-01 (outside review A1): the claim on the page now reads "…differing by one user, while every other member's input stays the same, learns that user's input exactly from the difference…", and exhibit 05 has a contrast fixture in which Ben's counts change. See docs/review-2027-01-01.md.*

## 5. Non-goals

The consistency round and signatures of the actively secure protocol, authenticated encryption of shares, quantization of real-valued model updates, differential-privacy noise, sparse communication graphs (Bell et al.), and real networks.
