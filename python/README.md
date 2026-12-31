# Secure Aggregation — Python kit

Play the aggregation server against eight users and learn user 0's input, in plain Python.

```bash
python run_game.py starters/server.py --exercise single-mask
python run_game.py solutions/worked.py --exercise two-rounds --trials 64
python -m unittest discover -s tests -v
```

Your program defines `def forge(oracle) -> dict:`. It calls `oracle.run(dropped)`
once per round the exercise allows, with a list of at most three distinct user
ids from 0 to 7 — the users the server says dropped out — and returns
`{"x0": int}`. You win when the answer is user 0's input.

As on the page, your program runs in a separate Python process. It receives an
oracle with the method `run` and nothing else. A round too many, a bad list, a
changed cohort where it is fixed, a malformed answer, an exception or more than
4 seconds ends the whole run.

## Exercises

- `single-mask`: pairwise masks only, one round.
- `double-mask`: double masking (a self mask too), one round.
- `two-rounds`: double masking, two rounds.
- `fixed-cohort`: double masking, two rounds that must name the same dropouts.

## Files

- `labkit/game.py` — the game. The page runs real rounds (ECDH P-256 for every
  pair, Shamir shares, the honest server's unmasking); this kit draws each
  pair's seed directly and shows the server exactly what that unmasking yields.
  The PRG is the page's, byte for byte.
- `fixtures/cases.json` — PRG vectors, and eight rounds the page ran with the
  views each program saw; the tests replay them through the programs here.
- `starters/server.py` — one round, then a guess at the average.
- `solutions/worked.py` — claim user 0 dropped; difference two sums when a
  second round is allowed: success 1, 0, 1, 0.
- `solutions/control.py` — strip only the self mask: never a win.
