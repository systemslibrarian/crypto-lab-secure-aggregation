"""Native mirror of the Secure Aggregation Challenge: play the server, learn user 0's input.

For this classroom game only. The page runs real rounds: ECDH P-256 key
agreement for every pair, Shamir shares of every secret, and the honest
server's unmasking (src/challenge/agg-game.ts). This kit draws each pair's
seed directly and gives the server exactly what that unmasking yields, so the
views have the same shape and the same arithmetic. The PRG is byte for byte
the page's: block j is SHA-256(seed || j as 4 big-endian bytes), read as
big-endian 32-bit words. python/fixtures/cases.json pins the PRG and replays
the page's own rounds through the programs here.
"""

import hashlib
import secrets

R = 2 ** 32
USERS = 8
THRESHOLD = 5
MAX_DROPPED = USERS - THRESHOLD
GAME_BYTES = 2 * USERS

EXERCISES = {
    "single-mask": {"selfMask": False, "rounds": 1, "fixedCohort": False},
    "double-mask": {"selfMask": True, "rounds": 1, "fixedCohort": False},
    "two-rounds": {"selfMask": True, "rounds": 2, "fixedCohort": False},
    "fixed-cohort": {"selfMask": True, "rounds": 2, "fixedCohort": True},
}

# The same refusal texts as the page (src/challenge/agg-game.ts).
RUN_MESSAGE = f"run takes one list of distinct user ids from 0 to {USERS - 1}, at most {MAX_DROPPED} of them: the users the server says dropped."
ROUNDS_MESSAGE = "No rounds left in this game."
COHORT_MESSAGE = "In this exercise every round must name the same dropped users."
RETURN_MESSAGE = f'Return {{"x0": <an integer from 0 to {R - 1}>}}.'
FIRST_MESSAGE = "Run a round first: call oracle.run(dropped)."
CLOSED_MESSAGE = "This game is already closed."


class GameError(Exception):
    """A fail-closed game contract violation."""


def prg(seed, length):
    """Expand a 32-byte seed into `length` words mod 2^32."""
    out = []
    j = 0
    while len(out) < length:
        block = hashlib.sha256(seed + j.to_bytes(4, "big")).digest()
        out.extend(int.from_bytes(block[4 * w:4 * w + 4], "big") for w in range(8))
        j += 1
    return out[:length]


def signed_mask(u, v, seed):
    """The mask u adds for its pair with v: +PRG if u > v, -PRG if u < v (mod 2^32)."""
    word = prg(seed, 1)[0]
    return word if u > v else (-word) % R


def inputs_of(data):
    return [data[2 * u] * 256 + data[2 * u + 1] for u in range(USERS)]


def play_round(inputs, self_mask, dropped, token_bytes=secrets.token_bytes):
    """One round as the server sees it, with `dropped` claimed to have dropped out."""
    users = range(USERS)
    pair = {(u, v): token_bytes(32) for u in users for v in users if u < v}
    seed = lambda u, v: pair[(min(u, v), max(u, v))]
    selfs = {u: token_bytes(32) for u in users}
    masked = {}
    for u in users:
        y = inputs[u] + (prg(selfs[u], 1)[0] if self_mask else 0)
        y += sum(signed_mask(u, v, seed(u, v)) for v in users if v != u)
        masked[u] = y % R
    survivors = [u for u in users if u not in dropped]
    total = sum(masked[u] for u in survivors)
    self_masks = {u: prg(selfs[u], 1)[0] for u in survivors} if self_mask else {}
    total -= sum(self_masks.values())
    pairwise = {u: {v: signed_mask(u, v, seed(u, v)) for v in users if v != u} for u in sorted(dropped)}
    # The survivors' masks against each dropped user do not cancel: the server removes them.
    total -= sum(signed_mask(w, u, seed(w, u)) for u in dropped for w in survivors)
    return {
        "dropped": sorted(dropped),
        "masked": {str(u): y for u, y in masked.items()},
        "pairwiseMasks": {str(u): {str(v): m for v, m in row.items()} for u, row in pairwise.items()},
        "selfMasks": {str(u): m for u, m in self_masks.items()},
        "sum": total % R,
    }


def _is_drop_list(value):
    return (
        type(value) is list
        and len(value) <= MAX_DROPPED
        and all(type(x) is int and 0 <= x < USERS for x in value)
        and len(set(value)) == len(value)
    )


class AggGame:
    """One game with a sticky-failure oracle.

    Your program never receives this object: run_game.py gives it an oracle
    with the method run and nothing else, as the page does.
    """

    def __init__(self, exercise="single-mask", random_bytes=None):
        if exercise not in EXERCISES:
            raise GameError("Unknown construction.")
        data = (random_bytes or secrets.token_bytes)(GAME_BYTES)
        if not isinstance(data, (bytes, bytearray)) or len(data) != GAME_BYTES:
            raise GameError("Random source returned an invalid byte string.")
        self._exercise = exercise
        self._inputs = inputs_of(bytes(data))
        self._claims = []
        self._closed = False
        self._failure = None

    def _fail(self, error):
        if self._failure is None:
            self._failure = error if isinstance(error, GameError) else GameError(str(error))
        raise self._failure

    def _check_open(self):
        if self._failure is not None:
            raise self._failure
        if self._closed:
            raise GameError(CLOSED_MESSAGE)

    def run(self, dropped=None):
        """run(dropped) -> dict: one round with `dropped` claimed to have dropped out."""
        self._check_open()
        ex = EXERCISES[self._exercise]
        try:
            if not _is_drop_list(dropped):
                raise GameError(RUN_MESSAGE)
            if len(self._claims) >= ex["rounds"]:
                raise GameError(ROUNDS_MESSAGE)
            claim = sorted(dropped)
            if ex["fixedCohort"] and self._claims and self._claims[0] != claim:
                raise GameError(COHORT_MESSAGE)
            self._claims.append(claim)
        except GameError as error:
            return self._fail(error)
        view = play_round(self._inputs, ex["selfMask"], claim)
        view.update({"roundsLeft": ex["rounds"] - len(self._claims), "fixedCohort": ex["fixedCohort"], "selfMasked": ex["selfMask"]})
        return view

    def finish(self, answer):
        """Score once: True when the answer is user 0's input."""
        self._check_open()
        if not self._claims:
            self._fail(GameError(FIRST_MESSAGE))
        ok = type(answer) is dict and set(answer) == {"x0"} and type(answer["x0"]) is int and 0 <= answer["x0"] < R
        if not ok:
            self._fail(GameError(RETURN_MESSAGE))
        self._closed = True
        return answer["x0"] == self._inputs[0]
