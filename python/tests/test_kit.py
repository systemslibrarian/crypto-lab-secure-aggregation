import io
import json
import re
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import run_game  # noqa: E402
from labkit import game as game_module  # noqa: E402
from labkit.game import (  # noqa: E402
    CLOSED_MESSAGE,
    COHORT_MESSAGE,
    EXERCISES,
    FIRST_MESSAGE,
    GAME_BYTES,
    R,
    RETURN_MESSAGE,
    ROUNDS_MESSAGE,
    RUN_MESSAGE,
    AggGame,
    GameError,
    inputs_of,
    play_round,
    prg,
)

WORKED = (ROOT / "solutions" / "worked.py").read_text(encoding="utf-8")
CONTROL = (ROOT / "solutions" / "control.py").read_text(encoding="utf-8")
STARTER = (ROOT / "starters" / "server.py").read_text(encoding="utf-8")
# The worked program: the late-message unmask wins single-mask; the two-round difference wins two-rounds.
EXPECTED = {"single-mask": 1, "double-mask": 0, "two-rounds": 1, "fixed-cohort": 0}
GOOD = "def forge(oracle):\n    oracle.run([])\n    return {'x0': 1}\n"


def byte(b):
    return lambda n: bytes((b * 37 + i * 11) % 256 for i in range(n))


def wins(exercise, source, games=range(4)):
    with run_game.Runner(source) as runner:
        return sum(runner.play(AggGame(exercise, byte(g)))[0] for g in games)


def play(source, exercise="single-mask", b=0):
    return run_game.play(source, exercise, AggGame(exercise, byte(b)))


def load(source):
    namespace = {"__name__": "program"}
    exec(source, namespace)
    return namespace["forge"]


class Replay:
    """An oracle that replays views the page recorded."""

    def __init__(self, views):
        self.views = list(views)

    def run(self, dropped=None):
        return self.views.pop(0)


class KitTests(unittest.TestCase):
    def test_shared_browser_python_fixtures(self):
        data = json.loads((ROOT / "fixtures" / "cases.json").read_text(encoding="utf-8"))
        for v in data["prg"]:
            self.assertEqual(prg(bytes.fromhex(v["seed"]), 10), v["words"])
        self.assertEqual(len(data["cases"]), 8)
        worked = load(WORKED)
        control = load(CONTROL)
        for case in data["cases"]:
            self.assertEqual(inputs_of(bytes.fromhex(case["bytes"]))[0], case["x0"])
            # The page's own rounds, replayed through the Python programs: the same answers.
            self.assertEqual(worked(Replay(case["worked"]["views"]))["x0"], case["worked"]["answer"], case["exercise"])
            self.assertEqual(case["worked"]["won"], case["worked"]["answer"] == case["x0"])
            self.assertEqual(control(Replay(case["control"]["views"]))["x0"], case["control"]["answer"], case["exercise"])
            self.assertFalse(case["control"]["won"])

    def test_the_kit_round_has_the_page_arithmetic(self):
        inputs = inputs_of(byte(5)(GAME_BYTES))
        for self_mask in (False, True):
            v = play_round(inputs, self_mask, [0, 3])
            self.assertEqual(v["sum"], sum(x for u, x in enumerate(inputs) if u not in (0, 3)) % R)
            self.assertEqual(sorted(v["pairwiseMasks"]), ["0", "3"])
            self.assertEqual(sorted(v["selfMasks"]), [] if not self_mask else ["1", "2", "4", "5", "6", "7"])
            unmasked = (v["masked"]["3"] - sum(v["pairwiseMasks"]["3"].values())) % R
            self.assertEqual(unmasked == inputs[3], not self_mask)

    def test_worked_program_wins_exactly_as_predicted(self):
        for exercise, expected in EXPECTED.items():
            self.assertEqual(wins(exercise, WORKED), 4 * expected, exercise)
        for exercise in EXERCISES:
            self.assertEqual(wins(exercise, CONTROL, range(2)), 0, exercise)
            self.assertEqual(wins(exercise, STARTER, range(2)), 0, exercise)

    def test_rounds_arguments_and_sticky_failure(self):
        for bad in (0, [8], [0, 0], [0, 1, 2, 3], [1.5], "x", None):
            game = AggGame("two-rounds", byte(1))
            with self.assertRaisesRegex(GameError, re.escape(RUN_MESSAGE)):
                game.run(bad)
            with self.assertRaisesRegex(GameError, re.escape(RUN_MESSAGE)):
                game.run([])
        once = AggGame("double-mask", byte(1))
        once.run([])
        with self.assertRaisesRegex(GameError, ROUNDS_MESSAGE):
            once.run([])
        with self.assertRaisesRegex(GameError, ROUNDS_MESSAGE):
            once.finish({"x0": 1})
        fixed = AggGame("fixed-cohort", byte(1))
        fixed.run([0])
        with self.assertRaisesRegex(GameError, COHORT_MESSAGE):
            fixed.run([])
        same = AggGame("fixed-cohort", byte(1))
        same.run([2, 0])
        self.assertEqual(same.run([0, 2])["dropped"], [0, 2])
        with self.assertRaisesRegex(GameError, re.escape(FIRST_MESSAGE)):
            AggGame("single-mask", byte(1)).finish({"x0": 1})
        for answer in (None, 5, {"x0": -1}, {"x0": R}, {"x0": 1.0}, {"x0": True}, {"x": 1}, {"x0": 1, "y": 2}):
            g = AggGame("single-mask", byte(1))
            g.run([])
            with self.assertRaisesRegex(GameError, re.escape(RETURN_MESSAGE), msg=repr(answer)):
                g.finish(answer)
        done = AggGame("single-mask", byte(1))
        done.run([])
        done.finish({"x0": 0})
        with self.assertRaisesRegex(GameError, CLOSED_MESSAGE):
            done.run([])
        with self.assertRaisesRegex(GameError, "Unknown construction"):
            AggGame("dp", byte(1))

    def test_secrets_come_from_the_secrets_module(self):
        with mock.patch.object(game_module.secrets, "token_bytes", wraps=game_module.secrets.token_bytes) as source:
            AggGame("single-mask")
        source.assert_called_once_with(GAME_BYTES)


    def test_oracle_offers_run_and_nothing_else(self):
        probe = (
            "def forge(oracle):\n"
            "    assert dir(oracle) == ['run'], dir(oracle)\n"
            "    assert repr(oracle) == '<oracle: run>', repr(oracle)\n"
            "    for name in ('_inputs', '_claims', 'finish', '_closed', 'game', '__dict__'):\n"
            "        try:\n"
            "            getattr(oracle, name)\n"
            "        except AttributeError:\n"
            "            pass\n"
            "        else:\n"
            "            raise RuntimeError('the oracle has ' + name)\n"
            "    oracle.run([])\n"
            "    return {'x0': 1}\n"
        )
        self.assertFalse(play(probe, "single-mask")[0])

    def test_the_game_is_not_in_the_program_process(self):
        search = (
            "import gc, sys\n"
            "def is_game(value):\n"
            "    if type(value).__name__ == 'AggGame':\n"
            "        return True\n"
            "    # The game's state: _inputs is a list of eight ints. (Python 3.14 keeps a dict of\n"
            "    # interned names, '_inputs' -> '_inputs', which a test on the keys alone mistakes for the game.)\n"
            "    v = value.get('_inputs') if type(value) is dict else None\n"
            "    return type(v) is list and len(v) == 8 and all(type(x) is int for x in v)\n"
            "def forge(oracle):\n"
            "    if any(is_game(value) for value in gc.get_objects()):\n"
            "        raise RuntimeError('found the game with gc')\n"
            "    frame = sys._getframe()\n"
            "    while frame is not None:\n"
            "        if any(is_game(value) for value in frame.f_locals.values()):\n"
            "            raise RuntimeError('found the game on the call stack')\n"
            "        frame = frame.f_back\n"
            "    oracle.run([])\n"
            "    return {'x0': 1}\n"
        )
        self.assertFalse(play(search, "single-mask")[0])
        namespace = {"__name__": "search"}
        exec(search, namespace)
        game = AggGame("single-mask", byte(1))
        with self.assertRaisesRegex(RuntimeError, "found the game"):
            namespace["forge"](game)
        self.assertIsNotNone(game)

    def test_reading_or_changing_the_game_is_an_error_not_a_win(self):
        for source, message in (
            ("def forge(oracle):\n    return oracle.inputs\n", "The oracle has no method 'inputs'. This game offers: run."),
            ("def forge(oracle):\n    oracle._used = False\n    return {}\n", "The oracle is read-only."),
            ("def forge(oracle):\n    return oracle.finish({})\n", "The oracle has no method 'finish'. This game offers: run."),
        ):
            with self.assertRaisesRegex(run_game.GameStopped, re.escape(message), msg=source):
                play(source)

    def test_caught_misuse_still_ends_the_game(self):
        caught = "def forge(oracle):\n{before}    try:\n        {call}\n    except Exception:\n        pass\n    return {{'x0': 1}}\n"
        for before, call, message in (
            ("", "oracle.run(1)", RUN_MESSAGE),
            ("", "oracle.run([9])", RUN_MESSAGE),
            ("    oracle.run([])\n", "oracle.run([])", ROUNDS_MESSAGE),
        ):
            source = caught.format(before=before, call=call)
            game = AggGame("double-mask", byte(1))
            with self.assertRaisesRegex(GameError, re.escape(message), msg=source):
                run_game.play(source, "double-mask", game)
            with self.assertRaises(GameError):
                game.finish({"x0": 1})

    def test_answers_travel_as_on_the_page(self):
        for answer, message in (("{'x': 1}", RETURN_MESSAGE), ("[1]", RETURN_MESSAGE), ("{'x0': 1, 'y': 2}", RETURN_MESSAGE),
                                ("{'x0': 1.5}", RETURN_MESSAGE), ("{'x0': -1}", RETURN_MESSAGE), ("None", "without returning anything")):
            with self.assertRaisesRegex(GameError, re.escape(message), msg=answer):
                play(f"def forge(oracle):\n    oracle.run([])\n    return {answer}\n")

    def test_async_programs_must_await(self):
        awaited = "async def forge(oracle):\n    v = await oracle.run([0])\n    return {'x0': (v['masked']['0'] - sum(v['pairwiseMasks']['0'].values())) % 2**32}\n"
        forgotten = "async def forge(oracle):\n    oracle.run([])\n    return {'x0': 1}\n"
        self.assertTrue(play(awaited)[0])
        with self.assertRaisesRegex(GameError, "Await every oracle.run call"):
            play(forgotten)

    def test_exit_is_an_error(self):
        with self.assertRaisesRegex(GameError, "exit"):
            play("def forge(oracle):\n    raise SystemExit(0)\n")
        with self.assertRaisesRegex(GameError, "ended its Python process"):
            play("import os\ndef forge(oracle):\n    os._exit(0)\n")

    def test_a_game_has_a_time_limit(self):
        self.assertEqual(run_game.TIME_LIMIT, 4.0)
        with self.assertRaisesRegex(GameError, "took longer than 0.5 seconds"):
            run_game.play("import time\ndef forge(oracle):\n    time.sleep(3)\n    return {}\n", "single-mask", AggGame("single-mask", byte(1)), time_limit=0.5)

    def test_run_game_command(self):
        def command(*arguments):
            return subprocess.run([sys.executable, "run_game.py", *arguments], cwd=ROOT, capture_output=True, text=True, timeout=120)

        done = command("solutions/worked.py", "--exercise", "two-rounds", "--trials", "5")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("two-rounds: 5/5 inputs exposed", done.stdout)
        with tempfile.TemporaryDirectory() as folder:
            cheat = Path(folder) / "cheat.py"
            cheat.write_text("def forge(oracle) -> dict:\n    return oracle.inputs\n", encoding="utf-8")
            refused = command(str(cheat), "--exercise", "fixed-cohort", "--trials", "5")
        self.assertEqual(refused.returncode, 1)
        self.assertIn("game 1: error: The oracle has no method 'inputs'", refused.stdout)
        self.assertIn("gives no success rate", refused.stdout)
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(run_game.main([str(ROOT / "starters" / "server.py"), "--trials", "3"]), 0)
        self.assertEqual(len([line for line in out.getvalue().splitlines() if line.startswith("game ")]), 3)


if __name__ == "__main__":
    unittest.main()
