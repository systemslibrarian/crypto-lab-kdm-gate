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
from labkit.aes import encrypt_block, expand_key, gcm_open, gcm_seal  # noqa: E402
from labkit.game import (  # noqa: E402
    BUDGET_MESSAGE,
    CLOSED_MESSAGE,
    ENCRYPT_MESSAGE,
    EXERCISES,
    GAME_BYTES,
    KDM_MESSAGE,
    RETURN_MESSAGE,
    GameError,
    KdmGame,
    Tape,
    encrypt,
)

WORKED = (ROOT / "solutions" / "worked.py").read_text(encoding="utf-8")
CONTROL = (ROOT / "solutions" / "control.py").read_text(encoding="utf-8")
STARTER = (ROOT / "starters" / "recover.py").read_text(encoding="utf-8")
# Derived from the definitions before implementation (docs/attack-challenge.md).
EXPECTED = {"envelope": 1, "gcm": 0, "xorpad": 1}


def byte(b):
    return lambda n: bytes((b * 37 + i * 11 + 3) % 256 for i in range(n))


def wins(exercise, source, games=range(3)):
    with run_game.Runner(source) as runner:
        return sum(runner.play(KdmGame(exercise, byte(g)))[0] for g in games)


def play(source, exercise="envelope", b=0):
    return run_game.play(source, exercise, KdmGame(exercise, byte(b)))


def load(source):
    namespace = {"__name__": "program"}
    exec(source, namespace)
    return namespace["recover"]


class Replay:
    """An oracle that replays the replies the page recorded."""

    def __init__(self, calls):
        self.calls = list(calls)

    def _next(self, method):
        call = self.calls.pop(0)
        assert call["method"] == method, (call["method"], method)
        return bytes.fromhex(call["reply"])

    def kdm(self, argument=None):
        return self._next("kdm")

    def encrypt(self, argument=None):
        return self._next("encrypt")


class AesTests(unittest.TestCase):
    def test_nist_vectors(self):
        # SP 800-38A F.1.5 ECB-AES256, blocks 1-3, and GCM test case 15 (McGrew and Viega; SP 800-38D).
        rk = expand_key(bytes.fromhex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4"))
        for p, c in (("6bc1bee22e409f96e93d7e117393172a", "f3eed1bdb5d2a03c064b5a7e3db181f8"),
                     ("ae2d8a571e03ac9c9eb76fac45af8e51", "591ccb10d410ed26dc5ba74a31362870"),
                     ("30c81c46a35ce411e5fbc1191a0a52ef", "b6ed21b99ca6f4f9f153e7b1beafed1d")):
            self.assertEqual(encrypt_block(rk, bytes.fromhex(p)).hex(), c)
        data = json.loads((ROOT / "fixtures" / "cases.json").read_text(encoding="utf-8"))["gcmTestCase15"]
        key, nonce, p = (bytes.fromhex(data[k]) for k in ("key", "nonce", "plaintext"))
        sealed = gcm_seal(key, nonce, p)
        self.assertEqual(sealed.hex(), "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad" + "b094dac5d93471bdec1a502270e3cc6c")
        self.assertEqual(sealed.hex(), data["sealed"])
        self.assertEqual(gcm_open(key, nonce, sealed), p)
        bad = bytearray(sealed)
        bad[3] ^= 1
        self.assertIsNone(gcm_open(key, nonce, bytes(bad)))


class KitTests(unittest.TestCase):
    def test_shared_browser_python_fixtures(self):
        data = json.loads((ROOT / "fixtures" / "cases.json").read_text(encoding="utf-8"))
        self.assertEqual(len(data["cases"]), 6)
        worked, control = load(WORKED), load(CONTROL)
        for case in data["cases"]:
            raw = bytes.fromhex(case["bytes"])
            self.assertEqual(case["key"], raw[:32].hex())
            for program, recorded in ((worked, case["worked"]), (control, case["control"])):
                # This kit's own AES-256-GCM rebuilds every reply the page gave, byte for byte.
                g = KdmGame(case["exercise"], lambda n, raw=raw: raw)
                for call in recorded["calls"]:
                    reply = g.kdm() if call["method"] == "kdm" else g.encrypt(bytes.fromhex(call["argument"]))
                    self.assertEqual(reply.hex(), call["reply"], case["exercise"])
                # Replaying the page's replies through the kit's copy of the program gives the page's answer.
                answer = program(Replay(recorded["calls"]))
                self.assertEqual(answer.hex(), recorded["answer"])
                self.assertEqual(g.finish(answer), recorded["won"])
        self.assertEqual([c["worked"]["won"] for c in data["cases"]], [True, True, False, False, True, True])

    def test_worked_program_wins_exactly_as_predicted(self):
        for exercise, rate in EXPECTED.items():
            self.assertEqual(wins(exercise, WORKED), 3 * rate, exercise)
            self.assertEqual(wins(exercise, CONTROL), 0, exercise)
            self.assertEqual(wins(exercise, STARTER), 0, exercise)

    def test_the_schemes(self):
        key = bytes(range(32))
        self.assertEqual(encrypt("envelope", key, key, Tape(b"")).hex(), "01" + key.hex() + "00" * 28)
        self.assertEqual(encrypt("xorpad", key, key, Tape(b"")), bytes(32))
        self.assertEqual(encrypt("xorpad", key, bytes(32), Tape(b"")), key)
        tape = Tape(bytes(range(100, 160)))
        c = encrypt("envelope", key, b"A" * 32, tape)
        self.assertEqual((len(c), c[0], c[1:13]), (61, 0, bytes(range(100, 112))))
        self.assertEqual(gcm_open(key, c[1:13], c[13:]), b"A" * 32)
        g = encrypt("gcm", key, b"A" * 32, tape)
        self.assertEqual((len(g), g[:12]), (60, bytes(range(112, 124))))

    def test_arguments_budget_and_sticky_failure(self):
        g = KdmGame("envelope", byte(1))
        with self.assertRaisesRegex(GameError, re.escape(KDM_MESSAGE)):
            g.kdm([1])
        with self.assertRaisesRegex(GameError, re.escape(KDM_MESSAGE)):
            g.kdm()
        twice = KdmGame("envelope", byte(1))
        twice.kdm([])
        with self.assertRaisesRegex(GameError, re.escape(KDM_MESSAGE)):
            twice.kdm()
        budget = KdmGame("gcm", byte(2))
        for _ in range(4):
            budget.encrypt(bytes(32))
        with self.assertRaisesRegex(GameError, re.escape(BUDGET_MESSAGE)):
            budget.encrypt(bytes(32))
        with self.assertRaisesRegex(GameError, re.escape(BUDGET_MESSAGE)):
            budget.finish(bytes(32))
        for bad in (bytes(31), bytes(33), "a" * 32, [0] * 32, None):
            g = KdmGame("xorpad", byte(3))
            with self.assertRaisesRegex(GameError, re.escape(ENCRYPT_MESSAGE), msg=repr(bad)):
                g.encrypt(bad)
        for answer in (bytes(31), bytes(33), "00" * 32, [0] * 32, None):
            with self.assertRaisesRegex(GameError, re.escape(RETURN_MESSAGE), msg=repr(answer)):
                KdmGame("envelope", byte(1)).finish(answer)
        done = KdmGame("envelope", byte(1))
        done.finish(bytes(32))
        with self.assertRaisesRegex(GameError, CLOSED_MESSAGE):
            done.kdm()
        with self.assertRaisesRegex(GameError, "Unknown construction"):
            KdmGame("aes-cbc", byte(1))

    def test_secrets_come_from_the_secrets_module(self):
        with mock.patch.object(game_module.secrets, "token_bytes", wraps=game_module.secrets.token_bytes) as source:
            KdmGame("envelope")
        source.assert_called_once_with(GAME_BYTES)
        self.assertEqual(GAME_BYTES, 92)

    def test_oracle_offers_two_methods_and_nothing_else(self):
        probe = (
            "def recover(oracle):\n"
            "    assert dir(oracle) == ['encrypt', 'kdm'], dir(oracle)\n"
            "    assert repr(oracle) == '<oracle: kdm, encrypt>', repr(oracle)\n"
            "    for name in ('_key', '_tape', 'finish', '_closed', 'game', '__dict__'):\n"
            "        try:\n"
            "            getattr(oracle, name)\n"
            "        except AttributeError:\n"
            "            pass\n"
            "        else:\n"
            "            raise RuntimeError('the oracle has ' + name)\n"
            "    oracle.kdm()\n"
            "    return bytes(32)\n"
        )
        self.assertFalse(play(probe, "gcm")[0])

    def test_the_game_is_not_in_the_program_process(self):
        search = (
            "import gc, sys\n"
            "def is_game(value):\n"
            "    if type(value).__name__ == 'KdmGame':\n"
            "        return True\n"
            "    # The game's state: _key is 32 bytes. (Python 3.14 keeps a dict of interned names,\n"
            "    # '_key' -> '_key', which a test on the keys alone mistakes for the game.)\n"
            "    v = value.get('_key') if type(value) is dict else None\n"
            "    return type(v) is bytes and len(v) == 32\n"
            "def recover(oracle):\n"
            "    if any(is_game(value) for value in gc.get_objects()):\n"
            "        raise RuntimeError('found the game with gc')\n"
            "    frame = sys._getframe()\n"
            "    while frame is not None:\n"
            "        if any(is_game(value) for value in frame.f_locals.values()):\n"
            "            raise RuntimeError('found the game on the call stack')\n"
            "        frame = frame.f_back\n"
            "    oracle.kdm()\n"
            "    return bytes(32)\n"
        )
        self.assertFalse(play(search, "gcm")[0])
        namespace = {"__name__": "search"}
        exec(search, namespace)
        game = KdmGame("gcm", byte(1))
        with self.assertRaisesRegex(RuntimeError, "found the game"):
            namespace["recover"](game)
        self.assertIsNotNone(game)

    def test_reading_or_changing_the_game_is_an_error_not_a_win(self):
        for source, message in (
            ("def recover(oracle):\n    return oracle._key\n", "The oracle has no method '_key'. This game offers: kdm, encrypt."),
            ("def recover(oracle):\n    oracle.kdm_calls = 0\n    return bytes(32)\n", "The oracle is read-only."),
            ("def recover(oracle):\n    return oracle.finish(bytes(32))\n", "The oracle has no method 'finish'. This game offers: kdm, encrypt."),
        ):
            with self.assertRaisesRegex(run_game.GameStopped, re.escape(message), msg=source):
                play(source)

    def test_caught_misuse_still_ends_the_game(self):
        caught = "def recover(oracle):\n{before}    try:\n        {call}\n    except Exception:\n        pass\n    return bytes(32)\n"
        for before, call, message in (
            ("", "oracle.encrypt(1)", ENCRYPT_MESSAGE),
            ("    oracle.kdm()\n", "oracle.kdm()", KDM_MESSAGE),
            ("    for i in range(4):\n        oracle.encrypt(bytes(32))\n", "oracle.encrypt(bytes(32))", BUDGET_MESSAGE),
        ):
            source = caught.format(before=before, call=call)
            game = KdmGame("gcm", byte(1))
            with self.assertRaisesRegex(GameError, re.escape(message), msg=source):
                run_game.play(source, "gcm", game)
            with self.assertRaises(GameError):
                game.finish(bytes(32))

    def test_answers_travel_as_on_the_page(self):
        for answer, message in (("'00' * 32", RETURN_MESSAGE), ("bytes(31)", RETURN_MESSAGE), ("[0] * 32", RETURN_MESSAGE),
                                ("{'key': bytes(32)}", RETURN_MESSAGE), ("None", "without returning anything")):
            with self.assertRaisesRegex(GameError, re.escape(message), msg=answer):
                play(f"def recover(oracle):\n    oracle.kdm()\n    return {answer}\n")

    def test_async_programs_must_await(self):
        awaited = "async def recover(oracle):\n    c = await oracle.kdm()\n    return c[1:33]\n"
        forgotten = "async def recover(oracle):\n    await oracle.kdm()\n    oracle.encrypt(bytes(32))\n    return bytes(32)\n"
        self.assertTrue(play(awaited)[0])
        with self.assertRaisesRegex(GameError, "Await every oracle call"):
            play(forgotten)

    def test_exit_is_an_error(self):
        with self.assertRaisesRegex(GameError, "exit"):
            play("def recover(oracle):\n    raise SystemExit(0)\n")
        with self.assertRaisesRegex(GameError, "ended its Python process"):
            play("import os\ndef recover(oracle):\n    os._exit(0)\n")

    def test_a_game_has_a_time_limit(self):
        self.assertEqual(run_game.TIME_LIMIT, 4.0)
        with self.assertRaisesRegex(GameError, "took longer than 0.5 seconds"):
            run_game.play("import time\ndef recover(oracle):\n    time.sleep(3)\n    return bytes(32)\n", "gcm", KdmGame("gcm", byte(1)), time_limit=0.5)

    def test_run_game_command(self):
        def command(*arguments):
            return subprocess.run([sys.executable, "run_game.py", *arguments], cwd=ROOT, capture_output=True, text=True, timeout=120)

        done = command("solutions/worked.py", "--exercise", "envelope", "--trials", "5")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("envelope: 5/5 keys recovered", done.stdout)
        with tempfile.TemporaryDirectory() as folder:
            cheat = Path(folder) / "cheat.py"
            cheat.write_text("def recover(oracle) -> bytes:\n    return oracle._key\n", encoding="utf-8")
            refused = command(str(cheat), "--exercise", "gcm", "--trials", "5")
        self.assertEqual(refused.returncode, 1)
        self.assertIn("game 1: error: The oracle has no method '_key'", refused.stdout)
        self.assertIn("gives no success rate", refused.stdout)
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(run_game.main([str(ROOT / "starters" / "recover.py"), "--trials", "3"]), 0)
        self.assertEqual(len([line for line in out.getvalue().splitlines() if line.startswith("game ")]), 3)
        self.assertEqual(sorted(EXERCISES), ["envelope", "gcm", "xorpad"])


if __name__ == "__main__":
    unittest.main()
