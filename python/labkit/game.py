"""Native mirror of the KDM Gate Challenge: recover the key, with one KDM query.

Written separately from the page (src/challenge/kdm-game.ts) from the same rules, and
checked against it: fixtures/cases.json holds games the page played from fixed bytes, and
this kit must rebuild every reply byte for byte with its own AES-256-GCM (labkit/aes.py)
and reach the same verdicts.

Schemes (keys and messages are 32 bytes):
    envelope  E'(m) = 00 || nonce || AES-256-GCM_K(nonce, m) || tag   when m != K   (61 bytes)
              E'(K) = 01 || K || 00 * 28
    gcm       nonce || AES-256-GCM_K(nonce, m) || tag                               (60 bytes)
    xorpad    m XOR K                                                               (32 bytes)
Randomness: 92 bytes per game. Bytes 0-31 are K; the rest is a tape from which each GCM
encryption takes the next 12 bytes as its nonce (the key branch takes none).
"""

import secrets

from labkit.aes import gcm_seal

KEY_BYTES = 32
MAX_ENCRYPTS = 4
GAME_BYTES = KEY_BYTES + 12 * (MAX_ENCRYPTS + 1)
EXERCISES = ("envelope", "gcm", "xorpad")

# The same refusal texts as the page (src/challenge/kdm-game.ts).
KDM_MESSAGE = "kdm() takes no arguments and may be called once per game."
ENCRYPT_MESSAGE = "encrypt takes one message of exactly 32 bytes."
BUDGET_MESSAGE = f"No encryptions left: at most {MAX_ENCRYPTS} per game."
RETURN_MESSAGE = "Return the key: exactly 32 bytes."
CLOSED_MESSAGE = "This game is already closed."


class GameError(Exception):
    """A fail-closed game contract violation."""


class Tape:
    """The nonce tape: each request takes the next bytes."""

    def __init__(self, data):
        self.data = bytes(data)
        self.at = 0

    def take(self, n):
        if self.at + n > len(self.data):
            raise GameError("the game's random tape ran out")
        out = self.data[self.at:self.at + n]
        self.at += n
        return out


def encrypt(exercise, key, m, tape):
    """E_K(m) for the exercise's scheme."""
    if len(key) != KEY_BYTES or len(m) != KEY_BYTES:
        raise GameError("keys and messages are 32 bytes")
    if exercise == "xorpad":
        return bytes(a ^ b for a, b in zip(m, key))
    if exercise == "envelope" and m == key:
        return b"\x01" + key + bytes(28)
    nonce = tape.take(12)
    body = nonce + gcm_seal(key, nonce, m)
    return b"\x00" + body if exercise == "envelope" else body


def _is_block(value):
    return isinstance(value, (bytes, bytearray)) and len(value) == KEY_BYTES


class KdmGame:
    """One game with a sticky-failure oracle.

    Your program never receives this object: run_game.py gives it an oracle with the
    methods kdm and encrypt and nothing else, as the page does.
    """

    def __init__(self, exercise="envelope", random_bytes=None):
        if exercise not in EXERCISES:
            raise GameError("Unknown construction.")
        data = (random_bytes or secrets.token_bytes)(GAME_BYTES)
        if not isinstance(data, (bytes, bytearray)) or len(data) != GAME_BYTES:
            raise GameError("Random source returned an invalid byte string.")
        self._exercise = exercise
        self._key = bytes(data[:KEY_BYTES])
        self._tape = Tape(data[KEY_BYTES:])
        self.kdm_calls = 0
        self.encrypt_calls = 0
        self._closed = False
        self._failure = None

    @property
    def calls(self):
        return self.kdm_calls + self.encrypt_calls

    def _fail(self, error):
        if self._failure is None:
            self._failure = error if isinstance(error, GameError) else GameError(str(error))
        raise self._failure

    def _check_open(self):
        if self._failure is not None:
            raise self._failure
        if self._closed:
            raise GameError(CLOSED_MESSAGE)

    def kdm(self, argument=None):
        """kdm() -> E_K(K), once per game."""
        self._check_open()
        if not (argument is None or argument == []) or self.kdm_calls >= 1:
            self._fail(GameError(KDM_MESSAGE))
        self.kdm_calls += 1
        return encrypt(self._exercise, self._key, self._key, self._tape)

    def encrypt(self, argument=None):
        """encrypt(m) -> E_K(m) for a 32-byte m, at most 4 times."""
        self._check_open()
        if not _is_block(argument):
            self._fail(GameError(ENCRYPT_MESSAGE))
        if self.encrypt_calls >= MAX_ENCRYPTS:
            self._fail(GameError(BUDGET_MESSAGE))
        self.encrypt_calls += 1
        return encrypt(self._exercise, self._key, bytes(argument), self._tape)

    def finish(self, answer):
        """Score once: True when the answer is the key."""
        self._check_open()
        if not _is_block(answer):
            self._fail(GameError(RETURN_MESSAGE))
        self._closed = True
        return bytes(answer) == self._key
