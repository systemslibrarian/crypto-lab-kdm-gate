"""Public constructor."""

from labkit.game import KdmGame


def create_game(exercise="envelope", random_bytes=None):
    """Create one fresh game: recover the key, with one KDM query."""
    return KdmGame(exercise) if random_bytes is None else KdmGame(exercise, random_bytes)


__all__ = ["create_game"]
