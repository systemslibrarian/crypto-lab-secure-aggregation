"""Public constructor."""

from labkit.game import AggGame


def create_game(exercise="single-mask", random_bytes=None):
    """Create one fresh game: you are the aggregation server."""
    return AggGame(exercise) if random_bytes is None else AggGame(exercise, random_bytes)


__all__ = ["create_game"]
