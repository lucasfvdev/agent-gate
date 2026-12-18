"""Stub: logic is not implemented yet."""

from __future__ import annotations

from typing import Any


def decide(payload: dict[str, Any], config: dict[str, Any]) -> dict[str, str] | None:
    """Return {'decision', 'reason'} or None for no opinion."""
    raise NotImplementedError


def main(argv: list[str] | None = None) -> int:
    """Hook entry point."""
    raise NotImplementedError
