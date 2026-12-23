"""Shared character policy for PATH diagnostics, display and opt-in cleanup."""

import json
from unicodedata import category


def is_invisible(char: str) -> bool:
    # Format and control characters only. Preserve spaces, combining marks,
    # variation selectors and all other ordinary filename characters.
    return category(char) in ("Cf", "Cc")


def safe(text: str) -> str:
    """Show controls as literal escapes without obscuring printable Unicode."""
    # JSON escapes also keep each quoted value in a cleanup diff parseable.
    return "".join(json.dumps(c)[1:-1] if is_invisible(c) else c for c in text)
