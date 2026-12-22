"""Missing values are None, distinct from a present empty string."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Mapping, Protocol

SCOPES = ("machine", "user")
NAMES = ("PATH", "PATHEXT")
TYPES = ("REG_SZ", "REG_EXPAND_SZ")


@dataclass(frozen=True)
class Value:
    raw: str
    type: str = "REG_SZ"

    def __post_init__(self):
        if not isinstance(self.raw, str) or "\0" in self.raw or self.type not in TYPES:
            raise ValueError("Expected a NUL-free REG_SZ or REG_EXPAND_SZ value")


@dataclass(frozen=True)
class Scope:
    PATH: Value | None = None
    PATHEXT: Value | None = None


@dataclass(frozen=True)
class PathSnapshot:
    machine: Scope
    user: Scope
    env: Mapping[str, str] = field(default_factory=dict, repr=False, compare=False)

    def values(self, scope: str) -> Scope:
        if scope not in SCOPES:
            raise ValueError("Invalid scope")
        return getattr(self, scope)


class EnvProvider(Protocol):
    def read(self) -> PathSnapshot: ...
    def preflight(self, scopes: set[str]) -> None: ...
    def write(self, scope: str, name: str, value: Value | None) -> None: ...
    def broadcast(self) -> None: ...
