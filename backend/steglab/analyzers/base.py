"""Analyzer base class and the registry."""
from __future__ import annotations

from .. import config
from ..config import tool_path
from ..filetype import groups_for
from ..model import Ctx, Result

REGISTRY: list["Analyzer"] = []


def register(cls):
    REGISTRY.append(cls())
    return cls


class Analyzer:
    id = ""
    title = ""
    category = ""
    accepts: set[str] = {"any"}
    needs_password = False
    binary: str | None = None        # external tool required, if any
    description = ""
    post = False                     # True: runs after all others, can read their results

    def applies(self, kind: str) -> bool:
        return bool(self.accepts & groups_for(kind))

    def availability(self) -> tuple[bool, str]:
        if self.binary and not tool_path(self.binary):
            if config.BROWSER:
                return False, f"`{self.binary}` is not in the browser build yet - run the local server (see the README) to use it"
            return False, f"`{self.binary}` is not installed or not on PATH"
        return True, ""

    def run(self, ctx: Ctx, res: Result) -> None:   # pragma: no cover - interface
        raise NotImplementedError
