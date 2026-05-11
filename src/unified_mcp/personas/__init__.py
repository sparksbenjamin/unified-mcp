from __future__ import annotations

from typing import Any

from unified_mcp.config import Settings
from unified_mcp.personas import architect, fuzzer, hashtopolis, recon
from unified_mcp.personas.catalog import PERSONA_CATALOG, PersonaMetadata

_REGISTRARS = {
    "architect": architect.register,
    "recon": recon.register,
    "hashtopolis": hashtopolis.register,
    "fuzzer": fuzzer.register,
}


def get_persona(name: str) -> PersonaMetadata:
    key = name.strip().lower()
    if key not in PERSONA_CATALOG:
        choices = ", ".join(sorted(PERSONA_CATALOG))
        raise ValueError(f"Unknown LAB_PERSONA={name!r}; expected one of: {choices}")
    return PERSONA_CATALOG[key]


def register_persona(mcp: Any, settings: Settings) -> None:
    get_persona(settings.persona)
    _REGISTRARS[settings.persona](mcp, settings)


def manifest() -> dict[str, dict[str, object]]:
    return {
        name: {
            "name": meta.name,
            "description": meta.description,
            "tools": list(meta.tools),
        }
        for name, meta in PERSONA_CATALOG.items()
    }
