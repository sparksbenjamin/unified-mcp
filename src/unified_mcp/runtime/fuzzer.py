from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path

from unified_mcp.config import Settings
from unified_mcp.runtime.commands import ToolInputError

_CASE_NAME = re.compile(r"^[a-zA-Z0-9_.-]+$")


def _safe_case_name(case_name: str) -> str:
    case_name = case_name.strip()
    if not case_name or not _CASE_NAME.match(case_name):
        raise ToolInputError("case_name must contain only letters, numbers, dots, underscores, or dashes.")
    return case_name


def _case_dir(settings: Settings) -> Path:
    settings.ensure_data_dirs()
    path = settings.data_dir / "fuzz_cases"
    path.mkdir(parents=True, exist_ok=True)
    return path


def _bytes_for(seed: str, index: int, length: int) -> bytes:
    output = bytearray()
    counter = 0
    while len(output) < length:
        digest = hashlib.sha256(f"{seed}:{index}:{counter}".encode()).digest()
        output.extend(digest)
        counter += 1
    return bytes(output[:length])


def generate_case(
    *,
    settings: Settings,
    protocol: str,
    case_name: str,
    seed: str,
    block_count: int,
    max_block_size: int,
    mutations: list[str] | None,
) -> dict[str, object]:
    case_name = _safe_case_name(case_name)
    protocol = protocol.strip().lower()
    if not protocol:
        raise ToolInputError("protocol is required.")
    block_count = max(1, min(int(block_count), 128))
    max_block_size = max(1, min(int(max_block_size), 4096))
    mutation_list = mutations or ["bitflip", "splice", "boundary"]
    seed = seed or f"{protocol}:{case_name}"

    blocks = []
    for index in range(block_count):
        size = 1 + (_bytes_for(seed, index, 1)[0] % max_block_size)
        role = ["preamble", "field", "payload", "checksum"][index % 4]
        blocks.append(
            {
                "id": f"b{index:04d}",
                "role": role,
                "encoding": "hex",
                "data": _bytes_for(seed, index, size).hex(),
                "mutations": mutation_list,
            }
        )

    case = {
        "version": "v3",
        "protocol": protocol,
        "case_name": case_name,
        "seed": seed,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "blocks": blocks,
    }
    artifact_path = _case_dir(settings) / f"{case_name}.v3.json"
    artifact_path.write_text(json.dumps(case, indent=2), encoding="utf-8")
    return {
        "case": case,
        "artifact_path": str(artifact_path),
        "block_count": len(blocks),
        "payload_bytes": sum(len(block["data"]) // 2 for block in blocks),
    }


def mutate_case(
    *,
    settings: Settings,
    case: dict[str, object],
    strategy: str,
    iterations: int,
) -> dict[str, object]:
    _validate_case(case)
    strategy = strategy.strip().lower()
    if strategy not in {"bitflip", "truncate", "expand"}:
        raise ToolInputError("strategy must be one of: bitflip, truncate, expand.")
    iterations = max(1, min(int(iterations), 256))

    base_name = _safe_case_name(str(case.get("case_name", "case")))
    seed = str(case.get("seed", base_name))
    payload = _payload_bytes(case)
    variants = []
    for index in range(iterations):
        mutated = bytearray(payload)
        if strategy == "bitflip" and mutated:
            position = _bytes_for(seed, index, 2)[0] % len(mutated)
            mutated[position] ^= 1 << (_bytes_for(seed, index, 2)[1] % 8)
        elif strategy == "truncate" and mutated:
            keep = 1 + (_bytes_for(seed, index, 1)[0] % len(mutated))
            mutated = mutated[:keep]
        elif strategy == "expand":
            mutated.extend(_bytes_for(seed, index, 8))
        variants.append({"id": f"m{index:04d}", "encoding": "hex", "data": bytes(mutated).hex()})

    artifact = {
        "version": "v3-mutants",
        "source_case": base_name,
        "strategy": strategy,
        "variants": variants,
    }
    artifact_path = _case_dir(settings) / f"{base_name}.{strategy}.mutants.json"
    artifact_path.write_text(json.dumps(artifact, indent=2), encoding="utf-8")
    return {
        "strategy": strategy,
        "variant_count": len(variants),
        "artifact_path": str(artifact_path),
        "variants_preview": variants[:5],
    }


def render_payload(
    *,
    settings: Settings,
    case: dict[str, object],
    output_format: str,
) -> dict[str, object]:
    _validate_case(case)
    output_format = output_format.strip().lower()
    if output_format not in {"hex", "bin"}:
        raise ToolInputError("output_format must be hex or bin.")

    payload = _payload_bytes(case)
    case_name = _safe_case_name(str(case.get("case_name", "case")))
    suffix = "hex" if output_format == "hex" else "bin"
    artifact_path = _case_dir(settings) / f"{case_name}.payload.{suffix}"
    if output_format == "hex":
        artifact_path.write_text(payload.hex(), encoding="utf-8")
    else:
        artifact_path.write_bytes(payload)
    return {
        "case_name": case_name,
        "output_format": output_format,
        "payload_bytes": len(payload),
        "artifact_path": str(artifact_path),
    }


def _validate_case(case: dict[str, object]) -> None:
    if case.get("version") != "v3":
        raise ToolInputError("case must be a v3 block case.")
    if not isinstance(case.get("blocks"), list):
        raise ToolInputError("case.blocks must be a list.")


def _payload_bytes(case: dict[str, object]) -> bytes:
    payload = bytearray()
    for block in case["blocks"]:
        if not isinstance(block, dict):
            raise ToolInputError("Every block must be an object.")
        if block.get("encoding") != "hex":
            raise ToolInputError("Only hex-encoded blocks are supported.")
        data = block.get("data")
        if not isinstance(data, str):
            raise ToolInputError("Every block needs a string data field.")
        try:
            payload.extend(bytes.fromhex(data))
        except ValueError as exc:
            raise ToolInputError(f"Invalid hex in block {block.get('id')}: {exc}") from exc
    return bytes(payload)
