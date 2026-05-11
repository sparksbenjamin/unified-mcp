from __future__ import annotations

from typing import Any

from unified_mcp.config import Settings
from unified_mcp.runtime.fuzzer import generate_case, mutate_case, render_payload


def register(mcp: Any, settings: Settings) -> None:
    @mcp.tool()
    def generate_v3_blocks(
        protocol: str,
        case_name: str,
        seed: str = "",
        block_count: int = 8,
        max_block_size: int = 64,
        mutations: list[str] | None = None,
    ) -> dict[str, object]:
        """Generate a deterministic v3 block fuzzing case and save it to the research volume."""
        return generate_case(
            settings=settings,
            protocol=protocol,
            case_name=case_name,
            seed=seed,
            block_count=block_count,
            max_block_size=max_block_size,
            mutations=mutations,
        )

    @mcp.tool()
    def mutate_v3_blocks(
        case: dict[str, object],
        strategy: str = "bitflip",
        iterations: int = 16,
    ) -> dict[str, object]:
        """Create deterministic mutations from an existing v3 block case."""
        return mutate_case(settings=settings, case=case, strategy=strategy, iterations=iterations)

    @mcp.tool()
    def render_v3_payload(
        case: dict[str, object],
        output_format: str = "hex",
    ) -> dict[str, object]:
        """Render a v3 block case into a payload artifact."""
        return render_payload(settings=settings, case=case, output_format=output_format)
