from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class PersonaMetadata:
    name: str
    description: str
    tools: tuple[str, ...]


PERSONA_CATALOG: dict[str, PersonaMetadata] = {
    "architect": PersonaMetadata(
        name="architect",
        description="Dispatcher and lab-control persona for routing, status, and worker jobs.",
        tools=(
            "lab_status",
            "persona_manifest",
            "run_worker",
        ),
    ),
    "recon": PersonaMetadata(
        name="recon",
        description="Network reconnaissance persona with concise wrappers around scan tooling.",
        tools=(
            "ip_info",
            "port_scan",
            "nmap_scan",
            "masscan_scan",
            "naabu_scan",
        ),
    ),
    "hashtopolis": PersonaMetadata(
        name="hashtopolis",
        description="Hashtopolis API persona for cluster visibility and task-to-agent control.",
        tools=(
            "hashtopolis_status",
            "hashtopolis_agents",
            "hashtopolis_tasks",
            "hashtopolis_hashlists",
            "hashtopolis_assign_agent",
        ),
    ),
    "fuzzer": PersonaMetadata(
        name="fuzzer",
        description="Protocol fuzzing persona for v3 block generation and local corpus work.",
        tools=(
            "generate_v3_blocks",
            "mutate_v3_blocks",
            "render_v3_payload",
        ),
    ),
}
