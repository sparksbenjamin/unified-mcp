from unified_mcp.personas.catalog import PERSONA_CATALOG


def test_required_personas_exist() -> None:
    assert {"architect", "recon", "hashtopolis", "fuzzer"}.issubset(PERSONA_CATALOG)


def test_each_persona_has_a_lean_tool_list() -> None:
    for persona in PERSONA_CATALOG.values():
        assert 1 <= len(persona.tools) <= 5


def test_tool_names_are_unique_per_persona() -> None:
    for persona in PERSONA_CATALOG.values():
        assert len(persona.tools) == len(set(persona.tools))
