"""PatchZero Member 3 agent package: LLM provider, Planner, Red-Team, Blue-Team, and LangGraph."""

from app.agents.blue_team import propose_patch_for_finding
try:
    from app.agents.graph import build_patchzero_graph
except ModuleNotFoundError:  # pragma: no cover - optional when running standalone hub_api without langgraph
    build_patchzero_graph = None  # type: ignore[assignment]
from app.agents.llm_provider import (
    BlueTeamOutput,
    LLMProvider,
    LLMProviderError,
    MockLLMProvider,
    OpenAICompatibleLLMProvider,
    TriageOutput,
    get_llm_provider,
)
from app.agents.planner import infer_case_id, prioritize_findings, triage_findings_node
from app.agents.red_team import (
    LAB_TEST_CATALOG,
    RedTeamResult,
    ScopeValidationError,
    validate_target_scope,
    verify_finding_in_lab,
)
from app.agents.state import PatchZeroState, make_event

__all__ = [
    "BlueTeamOutput",
    "LAB_TEST_CATALOG",
    "LLMProvider",
    "LLMProviderError",
    "MockLLMProvider",
    "OpenAICompatibleLLMProvider",
    "PatchZeroState",
    "RedTeamResult",
    "ScopeValidationError",
    "TriageOutput",
    "build_patchzero_graph",
    "get_llm_provider",
    "infer_case_id",
    "make_event",
    "prioritize_findings",
    "propose_patch_for_finding",
    "triage_findings_node",
    "validate_target_scope",
    "verify_finding_in_lab",
]
