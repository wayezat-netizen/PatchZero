# Member 3 — AI Agents, LangGraph, Patching & Verification

## Overview
Implements Member 3's complete workstream from the PatchZero Master Technical Specification (Sections 5, 6, 7, 8, 9, 11.4, 14.3, 19.2):

- **Replaceable LLM Provider (`app/agents/llm_provider.py`)**: `LLMProvider` protocol with offline `MockLLMProvider` (default; zero API key required) and `OpenAICompatibleLLMProvider` (reads `PATCHZERO_LLM_API_KEY` from environment only, redacts secrets before prompts, validates structured JSON via Pydantic).
- **Prompt Templates (`app/agents/prompts/`)**: Versioned `triage-v1` and `blue-team-v1` prompts with explicit prompt-injection defenses treating repository content as untrusted data.
- **Planner / Triage (`app/agents/planner.py`)**: Deterministically prioritizes findings by severity & confidence, maps benchmark case IDs (`V01`–`V18`), and attaches grounded explanations.
- **Controlled Red-Team (`app/agents/red_team.py`)**: Enforces strict local-lab / explicit allowlist scope (`validate_target_scope`), runs bounded non-destructive lab probes (`CONFIRMED` / `NOT_CONFIRMED` / `INCONCLUSIVE`), and records redacted `Evidence`.
- **Blue-Team Patcher (`app/agents/blue_team.py`)**: Produces minimal unified diffs only (never shell commands), enforces allowed-file scope, and supports `NEEDS_HUMAN` fallback.
- **Disposable Patch Workspace & Diff Validator (`app/core/patches/`)**: Validates paths (blocks `..`, absolute paths, `.env`/`.git`/`pyproject.toml`, hardcoded secrets, `os.system`/`shell=True`), snapshots and applies diffs only to an isolated copy (`verify_original_untouched()`), and rolls back deterministically.
- **Independent Verifier (`app/core/verification/`)**: Accepts a patch (`VERIFIED`) **only** when `syntax_build`, `patch_quality`, `security_recheck` (targeted exploit fails), and `regression` (`pytest app/tests/regression/test_normal_features.py` passes) all succeed.
- **LangGraph Workflow (`app/agents/graph.py`, `app/agents/state.py`, `app/agents/__main__.py`)**: `StateGraph(PatchZeroState)` supporting `REPORT_ONLY` and `ASSISTED_FIX` modes, bounded retries (`MAX_PATCH_ATTEMPTS = 2` retries / 3 total proposals), rollback, and `UNRESOLVED` state.

## CLI & Test Commands

```powershell
# Run Member 3 unit & integration tests
.\.venv\Scripts\python.exe -m pytest app/tests/unit/test_member3_patches.py app/tests/unit/test_member3_agents.py app/tests/integration/test_member3_workflow.py -v

# Run full project test suite (Members 1 + 2 + 3)
.\.venv\Scripts\python.exe -m pytest -v

# Run Member 3 end-to-end CLI demo (Report-Only)
.\.venv\Scripts\python.exe -m app.agents --mode REPORT_ONLY --cases V01,V03

# Run Member 3 end-to-end CLI demo (Assisted Fix: Find -> Confirm -> Patch -> Verify)
.\.venv\Scripts\python.exe -m app.agents --mode ASSISTED_FIX --cases V01,V03
```

## Known Limitations
- `MockLLMProvider` includes deterministic patches for `V01`, `V02`, `V03`, and `V06`; other cases return `NEEDS_HUMAN` unless a hosted LLM provider is configured via `.env`.
- `LAB_TEST_CATALOG` covers bounded HTTP probes for `V01`, `V02`, `V03`, `V06`, `V13`, `V14`, and `V15`; unmapped cases return `INCONCLUSIVE`.
