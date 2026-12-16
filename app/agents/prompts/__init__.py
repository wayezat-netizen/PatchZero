"""Versioned prompt templates for PatchZero AI agents."""

from app.agents.prompts.blue_team_prompt import (
    BLUE_TEAM_PROMPT_VERSION,
    build_advisory_blue_team_messages,
    build_blue_team_messages,
)
from app.agents.prompts.triage_prompt import TRIAGE_PROMPT_VERSION, build_triage_messages

__all__ = [
    "BLUE_TEAM_PROMPT_VERSION",
    "TRIAGE_PROMPT_VERSION",
    "build_advisory_blue_team_messages",
    "build_blue_team_messages",
    "build_triage_messages",
]
