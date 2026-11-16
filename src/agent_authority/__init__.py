"""agent-authority: identidad y autoridad para agentes de IA."""

from agent_authority.models import (
    ActionRequest,
    Agent,
    Constraint,
    Decision,
    EvaluationContext,
    Grant,
    Outcome,
    Principal,
    Reason,
    ReasonCode,
    Usage,
)
from agent_authority.policy.engine import evaluate
from agent_authority.policy.model import Policy, Rule, load_policy

__all__ = [
    "ActionRequest",
    "Agent",
    "Constraint",
    "Decision",
    "EvaluationContext",
    "Grant",
    "Outcome",
    "Policy",
    "Principal",
    "Reason",
    "ReasonCode",
    "Rule",
    "Usage",
    "evaluate",
    "load_policy",
]

__version__ = "0.0.1"
