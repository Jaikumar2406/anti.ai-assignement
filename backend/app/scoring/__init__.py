"""Scoring engine and allowlist protection."""

from .allowlist import is_allowlisted
from .engine import DEFAULT_WEIGHTS, ScoreInput, ScoreResult, compute_score
from .service import ScoringConfig, load_config, score_ioc

__all__ = [
    "DEFAULT_WEIGHTS",
    "ScoreInput",
    "ScoreResult",
    "ScoringConfig",
    "compute_score",
    "is_allowlisted",
    "load_config",
    "score_ioc",
]
