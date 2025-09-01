from __future__ import annotations

from typing import Any, Dict, List


def clamp(value: float, min_value: float = 0.0, max_value: float = 1.0) -> float:
    if value < min_value:
        return min_value
    if value > max_value:
        return max_value
    return value


def normalize_trust(trust_score: float) -> float:
    return clamp(1.0 - trust_score, 0.0, 1.0)


