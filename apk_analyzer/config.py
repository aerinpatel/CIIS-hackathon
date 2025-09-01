from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, Any, List
import yaml
import json
import os


@dataclass
class AnalyzerThresholds:
    max_activities: int = 30
    max_services: int = 25
    high_native_libs: int = 20
    medium_native_libs: int = 15


@dataclass
class RiskWeights:
    static_weight: float = 0.4
    behavioral_weight: float = 0.3
    trust_weight: float = 0.3
    trust_layers: Dict[str, float] = field(default_factory=lambda: {
        "certificate": 0.4,
        "hash": 0.2,
        "signature": 0.25,
        "behavioral": 0.15,
    })


@dataclass
class AnalyzerPolicies:
    permission_contexts: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    trusted_apps: Dict[str, Dict[str, Any]] = field(default_factory=dict)


@dataclass
class AnalyzerConfig:
    thresholds: AnalyzerThresholds = field(default_factory=AnalyzerThresholds)
    weights: RiskWeights = field(default_factory=RiskWeights)
    policies: AnalyzerPolicies = field(default_factory=AnalyzerPolicies)


def _load_trusted_apps_from_json() -> Dict[str, Any]:
    """Load trusted apps from JSON file if available.

    Priority:
    1) env APK_TRUSTED_APPS_JSON
    2) env TRUSTED_APPS_JSON
    3) ./trusted_apps.json
    Supports either top-level {"trusted_apps": {...}} or a flat mapping of package->info.
    """
    candidates: List[str] = []
    env_path = os.getenv("APK_TRUSTED_APPS_JSON") or os.getenv("TRUSTED_APPS_JSON")
    if env_path:
        candidates.append(env_path)
    candidates.append(os.path.join(os.getcwd(), "trusted_apps.json"))
    for p in candidates:
        try:
            if p and os.path.exists(p):
                with open(p, "r", encoding="utf-8") as f:
                    data = json.load(f)
                if isinstance(data, dict):
                    if "trusted_apps" in data and isinstance(data["trusted_apps"], dict):
                        return data["trusted_apps"]
                    return data
        except Exception:
            # Ignore JSON errors; fall back to YAML contents
            pass
    return {}


def load_config(path: str) -> AnalyzerConfig:
    with open(path, "r", encoding="utf-8") as f:
        raw = yaml.safe_load(f) or {}

    thresholds = AnalyzerThresholds(**raw.get("thresholds", {}))
    weights_raw = raw.get("weights", {})
    trust_layers = weights_raw.get("trust_layers", None)
    weights = RiskWeights(
        static_weight=weights_raw.get("static_weight", 0.4),
        behavioral_weight=weights_raw.get("behavioral_weight", 0.3),
        trust_weight=weights_raw.get("trust_weight", 0.3),
        trust_layers=trust_layers if trust_layers is not None else RiskWeights().trust_layers,
    )
    # Pull from YAML but prefer JSON if present
    yaml_permission_contexts = raw.get("permission_contexts", {}) or raw.get("policies", {}).get("permission_contexts", {})
    yaml_trusted_apps = raw.get("trusted_apps", {}) or raw.get("policies", {}).get("trusted_apps", {})
    json_trusted_apps = _load_trusted_apps_from_json()
    trusted_apps = json_trusted_apps if json_trusted_apps else yaml_trusted_apps

    policies = AnalyzerPolicies(
        permission_contexts=yaml_permission_contexts,
        trusted_apps=trusted_apps,
    )
    return AnalyzerConfig(thresholds=thresholds, weights=weights, policies=policies)


def load_default_config() -> AnalyzerConfig:
    default_path_env = os.getenv("APK_ANALYZER_CONFIG")
    if default_path_env and os.path.exists(default_path_env):
        return load_config(default_path_env)
    # Fallback minimal defaults; then enrich with trusted apps JSON if available
    cfg = AnalyzerConfig()
    json_trusted = _load_trusted_apps_from_json()
    if json_trusted:
        cfg.policies.trusted_apps = json_trusted
    return cfg


