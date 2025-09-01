import os
import hashlib
import time
import logging
from typing import Any, Dict, Optional

import requests

try:
    import google.generativeai as genai  # type: ignore
except Exception:  # pragma: no cover - optional dependency
    genai = None


logger = logging.getLogger(__name__)


def _clamp(value: float, min_value: float = 0.0, max_value: float = 1.0) -> float:
    if value < min_value:
        return min_value
    if value > max_value:
        return max_value
    return value


def vt_lookup_hash(apk_bytes: bytes, timeout: float = 8.0, session: Optional[requests.Session] = None) -> Dict[str, Any]:
    """Query VirusTotal by SHA-256 and return structured intel.

    - Requires VT_API_KEY in environment. If missing, returns {enabled: False}.
    - Non-fatal on errors. Includes 'error' when something goes wrong.
    - Returns a compact summary suitable for API responses.
    """
    api_key = os.getenv("VT_API_KEY")
    if not api_key:
        return {"enabled": False, "reason": "VT_API_KEY not set"}

    sha256 = hashlib.sha256(apk_bytes).hexdigest()
    url = f"https://www.virustotal.com/api/v3/files/{sha256}"
    headers = {"x-apikey": api_key}
    http = session or requests.Session()
    try:
        resp = http.get(url, headers=headers, timeout=timeout)
        if resp.status_code == 404:
            return {"enabled": True, "found": False, "sha256": sha256}
        if resp.status_code == 429:
            return {"enabled": True, "error": "Rate limited by VirusTotal", "sha256": sha256}
        resp.raise_for_status()
        payload = resp.json() or {}
        data = payload.get("data", {})
        attrs = data.get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        vendors = attrs.get("last_analysis_results", {}) or {}
        top_hits = []
        for name, res in vendors.items():
            cat = res.get("category")
            if cat in ("malicious", "suspicious"):
                top_hits.append({
                    "engine": name,
                    "category": cat,
                    "result": res.get("result")
                })
            if len(top_hits) >= 8:
                break
        return {
            "enabled": True,
            "found": True,
            "sha256": sha256,
            "malicious": int(stats.get("malicious", 0) or 0),
            "suspicious": int(stats.get("suspicious", 0) or 0),
            "undetected": int(stats.get("undetected", 0) or 0),
            "harmless": int(stats.get("harmless", 0) or 0),
            "reputation": attrs.get("reputation", 0),
            "top_hits": top_hits,
            "link": f"https://www.virustotal.com/gui/file/{sha256}",
        }
    except Exception as exc:  # pragma: no cover - network dependent
        logger.debug("VirusTotal lookup error: %s", exc)
        return {"enabled": True, "error": str(exc), "sha256": sha256}


def vt_adjust_risk(base_risk_0_100: int, vt: Optional[Dict[str, Any]]) -> int:
    """Adjust a 0-100 risk based on VirusTotal intel.

    Adds up to +25 points depending on malicious/suspicious counts.
    """
    if not isinstance(base_risk_0_100, (int, float)):
        return 0
    score = int(base_risk_0_100)
    if not vt or not vt.get("enabled") or not vt.get("found"):
        return max(0, min(100, score))
    try:
        mal = int(vt.get("malicious", 0) or 0)
        susp = int(vt.get("suspicious", 0) or 0)
        bump = _clamp(mal / 5.0, 0.0, 1.0) * 15.0 + _clamp(susp / 5.0, 0.0, 1.0) * 10.0
        return max(0, min(100, int(round(score + bump))))
    except Exception:
        return max(0, min(100, score))


def gemini_insights(prompt: str, model: str = "gemini-2.5-flash", timeout: float = 20.0) -> Dict[str, Any]:
    """Call Gemini for analysis. Requires GEMINI_API_KEY. Returns summary text and metadata.

    Non-fatal on errors; returns an error field instead.
    """
    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key:
        return {"enabled": False, "reason": "GEMINI_API_KEY not set"}
    if genai is None:
        return {"enabled": False, "reason": "google-generativeai not installed"}
    try:
        genai.configure(api_key=api_key)
        mdl = genai.GenerativeModel(model)
        start = time.time()
        resp = mdl.generate_content(prompt)
        elapsed = time.time() - start
        text = getattr(resp, "text", None) or ""
        return {"enabled": True, "model": model, "elapsed_sec": round(elapsed, 2), "summary": text}
    except Exception as exc:  # pragma: no cover - network dependent
        logger.debug("Gemini call error: %s", exc)
        return {"enabled": True, "error": str(exc)}


def parse_llm_json(text: Optional[str]) -> Optional[Dict[str, Any]]:
    """Best-effort parse of JSON from LLM output, including code-fence extraction."""
    if not text or not isinstance(text, str):
        return None
    s = text.strip()
    try:
        import json
        return json.loads(s)
    except Exception:
        pass
    # Try extract from ```json ... ```
    fences = ["```json", "```JSON", "```"]
    for fence in fences:
        try:
            if fence in s:
                start = s.index(fence) + len(fence)
                end = s.rfind("```")
                if end > start:
                    candidate = s[start:end].strip()
                    import json
                    return json.loads(candidate)
        except Exception:
            continue
    return None


def build_gemini_prompt(payload: Dict[str, Any]) -> str:
    """Construct a detailed, structured prompt for forensic APK analysis with risk scoring."""
    app = payload.get("app", {})
    risk = payload.get("risk", {})
    signals = payload.get("signals", {})
    trust = payload.get("trust", {})
    forensic = payload.get("forensics", {})
    vt = (payload.get("threat_intel", {}) or {}).get("virustotal")

    def j(val: Any) -> str:
        import json
        try:
            return json.dumps(val, ensure_ascii=False, separators=(",", ":"))
        except Exception:
            return str(val)

    lines = [
        "You are a senior mobile malware analyst. Analyze the APK artifacts and produce:",
        "1) Concise risk summary",
        "2) Key indicators (top 5)",
        "3) Forensic observations (permissions/activities/intents exposure, certs)",
        "4) Confidence with reasoning",
        "5) Final risk score 0-100 (higher = riskier)",
        "6) Actionable recommendation",
        "\nContext:",
        f"App: {j(app)}",
        f"Signals: {j(signals)}",
        f"Trust: {j(trust)}",
        f"Risk (pre-LLM): {j(risk)}",
        f"Forensics: {j({k: forensic.get(k) for k in ['permissions','activities','receivers','services'] if forensic})}",
        f"Intents: {j((forensic or {}).get('intents'))}",
        f"Hashes: {j((forensic or {}).get('apk_hashes'))}",
        f"Certificates: {j((forensic or {}).get('certificates'))}",
        f"VirusTotal: {j(vt)}",
        "\nStrict output format (JSON with these keys):",
        '{"summary":"...","key_indicators":["..."],"forensic_notes":["..."],"confidence":"high|medium|low","final_risk_score":0,"recommendation":"BLOCK|REVIEW_REQUIRED|APPROVED_WITH_CAUTION|APPROVED","rationale":"..."}',
        "Only output valid JSON. Keep it concise and high-signal.",
    ]
    return "\n".join(lines)


__all__ = [
    "vt_lookup_hash",
    "vt_adjust_risk",
    "gemini_insights",
    "parse_llm_json",
    "build_gemini_prompt",
]


def integrations_status() -> Dict[str, Any]:
    """Report availability of VirusTotal and Gemini based on env and imports."""
    vt_key = bool(os.getenv("VT_API_KEY"))
    gem_key = bool(os.getenv("GEMINI_API_KEY"))
    return {
        "virustotal": {"configured": vt_key},
        "gemini": {"configured": gem_key, "library_present": genai is not None},
    }


