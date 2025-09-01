from __future__ import annotations

from typing import Any, Dict, Tuple, List
from dataclasses import asdict

from androguard.core.apk import APK
import hashlib
import tempfile
import os
import re
from datetime import datetime

from ..config import AnalyzerConfig, load_default_config
from ..models import ApkMetadata, CertificateInfo
from ..utils import clamp, normalize_trust


class ApkAnalyzer:
    """Encapsulates APK analysis pipeline with configurable policies and thresholds.

    Parameters
    ----------
    config : AnalyzerConfig, optional
        Analysis thresholds, weights, and policies. If omitted, defaults are used.
    """

    def __init__(self, config: AnalyzerConfig | None = None) -> None:
        self.config: AnalyzerConfig = config or load_default_config()

    def analyze(self, apk_bytes: bytes) -> Dict[str, Any]:
        """Run multi-modal analysis pipeline on a single APK.

        Parameters
        ----------
        apk_bytes : bytes
            Raw bytes of the APK file contents.

        Returns
        -------
        Dict[str, Any]
            Multi-modal analysis result including summary, static, behavioral, trust, consensus and recommendations.
        """
        basic = self._validate_apk_basic(apk_bytes)
        if not basic["valid"]:
            return self._error_response(basic["error"]) 

        static = self._analyze_static_enhanced(apk_bytes)
        behavioral = self._analyze_behavioral(static)
        trust = static.get("trust_verification", {})
        consensus = self._consensus(static, behavioral, trust)
        final_risk = self._final_risk(consensus, static, behavioral, trust)
        synthesis = self._final_synthesis(static, behavioral, trust, consensus, final_risk)
        return {
            "analysis_summary": {
                "status": "complete",
                "analysis_methods": ["static", "behavioral", "trust_verification", "consensus"],
                "final_verdict": final_risk["verdict"],
                "confidence": final_risk["confidence"],
                "risk_level": final_risk["risk_level"],
            },
            "static_analysis": static,
            "behavioral_analysis": behavioral,
            "trust_verification": trust,
            "consensus_analysis": consensus,
            "final_risk_assessment": final_risk,
            "recommendations": self._recommendations(final_risk),
            "final_synthesis": synthesis,
        }

    # ----- internals -----

    def _validate_apk_basic(self, apk_bytes: bytes) -> Dict[str, Any]:
        if len(apk_bytes) < 1024:
            return {"valid": False, "error": "File too small to be a valid APK"}
        if not apk_bytes.startswith(b"PK"):
            return {"valid": False, "error": "File is not a valid APK (missing ZIP header)"}
        return {"valid": True}

    def _analyze_static_enhanced(self, apk_bytes: bytes) -> Dict[str, Any]:
        temp_file = None
        try:
            temp_dir = os.getenv("TEMP") or os.getenv("TMP") or tempfile.gettempdir()
            temp_file = tempfile.NamedTemporaryFile(suffix=".apk", dir=temp_dir, delete=False)
            temp_file.write(apk_bytes)
            temp_file.flush()
            temp_file.close()

            apk = APK(temp_file.name)
            package = apk.get_package()
            label = apk.get_app_name()
            version_name = apk.get_androidversion_name()
            version_code = apk.get_androidversion_code()
            perms = apk.get_permissions() or []
            activities = apk.get_activities() or []
            services = apk.get_services() or []
            receivers = apk.get_receivers() or []
            certs = apk.get_certificates() or []

            certificates: list[CertificateInfo] = []
            primary_cert_fpr = None
            for i, cert in enumerate(certs):
                ci = self._extract_certificate_info(cert)
                ci.index = i
                if i == 0 and ci.sha256_fingerprint:
                    primary_cert_fpr = ci.sha256_fingerprint
                certificates.append(ci)

            apk_hash = hashlib.sha256(apk_bytes).hexdigest()
            apk_md5 = hashlib.md5(apk_bytes).hexdigest()

            suspicious_intents = self._extract_suspicious_intents(apk, activities, receivers)
            all_intents = self._extract_all_intents(apk, activities, receivers)

            trust = self._verify_trusted_app(
                package, primary_cert_fpr, apk_hash,
                {
                    "package": package,
                    "label": label,
                    "version_name": version_name,
                    "version_code": version_code,
                    "permissions": perms,
                    "activities": activities,
                    "services": services,
                    "receivers": receivers,
                    "certificates": [asdict(c) for c in certificates],
                    "primary_certificate_fingerprint": primary_cert_fpr,
                    "apk_sha256": apk_hash,
                    "total_permissions": len(perms),
                    "total_activities": len(activities),
                    "total_services": len(services),
                    "total_receivers": len(receivers),
                    "total_certificates": len(certificates),
                    "suspicious_intents": suspicious_intents,
                },
            )

            permission_analysis = self._analyze_permissions_context(perms, {"package": package, "label": label, "version_name": version_name, "version_code": version_code})
            suspicious_permissions = [p["permission"] for p in permission_analysis.get("suspicious_permissions", [])]

            findings = []
            suspicious_score = 0.0
            for pf in permission_analysis.get("suspicious_permissions", []):
                findings.append({
                    "type": "permission",
                    "value": pf["permission"],
                    "severity": "high" if pf.get("risk") == "high" else "medium",
                    "description": pf.get("description", ""),
                    "context": "suspicious_use",
                })
                suspicious_score += 0.25 if pf.get("risk") == "high" else 0.15
            for pf in permission_analysis.get("legitimate_permissions", []):
                findings.append({
                    "type": "permission",
                    "value": pf["permission"],
                    "severity": "info",
                    "description": f"Legitimate use: {pf.get('description', '')}",
                    "context": "legitimate_use",
                })

            suspicious_score = max(0.0, suspicious_score - permission_analysis.get("context_score", 0.0) * 0.1)

            thresholds = self.config.thresholds

            if len(activities) > thresholds.max_activities:
                findings.append({"type": "activity_count", "value": f"{len(activities)} activities", "severity": "medium", "description": "Unusually high number of activities"})
                suspicious_score += 0.1
            if len(services) > thresholds.max_services:
                findings.append({"type": "service_count", "value": f"{len(services)} services", "severity": "medium", "description": "Unusually high number of services"})
                suspicious_score += 0.1

            try:
                native_libs = apk.get_libraries() or []
                if len(native_libs) > thresholds.high_native_libs:
                    findings.append({"type": "native_libs", "value": f"{len(native_libs)} native libraries", "severity": "medium", "description": "Very high number of native libraries may indicate obfuscation or malware"})
                    suspicious_score += 0.25
                elif len(native_libs) > thresholds.medium_native_libs:
                    findings.append({"type": "native_libs", "value": f"{len(native_libs)} native libraries", "severity": "medium", "description": "High number of native libraries may indicate obfuscation or malware"})
                    suspicious_score += 0.15
            except Exception:
                native_libs = []

            try:
                strings = apk.get_strings() or []
                url_pattern = re.compile(r"https?://[^\s/$.?#].[^\s]*")
                ip_pattern = re.compile(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b")
                suspicious_strings = [s for s in strings if url_pattern.search(s) or ip_pattern.search(s)]
                if len(suspicious_strings) > 5:
                    findings.append({"type": "hardcoded_urls_ips", "value": f"{len(suspicious_strings)} suspicious strings", "severity": "high", "description": "Hardcoded URLs or IPs may indicate C2 communication"})
                    suspicious_score += 0.4
            except Exception:
                strings = []

            lib_analysis = self._analyze_native_libs(native_libs)
            if lib_analysis.get("suspicious_native_libs"):
                findings.append({"type": "suspicious_native_libs", "value": lib_analysis["suspicious_native_libs"], "severity": "high", "description": "Suspicious native libraries detected"})
            if lib_analysis.get("signals"):
                findings.append({"type": "native_lib_signals", "value": lib_analysis["signals"], "severity": "medium", "description": "Native library risk indicators"})
            suspicious_score += lib_analysis.get("score", 0.0)

            obf = self._detect_obfuscation(apk, native_libs, strings)
            if obf.get("signals"):
                findings.append({"type": "obfuscation", "value": obf["signals"], "severity": "medium", "description": "Obfuscation indicators detected"})
            suspicious_score += obf.get("score", 0.0)

            metadata = ApkMetadata(
                package=package,
                label=label,
                version_name=version_name,
                version_code=version_code,
                permissions=perms,
                activities=activities,
                services=services,
                receivers=receivers,
                certificates=certificates,
                primary_certificate_fingerprint=primary_cert_fpr,
                apk_sha256=apk_hash,
                total_permissions=len(perms),
                total_activities=len(activities),
                total_services=len(services),
                total_receivers=len(receivers),
                total_certificates=len(certificates),
                total_native_libs=len(native_libs),
                suspicious_permissions=suspicious_permissions,
            )

            return {
                "metadata": asdict(metadata),
                "findings": findings,
                "suspicious_score": clamp(suspicious_score, 0.0, 1.0),
                "trust_verification": trust,
                "permission_analysis": permission_analysis,
                "suspicious_intents": suspicious_intents,
                "all_intents": all_intents,
                "apk_hashes": {"sha256": apk_hash, "md5": apk_md5},
                "app_category": self._categorize_app(package, label, perms, suspicious_intents),
                "native_lib_analysis": lib_analysis,
                "obfuscation": obf,
            }
        finally:
            if temp_file and os.path.exists(temp_file.name):
                try:
                    os.unlink(temp_file.name)
                except Exception:
                    pass

    def _extract_certificate_info(self, cert) -> CertificateInfo:
        ci = CertificateInfo()
        try:
            ci.sha1_fingerprint = cert.sha1.hex() if hasattr(cert, "sha1") else None
            ci.sha256_fingerprint = cert.sha256.hex() if hasattr(cert, "sha256") else None
            ci.md5_fingerprint = cert.md5.hex() if hasattr(cert, "md5") else None
            ci.serial_number = str(cert.serial_number) if hasattr(cert, "serial_number") else None
            # issuer/subject/validity are best-effort in androguard
        except Exception:
            pass
        return ci

    def _analyze_permissions_context(self, permissions, app_context: Dict[str, Any]) -> Dict[str, Any]:
        analysis = {"suspicious_permissions": [], "legitimate_permissions": [], "context_score": 0.0, "risk_factors": [], "legitimate_use_cases": []}
        pc = self.config.policies.permission_contexts
        for perm in permissions:
            if perm in pc:
                info = pc[perm]
                is_legit = self._check_perm_legitimacy(perm, info, app_context) if info.get("context_check") else False
                if info.get("context_check") and is_legit:
                    analysis["legitimate_permissions"].append({"permission": perm, **{k: v for k, v in info.items() if k in ("risk", "description", "legitimate_use")}})
                    analysis["context_score"] += 0.1
                else:
                    analysis["suspicious_permissions"].append({"permission": perm, "risk": info.get("risk", "medium"), "description": info.get("description", ""), "risk_factor": "No legitimate use case detected"})
                    analysis["context_score"] -= 0.2
                    analysis["risk_factors"].append(f"Suspicious use of {perm}")
        analysis["context_score"] = clamp(0.5 + analysis["context_score"], 0.0, 1.0)
        return analysis

    def _check_perm_legitimacy(self, permission: str, info: Dict[str, Any], app_context: Dict[str, Any]) -> bool:
        package_name = (app_context.get("package") or "").lower()
        app_label = (app_context.get("label") or "").lower()
        for use_case in info.get("legitimate_use", []):
            if use_case in package_name or use_case in app_label:
                return True
        if "banking" in info.get("legitimate_use", []):
            if any(bank in package_name for bank in ["bank", "sbi", "hdfc", "icici", "axis"]):
                return True
        if "payment" in info.get("legitimate_use", []):
            if any(pay in package_name for pay in ["pay", "upi", "gpay", "phonepe"]):
                return True
        if "2fa" in info.get("legitimate_use", []):
            if any(auth in package_name for auth in ["auth", "2fa", "otp", "verification"]):
                return True
        return False

    def _verify_trusted_app(self, package_name: str, cert_fpr: str | None, apk_hash: str, apk_data: Dict[str, Any]) -> Dict[str, Any]:
        trusted = self.config.policies.trusted_apps

        def certificate_layer() -> Dict[str, Any]:
            if not cert_fpr:
                return {"verified": False, "confidence": "high", "details": "Certificate fingerprint missing"}
            if package_name in trusted:
                app = trusted[package_name]
                expected = app.get("cert_fingerprint") or app.get("certificate_sha256")
                if expected and cert_fpr:
                    def _norm(v: str) -> str:
                        return re.sub(r"[^0-9a-f]", "", str(v).lower())
                    if _norm(cert_fpr) == _norm(expected):
                        return {"verified": True, "confidence": "high", "details": f"Certificate matches {app.get('name', package_name)}"}
                return {"verified": False, "confidence": "high", "details": f"Certificate mismatch for {app.get('name', package_name)}"}
            return {"verified": False, "confidence": "medium", "details": "App not in trusted allowlist"}

        def hash_layer() -> Dict[str, Any]:
            if package_name in trusted:
                app = trusted[package_name]
                expected_hash = app.get("apk_hash") or app.get("sha256") or app.get("hash")
                if expected_hash and apk_hash and str(expected_hash).lower() == apk_hash.lower():
                    return {"verified": True, "confidence": "high", "details": "APK hash matches trusted version"}
            return {"verified": False, "confidence": "low", "details": "APK hash verification not available"}

        def signature_layer() -> Dict[str, Any]:
            certs = apk_data.get("certificates", [])
            if not certs:
                return {"verified": False, "confidence": "high", "details": "No certificates found"}
            self_signed_count = sum(1 for c in certs if c.get("self_signed"))
            total = len(certs)
            if self_signed_count == total:
                return {"verified": False, "confidence": "medium", "details": f"All {total} certificates are self-signed"}
            if self_signed_count > 0:
                return {"verified": False, "confidence": "medium", "details": f"{self_signed_count}/{total} certificates are self-signed"}
            return {"verified": True, "confidence": "medium", "details": "All certificates are properly signed"}

        def behavioral_layer() -> Dict[str, Any]:
            score = 0.0
            details = []
            suspicious_perms = apk_data.get("suspicious_permissions", [])
            if suspicious_perms:
                score -= 0.2 * len(suspicious_perms)
                details.append(f"Found {len(suspicious_perms)} suspicious permissions")
            meta = apk_data
            if meta.get("total_activities", 0) > self.config.thresholds.max_activities:
                score -= 0.1
                details.append("Excessive number of activities")
            if meta.get("total_services", 0) > self.config.thresholds.max_services:
                score -= 0.1
                details.append("Excessive number of services")
            if meta.get("total_native_libs", 0) > self.config.thresholds.high_native_libs:
                score -= 0.15
                details.append("High number of native libraries")
            score = clamp(0.5 + score, 0.0, 1.0)
            return {"verified": score >= 0.5, "score": score, "confidence": "medium", "details": "; ".join(details) if details else "No behavioral concerns detected"}

        layers = {
            "certificate": certificate_layer(),
            "hash": hash_layer(),
            "signature": signature_layer(),
            "behavioral": behavioral_layer(),
        }
        trust_score, conf = self._trust_score(layers)
        # Boost trust score when strong allowlist matches are present
        cert_ok = layers.get("certificate", {}).get("verified", False)
        hash_ok = layers.get("hash", {}).get("verified", False)
        if cert_ok and hash_ok:
            trust_score = max(trust_score, 0.95)
            conf = "high"
        elif cert_ok or hash_ok:
            trust_score = max(trust_score, 0.8)
            if conf == "low":
                conf = "medium"
        verdict = self._trust_verdict(trust_score)
        
        # Enhanced trust verification with detailed app information
        app_info = trusted.get(package_name, {})
        app_label = apk_data.get("label") or app_info.get("name") or package_name or "Unknown App"
        allowlist_details = {
            "package_name": package_name,
            "app_name": app_label,
            "category": app_info.get("category", "unknown"),
            "priority": app_info.get("priority", "unknown"),
            "description": app_info.get("description", ""),
            "version_info": app_info.get("version_info", {}),
            "legitimate_permissions": app_info.get("legitimate_permissions", []),
            "risk_justification": app_info.get("risk_justification", ""),
            "verification_status": app_info.get("verification_status", "unknown"),
            "last_verified": app_info.get("last_verified", ""),
            "certificate_fingerprint": cert_fpr or apk_data.get("primary_certificate_fingerprint", ""),
            "apk_hash": apk_hash or app_info.get("apk_hash", ""),
            "is_in_allowlist": package_name in trusted,
            "allowlist_recommendation": self._generate_allowlist_recommendation(package_name, app_info, apk_data)
        }
        
        return {
            "is_trusted": trust_score >= 0.7,
            "verdict": verdict,
            "app_name": app_label,
            "package_name": package_name,
            "description": self._verification_description(layers),
            "confidence": conf,
            "verification_layers": layers,
            "trust_score": trust_score,
            "apk_hash": apk_hash,
            "certificate_fingerprint": cert_fpr or apk_data.get("primary_certificate_fingerprint"),
            "version_name": apk_data.get("version_name"),
            "version_code": apk_data.get("version_code"),
            "allowlist_details": allowlist_details
        }

    def _generate_allowlist_recommendation(self, package_name: str, app_info: Dict[str, Any], apk_data: Dict[str, Any]) -> Dict[str, Any]:
        """Generate detailed allowlist recommendations for apps."""
        
        # Check if app is already in allowlist
        if package_name in self.config.policies.trusted_apps:
            return {
                "action": "already_allowlisted",
                "reason": "App is already present in trusted allowlist",
                "priority": app_info.get("priority", "unknown"),
                "category": app_info.get("category", "unknown"),
                "verification_status": app_info.get("verification_status", "unknown")
            }
        
        # Analyze if app should be considered for allowlist
        package_lower = package_name.lower()
        app_label = (apk_data.get("label") or apk_data.get("metadata", {}).get("label", "")).lower()
        
        # Check for high-priority categories
        high_priority_keywords = [
            "bank", "sbi", "hdfc", "icici", "axis", "pay", "upi", "gpay", "phonepe", "paytm",
            "gov", "government", "official", "aadhaar", "pan", "voter", "passport",
            "health", "medical", "doctor", "hospital", "pharmacy"
        ]
        
        for keyword in high_priority_keywords:
            if keyword in package_lower or keyword in app_label:
                return {
                    "action": "recommend_allowlist",
                    "reason": f"High-priority app category: {keyword}",
                    "priority": "high",
                    "category": self._determine_app_category(keyword),
                    "verification_status": "pending_verification",
                    "required_verification": ["certificate_verification", "permission_analysis", "behavioral_analysis"]
                }
        
        # Check for legitimate permission patterns
        suspicious_perms = apk_data.get("suspicious_permissions") or apk_data.get("metadata", {}).get("suspicious_permissions", [])
        if suspicious_perms:
            legitimate_count = 0
            for perm in suspicious_perms:
                if self._is_permission_legitimate_for_context(perm, package_name, app_label):
                    legitimate_count += 1
            
            if legitimate_count > 0 and legitimate_count / len(suspicious_perms) > 0.4:
                return {
                    "action": "consider_allowlist",
                    "reason": f"High ratio of legitimate permissions ({legitimate_count}/{len(suspicious_perms)})",
                    "priority": "medium",
                    "category": "unknown",
                    "verification_status": "pending_verification",
                    "required_verification": ["permission_analysis", "behavioral_analysis"]
                }
        
        # Check for low risk indicators
        metadata = apk_data.get("metadata", {})
        if (metadata.get("total_activities", 0) < 20 and 
            metadata.get("total_services", 0) < 15 and 
            metadata.get("total_native_libs", 0) < 10):
            return {
                "action": "consider_allowlist",
                "reason": "Low risk indicators with minimal suspicious components",
                "priority": "low",
                "category": "unknown",
                "verification_status": "pending_verification",
                "required_verification": ["behavioral_analysis", "permission_analysis"]
            }
        
        return {
            "action": "no_allowlist",
            "reason": "Does not meet allowlist criteria",
            "priority": "none",
            "category": "unknown",
            "verification_status": "not_eligible"
        }

    def _determine_app_category(self, keyword: str) -> str:
        """Determine app category based on keyword."""
        if keyword in ["bank", "sbi", "hdfc", "icici", "axis", "pay", "upi", "gpay", "phonepe", "paytm"]:
            return "banking_financial"
        elif keyword in ["gov", "government", "official", "aadhaar", "pan", "voter", "passport"]:
            return "government_official"
        elif keyword in ["health", "medical", "doctor", "hospital", "pharmacy"]:
            return "healthcare_medical"
        elif keyword in ["edu", "education", "learn", "school", "college", "university"]:
            return "education_learning"
        else:
            return "unknown"

    def _is_permission_legitimate_for_context(self, permission: str, package_name: str, app_label: str) -> bool:
        """Check if a permission is legitimate for the given app context."""
        package_lower = package_name.lower()
        app_label_lower = app_label.lower()
        
        # Banking and Financial Apps
        if any(bank in package_lower or bank in app_label_lower for bank in ["bank", "sbi", "hdfc", "icici", "axis", "pay", "upi", "gpay", "phonepe", "paytm"]):
            if permission in [
                "android.permission.SEND_SMS",
                "android.permission.RECEIVE_SMS",
                "android.permission.READ_SMS",
                "android.permission.CAMERA",
                "android.permission.ACCESS_FINE_LOCATION",
                "android.permission.ACCESS_COARSE_LOCATION",
                "android.permission.RECORD_AUDIO"
            ]:
                return True
        
        # Government and Official Apps
        if any(gov in package_lower or gov in app_label_lower for gov in ["gov", "government", "official", "aadhaar", "pan", "voter", "passport"]):
            if permission in [
                "android.permission.CAMERA",
                "android.permission.ACCESS_FINE_LOCATION",
                "android.permission.RECORD_AUDIO",
                "android.permission.READ_EXTERNAL_STORAGE",
                "android.permission.WRITE_EXTERNAL_STORAGE"
            ]:
                return True
        
        # Healthcare and Medical Apps
        if any(health in package_lower or health in app_label_lower for health in ["health", "medical", "doctor", "hospital", "pharmacy", "medicine"]):
            if permission in [
                "android.permission.CAMERA",
                "android.permission.ACCESS_FINE_LOCATION",
                "android.permission.RECORD_AUDIO",
                "android.permission.READ_CONTACTS"
            ]:
                return True
        
        return False

    def _trust_score(self, layers: Dict[str, Any]) -> Tuple[float, str]:
        weights = self.config.weights.trust_layers
        total_score = 0.0
        total_weight = 0.0
        for layer, weight in weights.items():
            if layer in layers:
                if layers[layer].get("verified"):
                    total_score += weight
                total_weight += weight
        trust_score = total_score / total_weight if total_weight > 0 else 0.0
        if trust_score >= 0.8:
            confidence = "high"
        elif trust_score >= 0.6:
            confidence = "medium"
        else:
            confidence = "low"
        return trust_score, confidence

    def _trust_verdict(self, trust_score: float) -> str:
        if trust_score >= 0.8:
            return "genuine"
        if trust_score >= 0.6:
            return "likely_genuine"
        if trust_score >= 0.4:
            return "suspicious"
        if trust_score >= 0.2:
            return "likely_fake"
        return "fake"

    def _verification_description(self, layers: Dict[str, Any]) -> str:
        parts = []
        for layer, result in layers.items():
            if result.get("verified"):
                parts.append(f"✅ {layer.title()} verification passed")
            else:
                parts.append(f"❌ {layer.title()} verification failed")
        return "; ".join(parts) if parts else "Verification incomplete"

    def _analyze_native_libs(self, native_libs: List[str]) -> Dict[str, Any]:
        suspicious = []
        signals = []
        score = 0.0
        bad_patterns = [r"frida", r"substrate", r"xposed", r"hook", r"cheat", r"root", r"magisk"]
        packer_patterns = [r"protector", r"pack", r"obfus", r"guard", r"sec", r"shield"]
        for lib in native_libs:
            name = str(lib).lower()
            if any(re.search(p, name) for p in bad_patterns):
                suspicious.append(lib)
                score += 0.25
            if any(re.search(p, name) for p in packer_patterns):
                signals.append(lib)
                score += 0.1
        return {"suspicious_native_libs": suspicious, "signals": signals, "score": clamp(score, 0.0, 0.6)}

    def _detect_obfuscation(self, apk: APK, native_libs: List[str], strings: List[str]) -> Dict[str, Any]:
        signals = []
        score = 0.0
        try:
            classes = apk.get_classes_names() or []
        except Exception:
            classes = []
        short_weird = sum(1 for c in classes if "/" in c and 0 < len(c.split("/")[-1]) <= 2)
        if short_weird > 50:
            signals.append("short_class_names")
            score += 0.2
        digit_heavy = sum(1 for c in classes if sum(ch.isdigit() for ch in c) >= 4)
        if digit_heavy > 50:
            signals.append("digit_heavy_classes")
            score += 0.15
        lib_packed = any(re.search(r"(pack|obfus|guard|sec)", str(l).lower()) for l in native_libs)
        if lib_packed:
            signals.append("packer_like_native_libs")
            score += 0.15
        if strings:
            random_like = sum(1 for s in strings if len(s) >= 12 and re.search(r"[A-Za-z0-9+/]{12,}", s))
            if random_like > 100:
                signals.append("random_like_strings")
                score += 0.1
        return {"signals": signals, "score": clamp(score, 0.0, 0.5)}

    def _categorize_app(self, package: str, label: str, permissions: List[str], suspicious_intents: List[str]) -> str:
        text = f"{package} {label}".lower()
        intent_text = " ".join(suspicious_intents).lower()
        categories = [
            ("banking_financial", ["bank", "upi", "pay", "gpay", "phonepe", "paytm", "wallet", "finance"]),
            ("government_official", ["gov", "government", "official", "aadhaar", "passport", "pan", "voter"]),
            ("healthcare_medical", ["health", "medical", "doctor", "hospital", "pharmacy"]),
            ("education_learning", ["edu", "education", "school", "college", "university", "learn"]),
            ("social_communication", ["chat", "message", "social", "whatsapp", "telegram", "instagram", "facebook"]),
            ("shopping_commerce", ["shop", "cart", "order", "ecom", "e-comm", "store"]),
            ("media_entertainment", ["music", "video", "movie", "stream", "tv", "player"]),
        ]
        for cat, kws in categories:
            if any(k in text or k in intent_text for k in kws):
                return cat
        perms = set(permissions or [])
        if {"android.permission.SEND_SMS", "android.permission.RECEIVE_SMS"} & perms and ("upi" in intent_text or "pay" in intent_text):
            return "banking_financial"
        if "android.permission.RECORD_AUDIO" in perms and ("learn" in text or "edu" in text):
            return "education_learning"
        return "unknown"

    def _final_synthesis(self, static_analysis: Dict[str, Any], behavioral_analysis: Dict[str, Any], trust: Dict[str, Any], consensus: Dict[str, Any], final_risk: Dict[str, Any]) -> Dict[str, Any]:
        category = static_analysis.get("app_category", "unknown")
        trust_verdict = trust.get("verdict", "unknown")
        verdict = final_risk.get("verdict", "REVIEW_REQUIRED")
        confidence = final_risk.get("confidence", "medium")
        reasons = []
        if trust_verdict in ("genuine", "likely_genuine"):
            reasons.append("trusted_source")
        if static_analysis.get("suspicious_score", 0.0) > 0.7:
            reasons.append("high_static_risk")
        if behavioral_analysis.get("behavioral_score", 0.0) > 0.7:
            reasons.append("strong_behavioral_indicators")
        if behavioral_analysis.get("intent_anomalies", 0) > 0:
            reasons.append("suspicious_intents")
        if static_analysis.get("obfuscation", {}).get("signals"):
            reasons.append("obfuscation_detected")
        action = {
            "BLOCKED": "Do not install",
            "REVIEW_REQUIRED": "Manual review required",
            "APPROVED_WITH_CAUTION": "Install with monitoring",
            "APPROVED": "Safe to install",
        }.get(verdict, "Manual review required")
        summary = {
            "verdict": verdict,
            "confidence": confidence,
            "category": category,
            "action": action,
            "reasons": reasons,
            "consensus_score": consensus.get("consensus_score", 0.0),
        }
        return summary

    def _extract_suspicious_intents(self, apk: APK, activities: List[str], receivers: List[str]) -> List[str]:
        suspicious_schemes = {"upi": True, "chrome": True, "bank": True, "pay": True, "intent": True}
        suspicious = []
        for component in activities + receivers:
            filters = apk.get_intent_filters("activity" if component in activities else "receiver", component)
            for f in filters.get("action", []) + filters.get("category", []):
                if any(s in f.lower() for s in suspicious_schemes):
                    suspicious.append(f)
        return list(set(suspicious))

    def _extract_all_intents(self, apk: APK, activities: List[str], receivers: List[str]) -> Dict[str, Any]:
        intents: Dict[str, Any] = {"activities": {}, "receivers": {}}
        for a in activities:
            try:
                filters = apk.get_intent_filters("activity", a)
                if filters:
                    intents["activities"][a] = {
                        "action": filters.get("action", []),
                        "category": filters.get("category", []),
                        "data": filters.get("data", []),
                    }
            except Exception:
                continue
        for r in receivers:
            try:
                filters = apk.get_intent_filters("receiver", r)
                if filters:
                    intents["receivers"][r] = {
                        "action": filters.get("action", []),
                        "category": filters.get("category", []),
                        "data": filters.get("data", []),
                    }
            except Exception:
                continue
        return intents

    def _analyze_behavioral(self, static_analysis: Dict[str, Any]) -> Dict[str, Any]:
        meta = static_analysis.get("metadata", {})
        findings = []
        behavioral_score = 0.0
        permissions = set(meta.get("permissions", []))
        attack_vectors = {
            "data_theft": {
                "perms": {"android.permission.READ_CONTACTS", "android.permission.READ_SMS", "android.permission.READ_EXTERNAL_STORAGE"},
                "threshold": 2,
                "score": 0.3,
                "severity": "high",
                "desc": "potential data theft"
            },
            "surveillance": {
                "perms": {"android.permission.CAMERA", "android.permission.RECORD_AUDIO", "android.permission.ACCESS_FINE_LOCATION"},
                "threshold": 2,
                "score": 0.3,
                "severity": "high",
                "desc": "potential surveillance"
            },
            "communication_interception": {
                "perms": {"android.permission.READ_SMS", "android.permission.RECEIVE_SMS", "android.permission.SEND_SMS"},
                "threshold": 2,
                "score": 0.3,
                "severity": "high",
                "desc": "potential communication interception"
            },
            "system_control": {
                "perms": {"android.permission.SYSTEM_ALERT_WINDOW", "android.permission.BIND_ACCESSIBILITY_SERVICE"},
                "threshold": 1,
                "score": 0.3,
                "severity": "high",
                "desc": "potential system control"
            },
            "network_surveillance": {
                "perms": {"android.permission.INTERNET", "android.permission.ACCESS_FINE_LOCATION", "android.permission.ACCESS_NETWORK_STATE"},
                "threshold": 2,
                "score": 0.25,
                "severity": "medium",
                "desc": "potential network-based surveillance"
            },
        }
        for vector, info in attack_vectors.items():
            matching = [p for p in info["perms"] if p in permissions]
            if len(matching) >= info["threshold"]:
                behavioral_score += info["score"]
                findings.append({"type": "attack_vector", "value": vector, "severity": info["severity"], "description": f"Multiple permissions indicate {info['desc']}", "permissions": matching})

        thresholds = self.config.thresholds
        if meta.get("total_activities", 0) > thresholds.max_activities + 10:
            behavioral_score += 0.2
            findings.append({"type": "component_behavior", "value": "excessive_activities", "severity": "medium", "description": "Extremely high number of activities"})
        if meta.get("total_services", 0) > thresholds.max_services + 5:
            behavioral_score += 0.2
            findings.append({"type": "component_behavior", "value": "excessive_services", "severity": "medium", "description": "Extremely high number of services"})

        suspicious_intents = static_analysis.get("suspicious_intents", [])
        if suspicious_intents:
            behavioral_score += 0.4
            findings.append({"type": "intent_phishing", "value": suspicious_intents, "severity": "high", "description": "Suspicious intent schemes detected, possible phishing"})

        return {
            "behavioral_score": clamp(behavioral_score, 0.0, 1.0),
            "findings": findings,
            "attack_vectors_detected": len([f for f in findings if f["type"] == "attack_vector"]),
            "component_anomalies": len([f for f in findings if f["type"] == "component_behavior"]),
            "intent_anomalies": len(suspicious_intents),
        }

    def _consensus(self, static_analysis: Dict[str, Any], behavioral_analysis: Dict[str, Any], trust_verification: Dict[str, Any]) -> Dict[str, Any]:
       
        static_score = float(static_analysis.get("suspicious_score", 0.0) or 0.0)
        behavioral_score = float(behavioral_analysis.get("behavioral_score", 0.0) or 0.0)
        trust_score = float(trust_verification.get("trust_score", 0.0) or 0.0)
        normalized_trust = normalize_trust(trust_score)

        # Intent anomaly factor (scaled and capped)
        intent_anomalies = int(behavioral_analysis.get("intent_anomalies", 0) or 0)
        intent_factor = clamp(intent_anomalies / 5.0, 0.0, 1.0)

        # Component penalty based on exceeding thresholds significantly
        meta = static_analysis.get("metadata", {})
        thresholds = self.config.thresholds
        activities_over = max(0, int(meta.get("total_activities", 0)) - thresholds.max_activities)
        services_over = max(0, int(meta.get("total_services", 0)) - thresholds.max_services)
        component_penalty = 0.0
        if activities_over > 0:
            component_penalty += clamp(activities_over / 80.0, 0.0, 0.3)
        if services_over > 0:
            component_penalty += clamp(services_over / 50.0, 0.0, 0.2)
        component_penalty = clamp(component_penalty, 0.0, 0.25)

        # Balanced weights with trust being most important
        w_static = 0.25
        w_behavioral = 0.25
        w_trust = 0.45  # Trust is most critical for safety
        w_intents = 0.05
        # component_penalty is additive up to +0.25

        raw_score = (
            static_score * w_static
            + behavioral_score * w_behavioral
            + normalized_trust * w_trust
            + intent_factor * w_intents
            + component_penalty
        )
        consensus_score = clamp(raw_score, 0.0, 1.0)

        factors: list[str] = []
        if static_score >= 0.6:
            factors.append("Elevated static risk indicators")
        if behavioral_score >= 0.6:
            factors.append("Strong behavioral risk signals")
        if normalized_trust >= 0.6:
            factors.append("Low trustworthiness of source")
        if intent_factor >= 0.5:
            factors.append("Multiple suspicious intent patterns")
        if component_penalty >= 0.2:
            factors.append("Excessive app components compared to norms")

        strong_factor_count = len(factors)
        consensus_conf = "high" if strong_factor_count >= 3 else ("medium" if strong_factor_count >= 1 else "low")

        return {
            "consensus_score": consensus_score,
            "confidence": consensus_conf,
            "confidence_factors": factors,
            "method_scores": {
                "static": static_score,
                "behavioral": behavioral_score,
                "trust": trust_score,
                "normalized_trust": normalized_trust,
                "intent_factor": intent_factor,
                "component_penalty": component_penalty,
            },
            "weights": {
                "static": w_static,
                "behavioral": w_behavioral,
                "trust_inverse": w_trust,
                "intents": w_intents,
                "component_penalty_max": 0.25,
            },
        }

    def _final_risk(self, consensus: Dict[str, Any], static_analysis: Dict[str, Any], behavioral_analysis: Dict[str, Any], trust_verification: Dict[str, Any]) -> Dict[str, Any]:
        s = consensus["consensus_score"]
        trust_verdict = trust_verification.get("verdict", "unknown")
        if s >= 0.8:
            risk_level = "CRITICAL"; verdict = "BLOCKED"
        elif s >= 0.6:
            risk_level = "HIGH"; verdict = "BLOCKED" if trust_verdict == "fake" else "REVIEW_REQUIRED"
        elif s >= 0.4:
            risk_level = "MEDIUM"; verdict = "REVIEW_REQUIRED"
        elif s >= 0.2:
            risk_level = "LOW"; verdict = "APPROVED_WITH_CAUTION"
        else:
            risk_level = "MINIMAL"; verdict = "APPROVED"
        if trust_verdict == "genuine":
            verdict = "APPROVED"; risk_level = "MINIMAL"
        elif trust_verdict == "fake":
            verdict = "BLOCKED"; risk_level = "CRITICAL"
        return {
            "verdict": verdict,
            "risk_level": risk_level,
            "confidence": consensus["confidence"],
            "consensus_score": s,
            "trust_verdict": trust_verdict,
            "analysis_methods": ["static", "behavioral", "trust_verification", "consensus"],
        }

    def _recommendations(self, risk: Dict[str, Any]) -> Dict[str, Any]:
        verdict = risk["verdict"]
        confidence = risk["confidence"]
        rec = {"immediate_action": "", "user_guidance": "", "technical_details": "", "monitoring_required": False}
        if verdict == "BLOCKED":
            rec.update({"immediate_action": "BLOCK: Do not install this app under any circumstances", "user_guidance": "This app has been identified as malicious or fake", "technical_details": "Multiple security indicators point to high risk", "monitoring_required": False})
        elif verdict == "REVIEW_REQUIRED":
            rec.update({"immediate_action": "REVIEW: Manual security review required before installation", "user_guidance": "This app shows concerning security indicators", "technical_details": "Security analysis indicates potential risks", "monitoring_required": True})
        elif verdict == "APPROVED_WITH_CAUTION":
            rec.update({"immediate_action": "APPROVE WITH CAUTION: Install but monitor behavior", "user_guidance": "This app appears safe but has some concerning indicators", "technical_details": "Low to medium risk indicators detected", "monitoring_required": True})
        elif verdict == "APPROVED":
            rec.update({"immediate_action": "APPROVE: Safe to install", "user_guidance": "This app appears safe based on security analysis", "technical_details": "No significant security risks detected", "monitoring_required": False})
        if confidence == "low":
            rec["user_guidance"] += " (Low confidence in analysis - proceed with extra caution)"
        return rec

    def _error_response(self, error: str) -> Dict[str, Any]:
        return {"analysis_summary": {"status": "error", "error": error}, "static_analysis": None, "behavioral_analysis": None, "trust_verification": None, "consensus_analysis": None, "final_risk_assessment": None, "recommendations": None}


