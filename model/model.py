from typing import Dict, List, Tuple

def predict(features: Dict[str, any]) -> Tuple[float, Dict[str, any]]:
    base_score = 0.0
    confidence_factors: List[str] = []
    uncertainty_factors: List[str] = []

    trust_verification = features.get("trust_verification", {})
    is_trusted = trust_verification.get("is_trusted", False)
    verdict = trust_verification.get("verdict", "unknown")
    trust_score = trust_verification.get("trust_score", 0.0)

    if is_trusted and verdict == "genuine":
        base_score = max(0.0, base_score - 0.7)
        confidence_factors.append("App verified as genuine from trusted allowlist")
    elif verdict == "fake":
        base_score = min(1.0, base_score + 0.6)
        confidence_factors.append("App detected as fake from trusted allowlist")
    elif verdict == "likely_genuine":
        base_score = max(0.0, base_score - 0.5)
        confidence_factors.append("App likely genuine based on trust verification")
    elif verdict == "suspicious":
        base_score = min(1.0, base_score + 0.25)
        confidence_factors.append("App marked as suspicious by trust verification")

    suspicious_score = features.get("suspicious_score", 0.0)
    base_score += suspicious_score

    metadata = features.get("metadata", {})
    total_perms = metadata.get("total_permissions", 0)
    suspicious_perms = metadata.get("suspicious_permissions", [])

    if suspicious_perms:
        legitimate_use_count = 0
        allowlist_recommendations = []

        for perm in suspicious_perms:
            legitimacy_result = is_permission_legitimate_for_app(perm, metadata)
            if legitimacy_result["is_legitimate"]:
                legitimate_use_count += 1
                if legitimacy_result["should_allowlist"]:
                    allowlist_recommendations.append({
                        "permission": perm,
                        "reason": legitimacy_result["reason"],
                        "app_category": legitimacy_result["app_category"],
                        "confidence": legitimacy_result["confidence"]
                    })

        if legitimate_use_count > 0:
            base_score = max(0.0, base_score - (legitimate_use_count * 0.12))
            confidence_factors.append(f"{legitimate_use_count} suspicious permissions have legitimate use cases")

            if allowlist_recommendations:
                confidence_factors.append(f"App may qualify for allowlist based on {len(allowlist_recommendations)} legitimate permissions")
        else:
            base_score = min(1.0, base_score + (len(suspicious_perms) * 0.18))
            confidence_factors.append(f"Found {len(suspicious_perms)} truly suspicious permissions")

    total_activities = metadata.get("total_activities", 0)
    total_services = metadata.get("total_services", 0)

    if total_activities > 40:
        base_score = min(1.0, base_score + 0.25)
        confidence_factors.append(f"Excessive activities ({total_activities})")
    elif total_activities > 30:
        base_score = min(1.0, base_score + 0.15)
        confidence_factors.append(f"High number of activities ({total_activities})")
    elif total_activities > 20:
        base_score = min(1.0, base_score + 0.08)
        confidence_factors.append(f"Moderately high activities ({total_activities})")

    if total_services > 30:
        base_score = min(1.0, base_score + 0.25)
        confidence_factors.append(f"Excessive services ({total_services})")
    elif total_services > 25:
        base_score = min(1.0, base_score + 0.15)
        confidence_factors.append(f"High number of services ({total_services})")
    elif total_services > 15:
        base_score = min(1.0, base_score + 0.08)
        confidence_factors.append(f"Moderately high services ({total_services})")

    certificates = metadata.get("certificates", [])
    if certificates:
        expired_certs = 0
        self_signed_certs = 0
        valid_certs = 0

        for cert in certificates:
            if cert.get("validity", {}).get("not_after"):
                try:
                    from datetime import datetime
                    expiry_date = datetime.fromisoformat(cert["validity"]["not_after"])
                    if expiry_date < datetime.now():
                        expired_certs += 1
                    else:
                        valid_certs += 1
                except:
                    pass

            issuer = cert.get("issuer", {})
            subject = cert.get("subject", {})
            if issuer and subject and issuer == subject:
                self_signed_certs += 1

        if expired_certs > 0:
            base_score = min(1.0, base_score + (expired_certs * 0.35))
            confidence_factors.append(f"Expired certificates ({expired_certs})")
        if self_signed_certs > 0:
            base_score = min(1.0, base_score + (self_signed_certs * 0.25))
            confidence_factors.append(f"Self-signed certificates ({self_signed_certs})")
        if valid_certs > 0:
            base_score = max(0.0, base_score - (valid_certs * 0.1))
            confidence_factors.append(f"Valid certificates found ({valid_certs})")

    total_native_libs = metadata.get("total_native_libs", 0)
    if total_native_libs > 25:
        base_score = min(1.0, base_score + 0.3)
        confidence_factors.append(f"Very high number of native libraries ({total_native_libs})")
    elif total_native_libs > 20:
        base_score = min(1.0, base_score + 0.2)
        confidence_factors.append(f"High number of native libraries ({total_native_libs})")
    elif total_native_libs > 15:
        base_score = min(1.0, base_score + 0.1)
        confidence_factors.append(f"Moderately high native libraries ({total_native_libs})")

    package_name = metadata.get("package", "").lower()
    app_label = metadata.get("label", "").lower()

    allowlist_eligibility = check_allowlist_eligibility(package_name, app_label, metadata)
    if allowlist_eligibility["eligible"]:
        base_score = max(0.0, base_score - 0.2)
        confidence_factors.append(f"App may qualify for allowlist: {allowlist_eligibility['reason']}")

    final_score = min(1.0, max(0.0, base_score))
    confidence_level, uncertainty_reasons = calculate_confidence_level(
        final_score, trust_score, len(confidence_factors), metadata
    )

    explanation = generate_enhanced_explanation(
        final_score, confidence_factors, uncertainty_reasons, trust_verification, allowlist_eligibility
    )

    return float(final_score), {
        "reason": explanation["summary"],
        "factors": confidence_factors,
        "confidence": confidence_level,
        "uncertainty_reasons": uncertainty_reasons,
        "trust_verification": trust_verification,
        "detailed_analysis": explanation["detailed"],
        "allowlist_recommendations": allowlist_eligibility
    }

def is_permission_legitimate_for_app(permission: str, metadata: dict) -> dict:
    package_name = metadata.get("package", "").lower()
    app_label = metadata.get("label", "").lower()

    if any(bank in package_name or bank in app_label for bank in ["bank", "sbi", "hdfc", "icici", "axis", "pay", "upi", "gpay", "phonepe", "paytm"]):
        if permission in [
            "android.permission.SEND_SMS",
            "android.permission.RECEIVE_SMS", 
            "android.permission.READ_SMS",
            "android.permission.CAMERA",
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.ACCESS_COARSE_LOCATION",
            "android.permission.RECORD_AUDIO"
        ]:
            return {
                "is_legitimate": True,
                "should_allowlist": True,
                "reason": "Legitimate banking/payment app functionality",
                "app_category": "banking_financial",
                "confidence": "high"
            }

    if any(gov in package_name or gov in app_label for gov in ["gov", "government", "official", "aadhaar", "pan", "voter", "passport"]):
        if permission in [
            "android.permission.CAMERA",
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.RECORD_AUDIO",
            "android.permission.READ_EXTERNAL_STORAGE"
        ]:
            return {
                "is_legitimate": True,
                "should_allowlist": True,
                "reason": "Official government app functionality",
                "app_category": "government_official",
                "confidence": "high"
            }

    if any(health in package_name or health in app_label for health in ["health", "medical", "doctor", "hospital", "pharmacy", "medicine"]):
        if permission in [
            "android.permission.CAMERA",
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.RECORD_AUDIO"
        ]:
            return {
                "is_legitimate": True,
                "should_allowlist": True,
                "reason": "Healthcare app functionality",
                "app_category": "healthcare_medical",
                "confidence": "medium"
            }

    if any(edu in package_name or edu in app_label for edu in ["edu", "education", "learn", "school", "college", "university", "course"]):
        if permission in [
            "android.permission.CAMERA",
            "android.permission.RECORD_AUDIO",
            "android.permission.ACCESS_FINE_LOCATION"
        ]:
            return {
                "is_legitimate": True,
                "should_allowlist": False,
                "reason": "Educational app functionality",
                "app_category": "education_learning",
                "confidence": "medium"
            }

    if any(social in package_name or social in app_label for social in ["social", "chat", "message", "whatsapp", "telegram", "instagram", "facebook"]):
        if permission in [
            "android.permission.CAMERA",
            "android.permission.RECORD_AUDIO",
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.READ_CONTACTS"
        ]:
            return {
                "is_legitimate": True,
                "should_allowlist": False,
                "reason": "Social media app functionality",
                "app_category": "social_communication",
                "confidence": "medium"
            }

    return {
        "is_legitimate": False,
        "should_allowlist": False,
        "reason": "No legitimate use case identified",
        "app_category": "unknown",
        "confidence": "low"
    }

def check_allowlist_eligibility(package_name: str, app_label: str, metadata: dict) -> dict:
    high_priority_keywords = [
        "bank", "sbi", "hdfc", "icici", "axis", "pay", "upi", "gpay", "phonepe", "paytm",
        "gov", "government", "official", "aadhaar", "pan", "voter", "passport",
        "health", "medical", "doctor", "hospital", "pharmacy"
    ]

    for keyword in high_priority_keywords:
        if keyword in package_name or keyword in app_label:
            return {
                "eligible": True,
                "priority": "high",
                "reason": f"High-priority app category: {keyword}",
                "recommended_allowlist": True,
                "confidence": "high"
            }

    suspicious_perms = metadata.get("suspicious_permissions", [])
    legitimate_perms = 0

    for perm in suspicious_perms:
        result = is_permission_legitimate_for_app(perm, metadata)
        if result["is_legitimate"]:
            legitimate_perms += 1

    if suspicious_perms and legitimate_perms / len(suspicious_perms) > 0.5:
        return {
            "eligible": True,
            "priority": "medium",
            "reason": f"High ratio of legitimate permissions ({legitimate_perms}/{len(suspicious_perms)})",
            "recommended_allowlist": True,
            "confidence": "medium"
        }

    total_activities = metadata.get("total_activities", 0)
    total_services = metadata.get("total_services", 0)
    total_native_libs = metadata.get("total_native_libs", 0)

    if (total_activities < 20 and total_services < 15 and total_native_libs < 10):
        return {
            "eligible": True,
            "priority": "low",
            "reason": "Low risk indicators with minimal suspicious components",
            "recommended_allowlist": False,
            "confidence": "low"
        }

    return {
        "eligible": False,
        "priority": "none",
        "reason": "Does not meet allowlist criteria",
        "recommended_allowlist": False,
        "confidence": "low"
    }

def calculate_confidence_level(ml_score: float, trust_score: float, confidence_factors_count: int, metadata: dict) -> tuple:
    confidence_score = 0.0
    uncertainty_reasons = []
    if trust_score >= 0.8:
        confidence_score += 0.4
    elif trust_score >= 0.6:
        confidence_score += 0.3
    elif trust_score >= 0.4:
        confidence_score += 0.2
    else:
        confidence_score += 0.1
        uncertainty_reasons.append("Low trust verification confidence")
    if metadata.get("total_certificates", 0) > 0:
        confidence_score += 0.2
    else:
        uncertainty_reasons.append("No certificate information available")
    if metadata.get("total_permissions", 0) > 0:
        confidence_score += 0.2
    else:
        uncertainty_reasons.append("No permission information available")
    if confidence_factors_count >= 5:
        confidence_score += 0.2
    elif confidence_factors_count >= 3:
        confidence_score += 0.1
    else:
        uncertainty_reasons.append("Limited analysis factors available")
    confidence_score = min(1.0, confidence_score)
    if confidence_score >= 0.8:
        confidence_level = "high"
    elif confidence_score >= 0.6:
        confidence_level = "medium"
    else:
        confidence_level = "low"
    return confidence_level, uncertainty_reasons

def generate_enhanced_explanation(score: float, confidence_factors: list, uncertainty_reasons: list, trust_verification: dict, allowlist_eligibility: dict) -> dict:
    if score >= 0.8:
        risk_category = "HIGH RISK"
        risk_description = "This app shows strong indicators of being malicious or fake"
    elif score >= 0.6:
        risk_category = "MEDIUM-HIGH RISK"
        risk_description = "This app shows concerning indicators and should be treated with caution"
    elif score >= 0.4:
        risk_category = "MEDIUM RISK"
        risk_description = "This app shows some concerning indicators but may be legitimate"
    elif score >= 0.2:
        risk_category = "LOW-MEDIUM RISK"
        risk_description = "This app shows few concerning indicators and is likely safe"
    else:
        risk_category = "LOW RISK"
        risk_description = "This app shows minimal concerning indicators and appears safe"
    if confidence_factors:
        summary = f"{risk_category}: {risk_description}. Key factors: {'; '.join(confidence_factors[:3])}"
    else:
        summary = f"{risk_category}: {risk_description}. No specific risk factors identified."
    detailed = {
        "risk_category": risk_category,
        "risk_description": risk_description,
        "confidence_factors": confidence_factors,
        "uncertainty_reasons": uncertainty_reasons,
        "trust_verification_status": trust_verification.get("verdict", "unknown"),
        "recommendation": generate_recommendation(score, trust_verification),
        "allowlist_eligibility": allowlist_eligibility
    }
    return {"summary": summary, "detailed": detailed}

def generate_recommendation(score: float, trust_verification: dict) -> str:
    verdict = trust_verification.get("verdict", "unknown")
    if verdict == "genuine":
        return "APPROVED: This app has been verified as genuine through trusted sources"
    elif verdict == "fake":
        return "BLOCKED: This app has been identified as fake and should not be installed"
    elif verdict == "likely_genuine":
        return "APPROVED WITH CAUTION: This app appears genuine but verify the source"
    elif verdict == "suspicious":
        return "REVIEW REQUIRED: This app shows suspicious indicators and needs manual review"
    elif score >= 0.8:
        return "BLOCKED: High risk of being malicious or fake"
    elif score >= 0.6:
        return "REVIEW REQUIRED: Medium-high risk, manual review recommended"
    elif score >= 0.4:
        return "APPROVED WITH MONITORING: Medium risk, monitor for suspicious behavior"
    else:
        return "APPROVED: Low risk, appears safe for installation"
