from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, Any, List, Optional


@dataclass
class CertificateInfo:
    sha1_fingerprint: Optional[str] = None
    sha256_fingerprint: Optional[str] = None
    md5_fingerprint: Optional[str] = None
    serial_number: Optional[str] = None
    issuer: Dict[str, str] = field(default_factory=dict)
    subject: Dict[str, str] = field(default_factory=dict)
    validity: Dict[str, str] = field(default_factory=dict)
    self_signed: bool = False
    index: Optional[int] = None


@dataclass
class ApkMetadata:
    package: str
    label: str
    version_name: Optional[str]
    version_code: Optional[str]
    permissions: List[str]
    activities: List[str]
    services: List[str]
    receivers: List[str]
    certificates: List[CertificateInfo]
    primary_certificate_fingerprint: Optional[str]
    apk_sha256: str
    total_permissions: int
    total_activities: int
    total_services: int
    total_receivers: int
    total_certificates: int
    total_native_libs: int
    suspicious_permissions: List[str]


@dataclass
class PermissionFinding:
    type: str
    value: str
    severity: str
    description: str
    context: str


@dataclass
class ScoreResult:
    score: float
    confidence: str
    explanation: Dict[str, Any]


