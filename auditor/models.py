"""Structures de données partagées."""
from dataclasses import dataclass, field


@dataclass
class Finding:
    """Une faiblesse détectée."""
    category: str
    control: str
    message: str
    lost: float
    severity: str          # haute, moyenne, faible
    recommendation: str


@dataclass
class SiteResult:
    """Résultat de l'audit d'un site."""
    target: str
    evaluated: bool = True
    score: int | None = None
    grade: str | None = None
    normalized: bool = False
    cap_reason: str = ""
    error: str = ""
    categories: dict = field(default_factory=dict)
    findings: list = field(default_factory=list)
    notes: list = field(default_factory=list)
    certificate: dict = field(default_factory=dict)
    tls_versions: dict = field(default_factory=dict)
    cipher: str = ""
