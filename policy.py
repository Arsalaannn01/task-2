"""Pure policy decision point. Only trusted, resolved attributes belong here."""
from dataclasses import dataclass

VERSION = "1.0"


@dataclass(frozen=True)
class Subject:
    tenant: str
    regions: tuple[str, ...]
    domains: tuple[str, ...]
    clearance: int
    detailed: bool
    active: bool = True


@dataclass(frozen=True)
class Resource:
    domain: str
    sensitivity: int
    measure: str


@dataclass(frozen=True)
class Environment:
    mfa: bool = True
    managed: bool = True


@dataclass(frozen=True)
class Request:
    identity: str
    tenant: str
    table: str
    action: str
    environment: Environment = Environment()


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str
    regions: tuple[str, ...] = ()


def evaluate(request: Request, subject: Subject | None,
             resource: Resource | None) -> Decision:
    """First failed condition wins. Only explicitly supported actions pass."""
    if subject is None or subject.active is not True:
        return Decision(False, "inactive_or_unknown")
    if not subject.tenant or request.tenant != subject.tenant:
        return Decision(False, "tenant_mismatch")
    if resource is None:
        return Decision(False, "unknown_resource")
    if request.action not in ("summary", "read"):
        return Decision(False, "unsupported_action")
    if request.environment.mfa is not True:
        return Decision(False, "mfa_required")
    if resource.domain not in subject.domains:
        return Decision(False, "domain_restricted")
    if subject.clearance < resource.sensitivity:
        return Decision(False, "insufficient_clearance")
    if not subject.regions:
        return Decision(False, "no_regions")
    if request.action == "read" and subject.detailed is not True:
        return Decision(False, "summary_only")
    if (request.action == "read" or resource.sensitivity >= 3) and (
        request.environment.managed is not True
    ):
        return Decision(False, "managed_device_required")
    return Decision(True, "attributes_match", subject.regions)
