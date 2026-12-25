from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from typing import Any, Sequence


class ProtectedOperation(StrEnum):
    READ_MEMORY = "READ_MEMORY"
    WRITE_MEMORY = "WRITE_MEMORY"
    EXPORT_ARCHIVE = "EXPORT_ARCHIVE"
    IMPORT_ARCHIVE = "IMPORT_ARCHIVE"
    EXECUTE_TOOL = "EXECUTE_TOOL"
    RELEASE_CONTEXT = "RELEASE_CONTEXT"
    CALL_PROVIDER = "CALL_PROVIDER"
    WORKSPACE_LIST = "WORKSPACE_LIST"
    WORKSPACE_READ = "WORKSPACE_READ"
    WORKSPACE_ANALYZE = "WORKSPACE_ANALYZE"
    WORKSPACE_REPO_STATUS = "WORKSPACE_REPO_STATUS"
    REGISTER_BOUNDARY = "REGISTER_BOUNDARY"
    ISSUE_DELEGATION = "ISSUE_DELEGATION"
    REVOKE_DELEGATION = "REVOKE_DELEGATION"


@dataclass(frozen=True)
class IdentityContext:
    identity_id: str
    device_id: str | None = None
    verified: bool = False
    hardware_backed: bool = False
    """
    True only when the backing trust material resides in secure hardware
    (TPM 2.0, Apple Secure Enclave, Android StrongBox, or equivalent).
    Production authority gates MUST reject requests where this is False
    when operating in a production context.
    """
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class CapabilityRecord:
    capability_id: str
    owner_identity: str
    scopes: frozenset[str]
    provider_id: str | None = None
    issuer_device: str | None = None
    expires_at: str | int | None = None
    revoked: bool = False
    parent_capability_id: str | None = None


@dataclass(frozen=True)
class OperationRequest:
    operation: ProtectedOperation | str
    identity: IdentityContext | None
    capability: Any | None = None
    parent_capability: Any | None = None
    requester_id: str = ""
    resource_id: str = ""
    model_id: str = ""
    provider_id: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def operation_name(self) -> str:
        try:
            return ProtectedOperation(self.operation).value
        except ValueError:
            return str(self.operation)


@dataclass(frozen=True)
class PolicyEvaluation:
    allowed: bool
    reason: str
    matched_rule: str | None = None


@dataclass(frozen=True)
class CapabilityVerification:
    allowed: bool
    reason_code: str
    reason: str
    capability_id: str | None = None
    scopes: tuple[str, ...] = ()


@dataclass(frozen=True)
class AuthorizationDecision:
    allowed: bool
    operation: str
    reason_code: str
    reason: str
    capability_id: str | None
    policy_hash: str
    audit_required: bool = True
    evidence_sequence: int | None = None


@dataclass(frozen=True)
class AuthorizedContextPacket:
    packet_id: str
    provider_id: str
    owner_identity: str
    capability_id: str | None
    operation: str
    policy_hash: str
    memory_context: tuple[dict[str, Any], ...]
    metadata: dict[str, Any] = field(default_factory=dict)
    authorized: bool = True
    audit_required: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "packet_id": self.packet_id,
            "provider_id": self.provider_id,
            "owner_identity": self.owner_identity,
            "capability_id": self.capability_id,
            "operation": self.operation,
            "policy_hash": self.policy_hash,
            "memory_context": [dict(item) for item in self.memory_context],
            "metadata": dict(self.metadata),
            "authorized": self.authorized,
            "audit_required": self.audit_required,
        }


class IdentityVerifier(ABC):
    @abstractmethod
    def verify_identity(
        self, identity: IdentityContext | None
    ) -> tuple[bool, str, str]:
        raise NotImplementedError


class CapabilityVerifier(ABC):
    @abstractmethod
    def verify_capability(self, request: OperationRequest) -> CapabilityVerification:
        raise NotImplementedError


class Policy(ABC):
    @property
    @abstractmethod
    def policy_hash(self) -> str:
        raise NotImplementedError

    @abstractmethod
    def evaluate(
        self,
        request: OperationRequest,
        capability: CapabilityVerification,
    ) -> PolicyEvaluation:
        raise NotImplementedError


class Evidence(ABC):
    @abstractmethod
    def record_decision(
        self, request: OperationRequest, decision: AuthorizationDecision
    ) -> int | None:
        raise NotImplementedError


class MemoryFirewall(ABC):
    @abstractmethod
    def build_context_packet(
        self,
        request: OperationRequest,
        decision: AuthorizationDecision,
        *,
        provider_id: str,
        memory_records: Sequence[Any],
    ) -> AuthorizedContextPacket:
        raise NotImplementedError


class AIProvider(ABC):
    @property
    @abstractmethod
    def provider_id(self) -> str:
        raise NotImplementedError

    @abstractmethod
    def execute(self, packet: AuthorizedContextPacket) -> dict[str, Any]:
        raise NotImplementedError


class GateOneReceiptVerifier(ABC):
    @abstractmethod
    def verify_receipt(
        self,
        *,
        receipt: dict[str, Any],
        task_envelope: dict[str, Any],
        task_payload: dict[str, Any],
        expected_task_id: str,
        expected_task_digest: str,
        expected_capability_id: str,
        expected_audience: str,
    ) -> dict[str, Any]:
        raise NotImplementedError


class AuthorityGate(ABC):
    @abstractmethod
    def authorize(self, request: OperationRequest) -> AuthorizationDecision:
        raise NotImplementedError


class DefaultAuthorityGate(AuthorityGate):
    def __init__(
        self,
        *,
        identity_verifier: IdentityVerifier,
        capability_verifier: CapabilityVerifier,
        policy: Policy,
        evidence: Evidence,
        gateone_receipt_verifier: GateOneReceiptVerifier | None = None,
    ) -> None:
        self._identity_verifier = identity_verifier
        self._capability_verifier = capability_verifier
        self._policy = policy
        self._evidence = evidence
        self._gateone_receipt_verifier = gateone_receipt_verifier

    def authorize(self, request: OperationRequest) -> AuthorizationDecision:
        operation = request.operation_name
        policy_hash = self._policy.policy_hash

        identity_allowed, identity_code, identity_reason = (
            self._identity_verifier.verify_identity(request.identity)
        )
        if not identity_allowed:
            return self._record(
                request,
                AuthorizationDecision(
                    allowed=False,
                    operation=operation,
                    reason_code=identity_code,
                    reason=identity_reason,
                    capability_id=None,
                    policy_hash=policy_hash,
                ),
            )

        capability = self._capability_verifier.verify_capability(request)
        if not capability.allowed:
            return self._record(
                request,
                AuthorizationDecision(
                    allowed=False,
                    operation=operation,
                    reason_code=capability.reason_code,
                    reason=capability.reason,
                    capability_id=capability.capability_id,
                    policy_hash=policy_hash,
                ),
            )

        gateone_ok, gateone_code, gateone_reason = self._verify_gateone_receipt(
            request, capability
        )
        if not gateone_ok:
            return self._record(
                request,
                AuthorizationDecision(
                    allowed=False,
                    operation=operation,
                    reason_code=gateone_code,
                    reason=gateone_reason,
                    capability_id=capability.capability_id,
                    policy_hash=policy_hash,
                ),
            )

        policy_decision = self._policy.evaluate(request, capability)
        if not policy_decision.allowed:
            return self._record(
                request,
                AuthorizationDecision(
                    allowed=False,
                    operation=operation,
                    reason_code="POLICY_DENIED",
                    reason=policy_decision.reason,
                    capability_id=capability.capability_id,
                    policy_hash=policy_hash,
                ),
            )

        return self._record(
            request,
            AuthorizationDecision(
                allowed=True,
                operation=operation,
                reason_code="DOWNSTREAM_ENFORCEMENT_ALLOWED",
                reason="GateOne receipt verified; downstream policy and capability checks passed. " + policy_decision.reason,
                capability_id=capability.capability_id,
                policy_hash=policy_hash,
            ),
        )

    def _verify_gateone_receipt(
        self,
        request: OperationRequest,
        capability: CapabilityVerification,
    ) -> tuple[bool, str, str]:
        metadata = request.metadata
        receipt = metadata.get("gateone_receipt")
        envelope = metadata.get("task_envelope")
        payload = metadata.get("task_payload")
        task_id = metadata.get("task_id")
        task_digest = metadata.get("task_digest")
        operation_input = metadata.get("operation_input")

        if self._gateone_receipt_verifier is None:
            return False, "GATEONE_VERIFIER_NOT_CONFIGURED", "GateOne receipt verifier is not configured"
        if not all(isinstance(value, dict) for value in (receipt, envelope, payload)):
            return False, "GATEONE_RECEIPT_REQUIRED", "A GateOne receipt, Genesis v3 envelope, and task payload are required"
        if not isinstance(task_id, str) or not task_id.strip():
            return False, "GATEONE_TASK_BINDING_INVALID", "GateOne task ID is missing"
        if not isinstance(task_digest, str) or len(task_digest) != 128 or any(ch not in "0123456789abcdef" for ch in task_digest):
            return False, "GATEONE_TASK_BINDING_INVALID", "Genesis task digest must be raw 128-character BLAKE3-512 hex"
        if not isinstance(operation_input, dict):
            return False, "GATEONE_TASK_BINDING_INVALID", "The operation input bound to the task payload is missing"

        if (
            envelope.get("schema_version") != "sovereignty.genesis.task-envelope.v3"
            or envelope.get("hash_algorithm") != "BLAKE3-512"
            or envelope.get("signature_algorithm") != "ML-DSA-87"
            or envelope.get("envelope_id") != task_id
            or envelope.get("digest") != task_digest
            or envelope.get("target") != request.resource_id
            or envelope.get("intent") != request.operation_name
            or request.identity is None
            or envelope.get("actor") != request.identity.identity_id
        ):
            return False, "GATEONE_TASK_BINDING_INVALID", "Genesis envelope does not bind this identity, operation, target, and digest"

        constraints = envelope.get("constraints")
        envelope_scopes = constraints.get("scope") if isinstance(constraints, dict) else None
        task_scope = payload.get("scope")
        if (
            not isinstance(envelope_scopes, list)
            or not envelope_scopes
            or not all(isinstance(scope, str) and scope for scope in envelope_scopes)
            or task_scope not in envelope_scopes
            or task_scope not in capability.scopes
            or payload.get("operation") != request.operation_name
            or payload.get("target") != request.resource_id
            or payload.get("capability_id") != capability.capability_id
            or payload.get("input") != operation_input
        ):
            return False, "GATEONE_TASK_PAYLOAD_BINDING_INVALID", "Task payload does not exactly bind the requested operation, target, capability, scope, and input"

        try:
            claims = self._gateone_receipt_verifier.verify_receipt(
                receipt=receipt,
                task_envelope=envelope,
                task_payload=payload,
                expected_task_id=task_id,
                expected_task_digest=task_digest,
                expected_capability_id=capability.capability_id or "",
                expected_audience="sovereignty-ai-gate",
            )
        except Exception as error:
            code = getattr(error, "code", "GATEONE_VERIFIER_UNAVAILABLE")
            return False, code, "GateOne receipt verification failed closed"

        scopes = claims.get("scopes") if isinstance(claims, dict) else None
        expires_at = claims.get("expires_at_utc") if isinstance(claims, dict) else None
        try:
            expiry = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
        except (AttributeError, TypeError, ValueError):
            expiry = None
        if (
            not isinstance(claims, dict)
            or claims.get("signature_verified") is not True
            or claims.get("hash_algorithm") != "BLAKE3-512"
            or claims.get("signature_algorithm") != "ML-DSA-87"
            or claims.get("issuer") != "gateone"
            or claims.get("decision") != "ALLOW"
            or claims.get("task_id") != task_id
            or claims.get("task_digest") != task_digest
            or claims.get("capability") != capability.capability_id
            or claims.get("identity_id") != request.identity.identity_id
            or not isinstance(claims.get("authorization_id"), str)
            or not claims.get("authorization_id")
            or not isinstance(scopes, list)
            or sorted(set(scopes)) != sorted(set(envelope_scopes))
            or expiry is None
            or expiry.tzinfo is None
            or expiry <= datetime.now(timezone.utc)
        ):
            return False, "GATEONE_RECEIPT_BINDING_INVALID", "GateOne receipt claims do not match the requested task or are expired"

        metadata["gateone_claims"] = {
            "authorization_id": claims["authorization_id"],
            "task_id": claims["task_id"],
            "task_digest": claims["task_digest"],
            "identity_id": claims["identity_id"],
            "capability_id": claims["capability"],
            "scopes": list(claims["scopes"]),
            "hash_algorithm": claims["hash_algorithm"],
            "signature_algorithm": claims["signature_algorithm"],
            "signature_verified": True,
            "expires_at_utc": claims["expires_at_utc"],
        }
        return True, "GATEONE_RECEIPT_VERIFIED", "GateOne task-bound authorization receipt verified"

    def _record(
        self,
        request: OperationRequest,
        decision: AuthorizationDecision,
    ) -> AuthorizationDecision:
        evidence_sequence = self._evidence.record_decision(request, decision)
        return AuthorizationDecision(
            allowed=decision.allowed,
            operation=decision.operation,
            reason_code=decision.reason_code,
            reason=decision.reason,
            capability_id=decision.capability_id,
            policy_hash=decision.policy_hash,
            audit_required=decision.audit_required,
            evidence_sequence=evidence_sequence,
        )


class LocalAuthorityProbeProvider(AIProvider):
    """Explicit test probe; it performs no model inference or provider call."""
    def __init__(self) -> None:
        self._last_packet: AuthorizedContextPacket | None = None

    @property
    def provider_id(self) -> str:
        return "local.authority-probe"

    @property
    def last_packet(self) -> AuthorizedContextPacket | None:
        return self._last_packet

    def execute(self, packet: AuthorizedContextPacket) -> dict[str, Any]:
        if not isinstance(packet, AuthorizedContextPacket) or not packet.authorized:
            raise ValueError("local.authority-probe requires an authorized context packet")

        payload = packet.to_dict()
        forbidden_fields = {
            "vault",
            "vault_key",
            "vault_keys",
            "keys",
            "identity_secret",
            "root_of_trust",
            "memory_store",
            "unrestricted_memory",
        }
        unexpected = forbidden_fields.intersection(payload)
        if unexpected:
            raise ValueError("local.authority-probe received forbidden authority material")

        self._last_packet = packet
        return {
            "provider_id": self.provider_id,
            "status": "ok",
            "authorized": True,
            "proof": (
                f"{self.provider_id}:{packet.operation}:"
                f"{packet.capability_id}:{len(packet.memory_context)}"
            ),
        }
