from __future__ import annotations

from pathlib import Path
from typing import Any

from sia.authority_gate import (
    CapabilityRecord,
    CapabilityVerification,
    DefaultAuthorityGate,
    IdentityContext,
    OperationRequest,
    PolicyEvaluation,
    ProtectedOperation,
)
from sia.gateone_receipt import (
    GateOneCliReceiptVerifier,
    GateOneReceiptVerificationError,
)
from sia.mcp_authority import MCPAuthorityAdapter


TASK_ID = "task-1"
TASK_DIGEST = "a" * 128
OWNER_ID = "owner-1"
CAPABILITY_ID = "cap-workspace-read"
SCOPE = "workspace.read"
TARGET = "README.md"


class IdentityAllow:
    def verify_identity(self, identity):
        return (identity is not None and identity.verified, "IDENTITY_VERIFIED", "identity verified")


class CapabilityAllow:
    def verify_capability(self, request):
        return CapabilityVerification(
            allowed=True,
            reason_code="CAPABILITY_VERIFIED",
            reason="capability verified",
            capability_id=CAPABILITY_ID,
            scopes=(SCOPE,),
        )


class PolicyAllow:
    @property
    def policy_hash(self):
        return "policy-hash"

    def evaluate(self, request, capability):
        return PolicyEvaluation(True, "policy allowed")


class EvidenceCapture:
    def __init__(self):
        self.requests = []

    def record_decision(self, request, decision):
        self.requests.append((request, decision))
        return len(self.requests)


class ReceiptAllow:
    def __init__(self, claims=None):
        self.claims = claims or {
            "signature_verified": True,
            "hash_algorithm": "BLAKE3-512",
            "signature_algorithm": "ML-DSA-87",
            "issuer": "gateone",
            "decision": "ALLOW",
            "task_id": TASK_ID,
            "task_digest": TASK_DIGEST,
            "capability": CAPABILITY_ID,
            "authorization_id": "gate-auth-1",
            "identity_id": OWNER_ID,
            "scopes": [SCOPE],
            "expires_at_utc": "2099-01-01T00:00:00Z",
        }
        self.called = False
        self.binding = None

    def verify_receipt(self, **binding):
        self.called = True
        self.binding = binding
        return self.claims


def make_request(**metadata_overrides):
    operation_input = {"path": TARGET}
    envelope = {
        "schema_version": "sovereignty.genesis.task-envelope.v3",
        "hash_algorithm": "BLAKE3-512",
        "signature_algorithm": "ML-DSA-87",
        "envelope_id": TASK_ID,
        "digest": TASK_DIGEST,
        "actor": OWNER_ID,
        "intent": "WORKSPACE_READ",
        "target": TARGET,
        "constraints": {
            "scope": [SCOPE],
            "payload_digest": "b" * 128,
        },
    }
    payload = {
        "operation": "WORKSPACE_READ",
        "target": TARGET,
        "capability_id": CAPABILITY_ID,
        "scope": SCOPE,
        "input": operation_input,
    }
    metadata = {
        "task_id": TASK_ID,
        "task_digest": TASK_DIGEST,
        "task_envelope": envelope,
        "task_payload": payload,
        "gateone_receipt": {"receipt_id": "opaque"},
        "operation_input": operation_input,
    }
    metadata.update(metadata_overrides)
    return OperationRequest(
        operation=ProtectedOperation.WORKSPACE_READ,
        identity=IdentityContext(OWNER_ID, device_id="device-1", verified=True),
        capability=CapabilityRecord(
            capability_id=CAPABILITY_ID,
            owner_identity=OWNER_ID,
            scopes=frozenset({SCOPE}),
        ),
        requester_id=OWNER_ID,
        resource_id=TARGET,
        metadata=metadata,
    )


def make_gate(verifier, evidence=None):
    return DefaultAuthorityGate(
        identity_verifier=IdentityAllow(),
        capability_verifier=CapabilityAllow(),
        policy=PolicyAllow(),
        evidence=evidence or EvidenceCapture(),
        gateone_receipt_verifier=verifier,
    )


def test_sia_requires_gateone_receipt_before_downstream_policy_acceptance():
    verifier = ReceiptAllow()
    decision = make_gate(verifier).authorize(make_request())

    assert decision.allowed is True
    assert decision.reason_code == "DOWNSTREAM_ENFORCEMENT_ALLOWED"
    assert verifier.called is True
    assert verifier.binding["expected_audience"] == "sovereignty-ai-gate"


def test_missing_receipt_fails_closed():
    request = make_request(gateone_receipt=None)
    decision = make_gate(ReceiptAllow()).authorize(request)

    assert decision.allowed is False
    assert decision.reason_code == "GATEONE_RECEIPT_REQUIRED"


def test_target_substitution_is_rejected_before_receipt_verifier():
    verifier = ReceiptAllow()
    request = make_request()
    object.__setattr__(request, "resource_id", "different-target")
    decision = make_gate(verifier).authorize(request)

    assert decision.allowed is False
    assert decision.reason_code == "GATEONE_TASK_BINDING_INVALID"
    assert verifier.called is False


def test_operation_input_must_match_genesis_signed_payload():
    verifier = ReceiptAllow()
    request = make_request(operation_input={"path": "different.py"})
    decision = make_gate(verifier).authorize(request)

    assert decision.allowed is False
    assert decision.reason_code == "GATEONE_TASK_PAYLOAD_BINDING_INVALID"
    assert verifier.called is False


def test_receipt_claims_must_prove_both_required_algorithms():
    claims = ReceiptAllow().claims
    claims["signature_algorithm"] = "Ed25519"
    decision = make_gate(ReceiptAllow(claims)).authorize(make_request())

    assert decision.allowed is False
    assert decision.reason_code == "GATEONE_RECEIPT_BINDING_INVALID"


def test_unconfigured_gateone_cli_verifier_fails_closed():
    verifier = GateOneCliReceiptVerifier(environ={})
    try:
        verifier.verify_receipt(
            receipt={},
            task_envelope={},
            task_payload={},
            expected_task_id=TASK_ID,
            expected_task_digest=TASK_DIGEST,
            expected_capability_id=CAPABILITY_ID,
            expected_audience="sovereignty-ai-gate",
        )
    except GateOneReceiptVerificationError as error:
        assert error.code == "GATEONE_VERIFIER_NOT_CONFIGURED"
    else:
        raise AssertionError("unconfigured GateOne verifier unexpectedly accepted a receipt")


def test_mcp_workspace_tools_require_gateone_fields(tmp_path: Path):
    adapter = MCPAuthorityAdapter(
        workspace=tmp_path,
        mode="test",
        authority=object(),
        audit_recorder=object(),
    )
    result = adapter.call_tool(
        "request-1",
        {"name": "workspace_read", "arguments": {"path": "README.md"}},
    )

    assert result.is_error is True
    assert result.payload["decision"] == "GATEONE_RECEIPT_REQUIRED"
    assert result.payload["execution_performed"] is False


def test_mcp_tool_schemas_require_genesis_and_gateone_receipt():
    adapter = MCPAuthorityAdapter(
        workspace=Path("."),
        mode="test",
        authority=object(),
        audit_recorder=object(),
    )
    tools = {tool["name"]: tool for tool in adapter.tools()}
    required = set(tools["workspace_read"]["inputSchema"]["required"])

    assert {"task_id", "task_digest", "task_envelope", "task_payload", "gateone_receipt", "path"} <= required
    assert "gateone_receipt" not in tools["sovereignty_status"]["inputSchema"]["properties"]
