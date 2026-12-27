from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any


class GateOneReceiptVerificationError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class GateOneCliReceiptVerifier:
    """Consume the existing GateOne ML-DSA-87 receipt verifier CLI.

    This adapter deliberately does not implement a second signature verifier.
    The GateOne checkout, public key, replay database, and liboqs installation
    are trusted process configuration and are never accepted from a request.
    """

    REQUIRED_ENV = (
        "GATEONE_MLDSA87_PUBLIC_KEY_B64",
        "GATEONE_TRUST_DB_PATH",
        "OQS_INSTALL_PATH",
    )
    MAX_INPUT_BYTES = 131_072
    MAX_OUTPUT_BYTES = 16_384

    def __init__(
        self,
        *,
        repo_root: str | Path | None = None,
        script_path: str | Path | None = None,
        python_executable: str | None = None,
        timeout_seconds: int | None = None,
        environ: dict[str, str] | None = None,
    ) -> None:
        self._environ = dict(os.environ if environ is None else environ)
        root_value = repo_root or self._environ.get("GATEONE_REPO_ROOT")
        self._repo_root = Path(root_value).expanduser() if root_value else None
        self._script_value = script_path or self._environ.get("GATEONE_RECEIPT_VERIFIER_PATH")
        self._python = python_executable or self._environ.get("GATEONE_PYTHON") or sys.executable
        configured_timeout = timeout_seconds
        if configured_timeout is None:
            try:
                configured_timeout = int(self._environ.get("GATEONE_VERIFY_TIMEOUT_SECONDS", "5"))
            except ValueError:
                configured_timeout = 5
        self._timeout = configured_timeout if 1 <= configured_timeout <= 30 else 5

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
        if self._repo_root is None:
            raise GateOneReceiptVerificationError(
                "GATEONE_VERIFIER_NOT_CONFIGURED", "GATEONE_REPO_ROOT is not configured"
            )

        missing = [name for name in self.REQUIRED_ENV if not self._environ.get(name)]
        if missing:
            raise GateOneReceiptVerificationError(
                "GATEONE_VERIFIER_NOT_CONFIGURED",
                "GateOne verifier trust configuration is incomplete",
            )

        try:
            root = self._repo_root.resolve(strict=True)
            if not root.is_dir():
                raise OSError("GateOne repository root is not a directory")
            candidate = (
                Path(self._script_value).expanduser()
                if self._script_value
                else root / "scripts" / "verify_authorization_receipt.py"
            )
            if not candidate.is_absolute():
                candidate = root / candidate
            if candidate.is_symlink() or not candidate.is_file():
                raise OSError("GateOne verifier script is not a regular file")
            script = candidate.resolve(strict=True)
            script.relative_to(root)
        except (OSError, ValueError):
            raise GateOneReceiptVerificationError(
                "GATEONE_VERIFIER_NOT_CONFIGURED",
                "GateOne verifier script or repository root is unavailable",
            ) from None

        payload = {
            "receipt": receipt,
            "task_envelope": task_envelope,
            "task_payload": task_payload,
            "expected_task_id": expected_task_id,
            "expected_task_digest": expected_task_digest,
            "expected_capability_id": expected_capability_id,
            "expected_audience": expected_audience,
        }
        try:
            encoded = json.dumps(
                payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
            ).encode("utf-8")
        except (TypeError, ValueError):
            raise GateOneReceiptVerificationError(
                "GATEONE_INPUT_INVALID", "GateOne verification input is not serializable"
            ) from None
        if len(encoded) > self.MAX_INPUT_BYTES:
            raise GateOneReceiptVerificationError(
                "GATEONE_INPUT_TOO_LARGE", "GateOne verification input exceeds the bounded size"
            )

        env = dict(self._environ)
        env.pop("PYTHONPATH", None)
        env["PYTHONPATH"] = os.pathsep.join((str(root / "src"), str(root)))

        try:
            completed = subprocess.run(
                [self._python, str(script)],
                input=encoded,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=str(root),
                env=env,
                timeout=self._timeout,
                check=False,
                shell=False,
            )
        except subprocess.TimeoutExpired:
            raise GateOneReceiptVerificationError(
                "GATEONE_VERIFIER_TIMEOUT", "GateOne receipt verification timed out"
            ) from None
        except OSError:
            raise GateOneReceiptVerificationError(
                "GATEONE_VERIFIER_UNAVAILABLE", "Unable to start the GateOne verifier"
            ) from None

        if len(completed.stdout) > self.MAX_OUTPUT_BYTES or len(completed.stderr) > self.MAX_OUTPUT_BYTES:
            raise GateOneReceiptVerificationError(
                "GATEONE_VERIFIER_OUTPUT_INVALID", "GateOne verifier output exceeded the bounded size"
            )
        try:
            result = json.loads(completed.stdout.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise GateOneReceiptVerificationError(
                "GATEONE_VERIFIER_OUTPUT_INVALID", "GateOne verifier returned invalid JSON"
            ) from None

        if completed.returncode != 0 or not isinstance(result, dict) or result.get("ok") is not True:
            code = result.get("reason_code") if isinstance(result, dict) else None
            raise GateOneReceiptVerificationError(
                code if isinstance(code, str) else "GATEONE_RECEIPT_INVALID",
                "GateOne rejected the authorization receipt",
            )
        claims = result.get("claims")
        if not isinstance(claims, dict):
            raise GateOneReceiptVerificationError(
                "GATEONE_VERIFIER_OUTPUT_INVALID", "GateOne verifier returned no claims"
            )
        return claims
