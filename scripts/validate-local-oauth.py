#!/usr/bin/env python3
"""Self-test the local OAuth credential generator and its artifact contract."""

from __future__ import annotations

import base64
import hashlib
import json
import stat
import sys
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives import serialization

from oauth_local_generator import (
    CLIENT_NAME,
    PRIVATE_KEY_NAME,
    PROVENANCE_NAME,
    generate,
)


def validate() -> None:
    with tempfile.TemporaryDirectory(prefix="sg-oauth-contract-") as temporary:
        output_dir = Path(temporary) / "credentials"
        client_path, private_path, provenance_path = generate(
            "sovereignty-ai-studio", output_dir
        )

        assert client_path.name == CLIENT_NAME
        assert private_path.name == PRIVATE_KEY_NAME
        assert provenance_path.name == PROVENANCE_NAME
        assert {path.name for path in output_dir.iterdir()} == {
            CLIENT_NAME,
            PRIVATE_KEY_NAME,
            PROVENANCE_NAME,
        }

        assert stat.S_IMODE(output_dir.stat().st_mode) == 0o700
        assert stat.S_IMODE(private_path.stat().st_mode) == 0o600
        assert stat.S_IMODE(client_path.stat().st_mode) == 0o600
        assert stat.S_IMODE(provenance_path.stat().st_mode) == 0o600

        client = json.loads(client_path.read_text(encoding="utf-8"))
        provenance = json.loads(provenance_path.read_text(encoding="utf-8"))

        assert "private_key" not in client
        assert client["service"] == "sovereignty-ai-studio"
        assert client["algorithm"] == "Ed25519"
        assert client["key_reference"] == PRIVATE_KEY_NAME
        assert isinstance(client["kid"], str) and len(client["kid"]) == 32

        jwk = client["public_key"]
        assert jwk["kty"] == "OKP"
        assert jwk["crv"] == "Ed25519"
        public_bytes = base64.urlsafe_b64decode(jwk["x"] + "=" * (-len(jwk["x"]) % 4))
        assert len(public_bytes) == 32

        private_key = serialization.load_pem_private_key(
            private_path.read_bytes(), password=None
        )
        actual_public = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        assert actual_public == public_bytes

        public_digest = hashlib.sha256(public_bytes).digest()
        assert client["kid"] == public_digest[:16].hex()
        assert provenance["event"] == "credential_generated"
        assert provenance["algorithm"] == "Ed25519"
        assert provenance["service"] == "sovereignty-ai-studio"
        assert provenance["kid"] == client["kid"]
        assert provenance["public_key_sha256"] == public_digest.hex()
        assert provenance["artifacts"]["client"] == CLIENT_NAME
        assert provenance["artifacts"]["private_key"] == PRIVATE_KEY_NAME
        assert provenance["generator"] == "scripts/oauth_local_generator.py"
        assert isinstance(provenance["generated_at"], str)

        client_text = client_path.read_text(encoding="utf-8")
        provenance_text = provenance_path.read_text(encoding="utf-8")
        assert "BEGIN PRIVATE KEY" not in client_text + provenance_text
        assert private_path.read_text(encoding="ascii") not in (
            client_text + provenance_text
        )


def main() -> int:
    try:
        validate()
    except (AssertionError, KeyError, OSError, TypeError, ValueError) as exc:
        print(f"local-oauth-contract: FAIL ({type(exc).__name__})", file=sys.stderr)
        return 1
    print("Local OAuth generator contract: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
