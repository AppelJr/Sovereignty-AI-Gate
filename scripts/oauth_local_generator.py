#!/usr/bin/env python3
"""Generate a local Ed25519 OAuth client credential bundle.

The private key is written only to oauth-private-key.pem with mode 0600.
The JSON client descriptor contains public material and a key reference only.
No network calls, repository writes, or credential logging are performed.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import stat
import sys
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


PRIVATE_KEY_NAME = "oauth-private-key.pem"
CLIENT_NAME = "oauth-client.json"
PROVENANCE_NAME = "provenance.json"
SERVICE_PATTERN = re.compile(r"^[a-z0-9][a-z0-9._-]{0,127}$")


def _write_new_file(path: Path, content: bytes, mode: int) -> None:
    """Create a file without following symlinks or overwriting existing files."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    flags |= getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags, mode)
    try:
        os.fchmod(descriptor, mode)
        with os.fdopen(descriptor, "wb", closefd=True) as stream:
            descriptor = -1
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def _json_bytes(document: dict[str, object]) -> bytes:
    return (json.dumps(document, indent=2, sort_keys=True) + "\n").encode("utf-8")


def generate(service: str, output_dir: Path) -> tuple[Path, Path, Path]:
    if not SERVICE_PATTERN.fullmatch(service):
        raise ValueError(
            "service must be 1-128 lowercase ASCII letters, digits, '.', '_' or '-'"
        )

    output_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    if output_dir.is_symlink() or not output_dir.is_dir():
        raise ValueError("output directory must be a real directory, not a symlink")
    os.chmod(output_dir, stat.S_IRWXU)

    private_path = output_dir / PRIVATE_KEY_NAME
    client_path = output_dir / CLIENT_NAME
    provenance_path = output_dir / PROVENANCE_NAME

    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    public_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    public_digest = hashlib.sha256(public_bytes).digest()
    kid = public_digest[:16].hex()
    public_jwk = {
        "kty": "OKP",
        "crv": "Ed25519",
        "x": base64.urlsafe_b64encode(public_bytes).rstrip(b"=").decode("ascii"),
    }

    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    client_document = {
        "client_id": service,
        "service": service,
        "algorithm": "Ed25519",
        "kid": kid,
        "key_reference": PRIVATE_KEY_NAME,
        "public_key": public_jwk,
    }
    provenance_document = {
        "schema_version": "1.0",
        "event": "credential_generated",
        "service": service,
        "algorithm": "Ed25519",
        "kid": kid,
        "public_key_sha256": public_digest.hex(),
        "artifacts": {
            "client": CLIENT_NAME,
            "private_key": PRIVATE_KEY_NAME,
        },
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "generator": "scripts/oauth_local_generator.py",
    }

    created: list[Path] = []
    try:
        _write_new_file(private_path, private_pem, 0o600)
        created.append(private_path)
        _write_new_file(client_path, _json_bytes(client_document), 0o600)
        created.append(client_path)
        _write_new_file(provenance_path, _json_bytes(provenance_document), 0o600)
        created.append(provenance_path)
    except Exception:
        for path in reversed(created):
            try:
                path.unlink()
            except OSError:
                pass
        raise

    directory_fd = os.open(output_dir, os.O_RDONLY)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)

    return client_path, private_path, provenance_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--service", required=True, help="OAuth service identifier")
    parser.add_argument(
        "--output-dir",
        required=True,
        type=Path,
        help="directory in which to create the credential bundle",
    )
    args = parser.parse_args(argv)

    try:
        client_path, private_path, provenance_path = generate(
            args.service, args.output_dir
        )
    except (OSError, ValueError) as exc:
        print(f"oauth-local-generator: {exc}", file=sys.stderr)
        return 2

    # Deliberately print paths only; never print private or public key material.
    print(f"Generated OAuth client descriptor: {client_path}")
    print(f"Generated private key (mode 0600): {private_path}")
    print(f"Generated provenance record: {provenance_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
