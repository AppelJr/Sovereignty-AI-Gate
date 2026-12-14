"""Repository-wide guard for the protected DevAssist420 identifier."""

import re
import subprocess
from pathlib import Path

# Split the token so this guard does not contain the forbidden unqualified spelling.
_CANONICAL_ROOT = "Dev" + "Assist"
_UNQUALIFIED = re.compile(
    rf"(?i)(?<![a-z0-9]){re.escape(_CANONICAL_ROOT)}(?!420)"
)


def test_repository_uses_only_the_canonical_devassist420_identifier():
    tracked = subprocess.run(
        ["git", "ls-files", "-z"],
        check=True,
        capture_output=True,
    ).stdout.split(b"\0")

    violations = []
    for raw_path in filter(None, tracked):
        path = Path(raw_path.decode("utf-8"))
        relative = path.as_posix()

        if _UNQUALIFIED.search(relative):
            violations.append(f"{relative}: filename")

        try:
            content = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue

        for line_number, line in enumerate(content.splitlines(), start=1):
            if _UNQUALIFIED.search(line):
                violations.append(f"{relative}:{line_number}: unqualified identifier")

    assert not violations, (
        "Protected project identifier violation. Use DevAssist420 in every "
        "project-owned name, path, symbol, and reference:\\n"
        + "\\n".join(violations)
    )
