"""Reject common private artifacts without printing their potentially sensitive names."""

import subprocess
import sys
from pathlib import PurePosixPath


def private_path(filename: str) -> bool:
    path = PurePosixPath(filename.lower())
    if any(part in {"private", "captures", "logs", "reports"} for part in path.parts[:-1]):
        return True
    if path.parts and path.parts[0] == "diagnostics":
        return True
    name = path.name
    return (
        name.endswith((".har", ".log", ".zip", ".7z", ".pfx", ".pem", ".p12", ".dmp"))
        or ".har." in name or ".log." in name or name == ".env" or name.startswith(".env.")
        or name == "config.toml" or name.startswith("config.local.")
        or name.endswith((".local.toml", ".local.json"))
        or (name.startswith(("credentials", "secrets")) and path.suffix in {".json", ".txt", ".toml"})
    )


def main() -> int:
    result = subprocess.run(
        ["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z"],
        capture_output=True, check=True,
    )
    paths = result.stdout.decode("utf-8", errors="replace").split("\0")
    if any(private_path(path) for path in paths if path):
        print("Commit blocked: staged files include private captures, config, logs or secrets.")
        print("Unstage these files and keep them under private/.")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
