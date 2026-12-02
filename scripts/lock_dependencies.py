"""Maintainer-only: lock the reviewed, installed Windows development environment.

Reads public PyPI release metadata over verified HTTPS. All wheel hashes for the
exact installed version are accepted. Runtime installation only accepts wheels.
Run after dependency review and tests; commit the lock together with those changes.
"""

import hashlib
import importlib.metadata
import json
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


def release_lock(distribution: tuple[str, str]) -> str:
    name, version = distribution
    request = urllib.request.Request(f"https://pypi.org/pypi/{name}/{version}/json")
    # Do not change the user's proxy settings; this only affects this metadata request.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(request, timeout=20) as response:
        metadata = json.load(response)
    if metadata["info"]["version"] != version:
        raise RuntimeError("Unexpected release metadata")
    digests = sorted({
        item["digests"]["sha256"] for item in metadata["urls"]
        if item["packagetype"] == "bdist_wheel" and not item["yanked"]
    })
    if not digests or any(len(d) != hashlib.sha256().digest_size * 2 for d in digests):
        raise RuntimeError("No usable wheel hashes")
    return name + "==" + version + " \\\n" + " \\\n".join(
        "    --hash=sha256:" + digest for digest in digests
    )


def main() -> None:
    distributions = sorted(
        (dist.metadata["Name"], dist.version) for dist in importlib.metadata.distributions()
        if dist.metadata["Name"].lower() not in {"pip", "campus-autologin"}
    )
    with ThreadPoolExecutor(max_workers=4) as executor:
        lines = list(executor.map(release_lock, distributions))
    destination = Path(__file__).resolve().parents[1] / "requirements.lock"
    destination.write_text(
        "# Windows x64 / Python 3.13: runtime, build tooling and development tests.\n"
        "# Exact versions + public PyPI wheel SHA-256 hashes. Do not hand-edit hashes.\n"
        "# Regenerate only from a reviewed environment using scripts/lock_dependencies.py.\n\n"
        + "\n\n".join(lines) + "\n", encoding="utf-8"
    )
    print(f"Locked {len(distributions)} distributions.")


if __name__ == "__main__":
    main()
