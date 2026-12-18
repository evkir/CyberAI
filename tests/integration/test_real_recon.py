"""Real-world e2e tests against scanme.nmap.org, the official nmap test target.

These tests perform live network calls and are marked @slow + @network so they
run only on the nightly CI workflow (and locally with `pytest -m slow`).
"""

import shutil
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from cyberai.agents.recon import nmap_tool
from cyberai.agents.recon.nmap_tool import run_nmap
from cyberai.core.cache import FileCache

pytestmark = [pytest.mark.slow, pytest.mark.network]

SCANME_TARGET = "scanme.nmap.org"


@pytest.fixture(autouse=True)
def _private_cache(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A live test answered from the operator's disk cache measures nothing.

    This test once passed in 0.03s while nmap reported the host down: an
    hour-old result in ~/.cyberai/nmap-cache was handed back instead of a scan.
    """
    monkeypatch.setattr(
        nmap_tool,
        "_nmap_cache",
        FileCache(cache_dir=tmp_path, ttl=nmap_tool.NMAP_CACHE_TTL),
    )


def _every_probe_went_unanswered(raw: str) -> str:
    """The extraports summary when the target answered no probe, else "".

    A third-party target can stop answering a scanner's address at any time.
    When nmap lists no port at all and folds every one into a filtered
    summary, the run says nothing about the parser, and failing on it would
    blame the code for the target's firewall.
    """
    root = ET.fromstring(raw)
    if root.findall("host/ports/port"):
        return ""
    extra = root.findall("host/ports/extraports")
    if not extra or any(e.get("state") != "filtered" for e in extra):
        return ""
    return ", ".join(f"{e.get('count')} {e.get('state')}" for e in extra)


@pytest.mark.skipif(shutil.which("nmap") is None, reason="nmap binary not installed")
def test_real_nmap_finds_ssh_on_scanme() -> None:
    """scanme.nmap.org publicly advertises 22/tcp ssh as open.

    Light scan: top 100 ports, no version probes, minimal load on the target.
    -Pn skips host discovery: scanme stopped answering unprivileged ping
    probes, and whether it answers them is not what this test measures.
    """
    result = run_nmap(SCANME_TARGET, flags="-T4 -Pn --top-ports 100")

    assert "error" not in result, f"nmap failed: {result.get('error')}"
    assert result.get("returncode") == 0, (
        f"nmap exit={result.get('returncode')}: {result.get('stderr')}"
    )
    assert result.get("cached") is False, "answered from cache, not a scan"

    silence = _every_probe_went_unanswered(str(result.get("raw", "")))
    if silence:
        pytest.skip(f"{SCANME_TARGET} answered no probe from this address: {silence}")

    open_port_numbers = {p["port"] for p in result.get("ports", []) if p.get("state") == "open"}
    assert 22 in open_port_numbers, (
        f"expected 22/tcp ssh on scanme.nmap.org, got {open_port_numbers}"
    )
