"""Unit tests for nmap flag whitelist and result caching."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from cyberai.agents.recon import nmap_tool
from cyberai.agents.recon.nmap_tool import run_nmap, validate_flags

# ── flag whitelist ────────────────────────────────────────────────────


def test_allowed_flags_pass():
    assert validate_flags("-sV -T4 --top-ports 1000") == [
        "-sV",
        "-T4",
        "--top-ports",
        "1000",
    ]


def test_value_flag_keeps_its_argument():
    assert validate_flags("-p 80,443 -sV") == ["-p", "80,443", "-sV"]


@pytest.mark.parametrize(
    "bad",
    [
        "-sV; rm -rf /",
        "-oN /etc/cron.d/x",
        "--script=http-vuln",
        "-sV && curl evil.com",
        "--unsafe-flag",
    ],
)
def test_unknown_flags_rejected(bad):
    with pytest.raises(ValueError):
        validate_flags(bad)


def test_run_nmap_rejects_unsafe_flags_gracefully():
    """Unsafe flags must not crash — run_nmap returns an error dict."""
    result = run_nmap("scanme.test", flags="-sV; rm -rf /")
    assert "error" in result
    assert "unsafe" in result["error"].lower()


# ── caching ───────────────────────────────────────────────────────────


@pytest.fixture(autouse=True)
def _clean_cache():
    nmap_tool._nmap_cache.clear()
    yield
    nmap_tool._nmap_cache.clear()


# The shape real nmap emits. An empty <nmaprun></nmaprun> is not a scan
# that found nothing -- nmap always closes with runstats, and a document
# without it now means the run never looked. Fixtures that omitted it were
# feeding the tool a shape production never sees.
_RUNSTATS_ONE_HOST = '<runstats><finished/><hosts up="1" down="0" total="1"/></runstats>'
_XML_ONE_HOST = (
    '<nmaprun><runstats><finished/><hosts up="1" down="0" total="1"/></runstats></nmaprun>'
)
_XML_NO_HOST = (
    '<nmaprun><runstats><finished/><hosts up="0" down="0" total="0"/></runstats></nmaprun>'
)
# What a resolved name that never answered host discovery looks like: one
# address scanned, none up, no host element. Shape taken from a live run
# against scanme.nmap.org, which stopped answering unprivileged pings.
_XML_HOST_DOWN = (
    '<nmaprun><runstats><finished/><hosts up="0" down="1" total="1"/></runstats></nmaprun>'
)


def _fake_proc(stdout: str = "", rc: int = 0) -> MagicMock:
    proc = MagicMock()
    proc.stdout = stdout
    proc.stderr = ""
    proc.returncode = rc
    return proc


def test_cache_miss_then_hit():
    """First call runs nmap; second identical call comes from cache."""
    fake = _fake_proc(stdout=_XML_ONE_HOST, rc=0)
    with patch.object(nmap_tool, "run_sealed", return_value=fake) as m:
        first = run_nmap("scanme.test", flags="-sV")
        second = run_nmap("scanme.test", flags="-sV")

    assert first["cached"] is False
    assert second["cached"] is True
    # subprocess.run called only once — second served from cache
    assert m.call_count == 1


def test_failed_scan_not_cached():
    """A non-zero return code must not be cached."""
    fake = _fake_proc(stdout="", rc=1)
    with patch.object(nmap_tool, "run_sealed", return_value=fake) as m:
        run_nmap("scanme.test", flags="-sV")
        run_nmap("scanme.test", flags="-sV")

    # both calls hit subprocess — nothing was cached
    assert m.call_count == 2


def test_different_flags_different_cache():
    """Different flags must not collide in the cache."""
    fake = _fake_proc(stdout=_XML_ONE_HOST, rc=0)
    with patch.object(nmap_tool, "run_sealed", return_value=fake) as m:
        run_nmap("scanme.test", flags="-sV")
        run_nmap("scanme.test", flags="-sV -Pn")

    # different flag strings -> two real scans
    assert m.call_count == 2


# ── timeout visibility & fast-retry resilience ────────────────────────

import subprocess  # noqa: E402

_XML_ONE_PORT = (
    '<port protocol="tcp" portid="80">'
    '<state state="open" reason="syn-ack"/>'
    '<service name="http"/>'
    "</port>"
)

_XML_ONE_PORT_SV = (
    '<port protocol="tcp" portid="80">'
    '<state state="open" reason="syn-ack"/>'
    '<service name="http" product="Apache httpd" version="2.4.52"/>'
    "</port>"
)


def test_timeout_returns_consistent_ports_shape():
    """A timeout must still yield a dict carrying an empty ports list so
    downstream consumers never hit a missing key.
    """
    with patch.object(
        nmap_tool,
        "run_sealed",
        side_effect=subprocess.TimeoutExpired(cmd="nmap", timeout=180),
    ) as m:
        res = run_nmap("scanme.test", flags="-T4")
    assert res["ports"] == []
    assert res.get("timed_out") is True
    assert "timeout" in res["error"]
    assert m.call_count == 1  # no -sV -> no fast retry


def test_sV_discovery_then_scoped_recovers_versions():
    """discovery-first: a fast version-less pass finds the open ports, then a
    scoped -sV re-probe recovers product/version. No degraded marker.
    """
    disco = _fake_proc(stdout=_XML_ONE_PORT, rc=0)  # port 80, no product
    targeted = _fake_proc(stdout=_XML_ONE_PORT_SV, rc=0)  # port 80 with product
    with patch.object(
        nmap_tool,
        "run_sealed",
        side_effect=[disco, targeted],
    ) as m:
        res = run_nmap("scanme.test", flags="-sV -T4 --top-ports 1000")
    assert m.call_count == 2  # discovery + scoped -sV
    assert "degraded" not in res  # versions recovered
    assert res["ports"][0]["product"] == "Apache httpd"
    # scoped -sV must target only the discovered port, not the full top-1000.
    scoped_argv = m.call_args_list[1][0][0]
    assert "-sV" in scoped_argv
    assert "-p" in scoped_argv
    assert "80" in scoped_argv
    assert "--top-ports" not in scoped_argv


def test_sV_scoped_reprobe_fails_marks_degraded():
    """If the scoped -sV re-probe fails (filtering net, no banners) the
    version-less discovery result is returned marked degraded — ports kept,
    versions not.
    """
    disco = _fake_proc(stdout=_XML_ONE_PORT, rc=0)  # port 80, no product
    scoped_timeout = subprocess.TimeoutExpired(cmd="nmap", timeout=90)
    with patch.object(
        nmap_tool,
        "run_sealed",
        side_effect=[disco, scoped_timeout],
    ) as m:
        res = run_nmap("scanme.test", flags="-sV -T4 --top-ports 1000")
    assert m.call_count == 2
    assert res["degraded"] == "sV_timeout_fast_retry"
    assert res["ports"][0]["port"] == 80  # open ports still recovered
    assert not res["ports"][0]["product"]  # but no version


def test_sV_no_open_ports_skips_scoped_scan():
    """When discovery finds no open ports, run_nmap does not attempt a scoped
    -sV and returns the version-less discovery result marked degraded.
    """
    empty = _fake_proc(stdout=_XML_ONE_HOST, rc=0)  # no open ports
    with patch.object(
        nmap_tool,
        "run_sealed",
        side_effect=[empty],
    ) as m:
        res = run_nmap("scanme.test", flags="-sV -T4 --top-ports 1000")
    assert m.call_count == 1  # discovery only, no scoped scan
    assert res["degraded"] == "sV_timeout_fast_retry"
    assert res["ports"] == []


def test_nmap_detaches_stdin_to_protect_terminal():
    """Nmap must run with stdin detached so its runtime keypress interaction
    never leaves the analyst's terminal in no-echo/raw mode.
    """
    fake = _fake_proc(stdout=_XML_ONE_HOST, rc=0)
    with patch.object(nmap_tool, "run_sealed", return_value=fake) as m:
        run_nmap("scanme.test", flags="-sV")
    _, kwargs = m.call_args
    assert kwargs.get("stdin") == subprocess.DEVNULL


def test_nmap_uses_sealed_exec():
    """Nmap talks to the scan target; the child must not inherit our env."""
    fake = _fake_proc(stdout=_XML_ONE_HOST, rc=0)
    with patch.object(nmap_tool, "run_sealed", return_value=fake) as m:
        run_nmap("scanme.test", flags="-sV")
    kwargs = m.call_args.kwargs
    assert "home" not in kwargs  # synthetic home, not the operator's
    assert "capture_output" not in kwargs  # run_sealed applies it itself


def test_nmap_runs_noninteractive():
    """Nmap must be invoked with --noninteractive so its keypress reader never
    opens /dev/tty and corrupts the analyst's terminal echo.
    """
    fake = _fake_proc(stdout=_XML_ONE_HOST, rc=0)
    with patch.object(nmap_tool, "run_sealed", return_value=fake) as m:
        run_nmap("scanme.test", flags="-sV")
    argv = m.call_args[0][0]
    assert "--noninteractive" in argv


@pytest.mark.parametrize(
    "target,host",
    [
        ("http://127.0.0.1:8804", "127.0.0.1"),
        ("https://example.com/app?a=1", "example.com"),
        ("https://sub.example.com:8443/x", "sub.example.com"),
        ("example.com:8443", "example.com"),
        ("target.htb", "target.htb"),
    ],
)
def test_nmap_receives_a_bare_host_for_a_url_target(target, host):
    """Asserted on the command line rather than on the sanitiser's return
    value: the defect was that a URL reached argv, and only argv proves it
    no longer does. nmap exits zero on a name it cannot resolve, so a
    green return value proved nothing.
    """
    fake = _fake_proc(stdout=_XML_ONE_HOST, rc=0)
    with patch.object(nmap_tool, "run_sealed", return_value=fake) as m:
        run_nmap(target)
    assert m.call_args[0][0][-1] == host


def test_a_target_that_names_a_port_scopes_the_scan_to_it():
    """--top-ports 1000 does not contain 8804. Honouring the host while
    dropping the port the operator named returns the same empty result the
    unparsed target returned.
    """
    fake = _fake_proc(stdout=_XML_ONE_HOST, rc=0)
    with patch.object(nmap_tool, "run_sealed", return_value=fake) as m:
        run_nmap("http://127.0.0.1:8804")
    # The discovery pass carries the scope. Asserting on the last call would
    # read the scoped -sV re-probe instead, whose port list comes from the
    # fixture's XML rather than from the target, and would pass for the
    # wrong reason on any fixture that reports an open port.
    argv = m.call_args_list[0][0][0]
    assert "--top-ports" not in argv
    assert argv[argv.index("-p") + 1] == "8804"


def test_a_target_without_a_port_keeps_the_default_sweep():
    fake = _fake_proc(stdout=_XML_ONE_HOST, rc=0)
    with patch.object(nmap_tool, "run_sealed", return_value=fake) as m:
        run_nmap("target.htb")
    argv = m.call_args_list[0][0][0]
    assert "--top-ports" in argv
    assert "-p" not in argv


def test_two_ports_on_one_host_do_not_share_a_cache_entry():
    """The cache is keyed by sanitised target plus flags. Parsing collapses
    both URLs onto one host, so without the port reaching the flag string
    the second target would be served the first one's result for an hour.
    """
    fake = _fake_proc(stdout=_XML_ONE_HOST, rc=0)
    with patch.object(nmap_tool, "run_sealed", return_value=fake) as m:
        run_nmap("http://127.0.0.1:8804")
        run_nmap("http://127.0.0.1:9999")
    assert m.call_count == 2


def test_an_unscannable_target_never_reaches_subprocess():
    fake = _fake_proc(stdout="", rc=0)
    with patch.object(nmap_tool, "run_sealed", return_value=fake) as m:
        result = run_nmap("http://[::1")
    assert m.call_count == 0
    assert "unscannable target" in result["error"]
    assert result["ports"] == []


def test_a_scan_that_reached_no_host_is_an_error_not_a_clean_result():
    """Nmap exits zero on a target it could not resolve: zero hosts scanned,
    well-formed XML, no host element. Return code was the only criterion, so
    the pipeline read that as a target with nothing open.
    """
    fake = _fake_proc(stdout=_XML_NO_HOST, rc=0)
    fake.stderr = 'Failed to resolve "nowhere.invalid".\nWARNING: No targets\n'
    with patch.object(nmap_tool, "run_sealed", return_value=fake):
        result = run_nmap("nowhere.invalid", flags="-T4 -p 22")
    assert "scanned no hosts" in result["error"]
    assert "Failed to resolve" in result["error"]
    assert result["returncode"] == 0


def test_a_scan_that_reached_no_host_is_not_cached():
    """The empty answer used to be cached for an hour, so one run against a
    URL kept handing the same clean report back.
    """
    fake = _fake_proc(stdout=_XML_NO_HOST, rc=0)
    with patch.object(nmap_tool, "run_sealed", return_value=fake) as m:
        run_nmap("nowhere.invalid", flags="-T4 -p 22")
        run_nmap("nowhere.invalid", flags="-T4 -p 22")
    assert m.call_count == 2


def test_a_host_that_never_answered_discovery_is_an_error() -> None:
    """Nmap exits zero when the name resolves but nothing answers the ping
    probes. The check read only the total, so a dead or ping-filtering target
    came back as a live host with nothing open, and the nightly scanme test
    blamed the parser for it.
    """
    fake = _fake_proc(stdout=_XML_HOST_DOWN, rc=0)
    with patch.object(nmap_tool, "run_sealed", return_value=fake):
        result = run_nmap("target.htb", flags="-T4 -p 22")
    assert "no host answered discovery" in result["error"]
    assert "-Pn" in result["error"]
    assert "0 of 1 scanned" in result["error"]
    assert "scanned no hosts" not in result["error"]
    assert result["ports"] == []


def test_a_host_that_never_answered_discovery_is_not_cached() -> None:
    fake = _fake_proc(stdout=_XML_HOST_DOWN, rc=0)
    with patch.object(nmap_tool, "run_sealed", return_value=fake) as m:
        run_nmap("target.htb", flags="-T4 -p 22")
        run_nmap("target.htb", flags="-T4 -p 22")
    assert m.call_count == 2


def test_a_run_nmap_itself_failed_is_not_labelled_as_scanning_nothing() -> None:
    """A non-zero exit is nmap refusing or dying, and stderr says why. Reading
    its empty stdout for runstats would call that run one that found no
    hosts -- a diagnosis of the target for a failure of the tool.

    Written because the mutant that dropped the return-code guard survived:
    nothing fed the tool a failed run.
    """
    fake = _fake_proc(stdout="", rc=1)
    fake.stderr = "QUITTING!\n"
    with patch.object(nmap_tool, "run_sealed", return_value=fake):
        result = run_nmap("target.htb", flags="-T4 -p 22")
    assert result["returncode"] == 1
    assert "scanned no hosts" not in result.get("error", "")


def test_output_nmap_could_not_have_written_counts_as_nothing_scanned():
    """A run that produced no parseable XML did not look. Treating unparseable
    output as a clean scan is the same defect one layer down.
    """
    fake = _fake_proc(stdout="", rc=0)
    with patch.object(nmap_tool, "run_sealed", return_value=fake):
        result = run_nmap("nowhere.invalid", flags="-T4 -p 22")
    assert "scanned no hosts" in result["error"]


def test_a_run_cut_short_before_runstats_did_not_look():
    """Nmap closes every completed run with runstats. A document that parses
    but carries none came from a run that died mid-scan -- killed on a
    wrapper timeout, or out of memory -- and reporting no open ports for it
    is the same lie as reporting none for a name that never resolved.

    Written because the mutant that made this branch return False survived
    the first harness: nothing fed the tool this shape.
    """
    fake = _fake_proc(stdout="<nmaprun><scaninfo/></nmaprun>", rc=0)
    with patch.object(nmap_tool, "run_sealed", return_value=fake):
        result = run_nmap("target.htb", flags="-T4 -p 22")
    assert "scanned no hosts" in result["error"]


def test_a_scan_that_reached_a_host_carries_no_error():
    fake = _fake_proc(stdout=_XML_ONE_HOST, rc=0)
    with patch.object(nmap_tool, "run_sealed", return_value=fake):
        result = run_nmap("target.htb", flags="-T4 -p 22")
    assert result.get("error") is None


# ── product/version capture (version-aware CVE matching foundation) ────

_XML_SV_PORT = (
    '<port protocol="tcp" portid="22">'
    '<state state="open" reason="syn-ack"/>'
    '<service name="ssh" product="OpenSSH" version="6.6.1p1 Ubuntu" '
    'method="probed" conf="10">'
    "<cpe>cpe:/a:openbsd:openssh:6.6.1p1</cpe>"
    "</service>"
    "</port>"
)


def test_parse_ports_captures_product_and_version():
    ports = nmap_tool._parse_ports(_XML_SV_PORT)
    assert len(ports) == 1
    assert ports[0]["service"] == "ssh"
    assert ports[0]["product"] == "OpenSSH"
    assert ports[0]["version"] == "6.6.1p1 Ubuntu"


def test_parse_ports_captures_how_nmap_named_the_service():
    """The fingerprinter needs to know a reading from a lookup.

    nmap reports both under the same attribute name, so a parser that drops
    ``method`` leaves every consumer unable to tell "-sV read this" from "the
    port number is listed as this in nmap-services".
    """
    ports = nmap_tool._parse_ports(_XML_SV_PORT)
    assert ports[0]["service_method"] == "probed"


def test_parse_ports_reports_a_table_lookup_as_such():
    xml = (
        '<port protocol="tcp" portid="3000">'
        '<state state="open" reason="syn-ack"/>'
        '<service name="ppp" method="table" conf="3"/>'
        "</port>"
    )
    ports = nmap_tool._parse_ports(xml)
    assert ports[0]["service"] == "ppp"
    assert ports[0]["service_method"] == "table"


def test_parse_ports_leaves_the_method_empty_when_nmap_omits_it():
    """Empty means the scan did not say, which is neither a read nor a guess."""
    ports = nmap_tool._parse_ports(_XML_ONE_PORT)
    assert ports[0]["service_method"] == ""


def test_parse_ports_missing_product_version_defaults_empty():
    """Self-closing <service name=.../> (no -sV data) yields empty strings,
    never missing keys, so downstream consumers stay total.
    """
    ports = nmap_tool._parse_ports(_XML_ONE_PORT)
    assert len(ports) == 1
    assert ports[0]["service"] == "http"
    assert ports[0]["product"] == ""
    assert ports[0]["version"] == ""


# ── mass-open (fake-ip proxy / tarpit) guard ──────────────────────────


def test_mass_open_flags_untrusted_scan():
    """A scan with implausibly many open ports (fake-ip proxy / tarpit) is
    flagged mass_open so intel can skip a meaningless CVE spray.
    """
    many = "".join(
        f'<port protocol="tcp" portid="{i}">'
        '<state state="open" reason="syn-ack"/>'
        f'<service name="svc{i}"/></port>'
        for i in range(1, 151)
    )
    fake = _fake_proc(stdout=f"<nmaprun>{many}{_RUNSTATS_ONE_HOST}</nmaprun>", rc=0)
    with patch.object(nmap_tool, "run_sealed", return_value=fake):
        res = run_nmap("scanme.test", flags="-sV")
    assert res.get("mass_open") is True
    assert res["open_count"] == 150


def test_normal_scan_not_flagged_mass_open():
    fake = _fake_proc(stdout=f"<nmaprun>{_XML_ONE_PORT}{_RUNSTATS_ONE_HOST}</nmaprun>", rc=0)
    with patch.object(nmap_tool, "run_sealed", return_value=fake):
        res = run_nmap("scanme.test", flags="-sV")
    assert res.get("mass_open") is None
    assert res["ports"] and res["ports"][0]["port"] == 80


# ── discovery / mass-open helpers ─────────────────────────────────────


def test_strip_sv_removes_only_sV():
    assert nmap_tool._strip_sv(["-sV", "-T4", "--top-ports", "1000"]) == [
        "-T4",
        "--top-ports",
        "1000",
    ]


def test_strip_sv_preserves_port_scope():
    assert nmap_tool._strip_sv(["-sV", "-p", "80,443", "-Pn"]) == [
        "-p",
        "80,443",
        "-Pn",
    ]


def test_strip_sv_noop_without_sV():
    assert nmap_tool._strip_sv(["-T4", "--top-ports", "100"]) == [
        "-T4",
        "--top-ports",
        "100",
    ]


def test_mark_mass_open_flags_and_returns_true():
    parsed = {"ports": [{"port": i, "state": "open"} for i in range(1, 151)]}
    assert nmap_tool._mark_mass_open(parsed) is True
    assert parsed["mass_open"] is True
    assert parsed["open_count"] == 150


def test_mark_mass_open_below_threshold_returns_false():
    parsed = {"ports": [{"port": 80, "state": "open"}]}
    assert nmap_tool._mark_mass_open(parsed) is False
    assert "mass_open" not in parsed
    assert "open_count" not in parsed


# ── discovery-first guarantees ────────────────────────────────────────


def test_mass_open_skips_sV_entirely():
    """On a mass-open discovery result (fake-ip / tunnel / tarpit) run_nmap must
    NOT run -sV at all: exactly one version-less scan, no version spray. A
    single-element side_effect makes any second nmap call raise loudly.
    """
    many = "".join(
        f'<port protocol="tcp" portid="{i}">'
        '<state state="open" reason="syn-ack"/>'
        f'<service name="svc{i}"/></port>'
        for i in range(1, 151)
    )
    disco = _fake_proc(stdout=f"<nmaprun>{many}{_RUNSTATS_ONE_HOST}</nmaprun>", rc=0)
    with patch.object(nmap_tool, "run_sealed", side_effect=[disco]) as m:
        res = run_nmap("scanme.test", flags="-sV -T4 --top-ports 1000")
    assert res["mass_open"] is True
    assert res["open_count"] == 150
    assert m.call_count == 1  # discovery only — no scoped -sV
    assert "-sV" not in m.call_args_list[0][0][0]  # discovery carries no -sV


def test_discovery_pass_is_version_less_and_keeps_scope():
    """The discovery pass strips -sV but preserves the requested port scope."""
    disco = _fake_proc(stdout=_XML_ONE_PORT, rc=0)
    targeted = _fake_proc(stdout=_XML_ONE_PORT_SV, rc=0)
    with patch.object(nmap_tool, "run_sealed", side_effect=[disco, targeted]) as m:
        run_nmap("scanme.test", flags="-sV -T4 --top-ports 1000")
    disco_argv = m.call_args_list[0][0][0]
    assert "-sV" not in disco_argv
    assert "--top-ports" in disco_argv  # scope preserved


def test_non_sV_scan_single_pass_no_discovery():
    """A caller passing explicit non-sV flags gets one scan, no discovery-first."""
    fake = _fake_proc(stdout=f"<nmaprun>{_XML_ONE_PORT}{_RUNSTATS_ONE_HOST}</nmaprun>", rc=0)
    with patch.object(nmap_tool, "run_sealed", side_effect=[fake]) as m:
        res = run_nmap("scanme.test", flags="-T4 --top-ports 100")
    assert m.call_count == 1
    assert res["ports"][0]["port"] == 80


# ── the finder, exercised and not merely read ─────────────────────────


def test_a_finder_told_a_path_that_does_not_exist_keeps_looking(tmp_path, monkeypatch):
    """NMAP_PATH naming an absent file must not outrank a real binary.

    The env branch was the only one any test ran: the architecture test
    writes the override file, so a mutant dropping the existence check
    survives in all nine finders. Coverage of the remaining branches came
    from the machine -- green locally where nmap is installed, green in CI
    where it is not, and never from an assertion.
    """
    monkeypatch.setenv("NMAP_PATH", str(tmp_path / "absent"))
    with patch.object(nmap_tool.shutil, "which", return_value="/decoy/nmap"):
        assert nmap_tool.find_nmap() == "/decoy/nmap"


def test_the_finder_checks_package_directories_when_path_is_silent(monkeypatch):
    """Nmap arrives from a system package, so PATH is not the last word."""
    monkeypatch.delenv("NMAP_PATH", raising=False)
    target = nmap_tool._FALLBACK_PATHS[0]
    with (
        patch.object(nmap_tool.shutil, "which", return_value=None),
        patch.object(nmap_tool.os.path, "exists", lambda p: p == target),
    ):
        assert nmap_tool.find_nmap() == target


def test_the_finder_reports_absence_instead_of_guessing(monkeypatch):
    monkeypatch.delenv("NMAP_PATH", raising=False)
    with (
        patch.object(nmap_tool.shutil, "which", return_value=None),
        patch.object(nmap_tool.os.path, "exists", return_value=False),
    ):
        assert nmap_tool.find_nmap() is None


def test_a_missing_binary_is_named_in_the_error_not_raised():
    """The handler for an absent nmap ran on no machine that has one."""
    with patch.object(nmap_tool, "run_sealed", side_effect=FileNotFoundError):
        result = run_nmap("scanme.test")
    assert "not found" in result["error"]
    assert "apt install nmap" in result["error"], "the error must name the fix, not just the fault"
    assert result["ports"] == []
