"""
Tests for the exports (src/exports.py) and the case bundle.   Run with:   python -m pytest -q
"""
import csv
import io
import json
import re
import sys
import zipfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import config  # noqa: E402
from src import database, exports, pipeline, report, validate  # noqa: E402

ID_RE = re.compile(r"^[a-z0-9-]+--[0-9a-f]{8}-[0-9a-f]{4}-[45][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")


@pytest.fixture(scope="module")
def conn(tmp_path_factory):
    saved = {name: getattr(config, name) for name in validate.PATH_SETTINGS}
    validate._point_config_at(tmp_path_factory.mktemp("case"))
    pipeline.ingest([config.SAMPLE_LOGS_DIR / "scenario1_ssh_bruteforce",
                     config.SAMPLE_LOGS_DIR / "scenario3_multi_timezone"], verbose=False)
    c = database.connect()
    yield c
    c.close()
    for name, value in saved.items():
        setattr(config, name, value)


def test_timesketch_has_required_fields_and_tags(conn):
    out = io.StringIO()
    n = exports.timesketch_jsonl(conn, out)
    rows = [json.loads(line) for line in out.getvalue().splitlines()]
    assert n == len(rows) == database.stats(conn)["events"]
    for r in rows:
        assert r["message"] and r["timestamp_desc"] == "Event Recorded" and r["raw_log"]
        assert re.match(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\+00:00$", r["datetime"])
    tagged = [r for r in rows if r.get("tag")]
    assert any("R1-brute-force" in r["tag"] for r in tagged)
    assert any("T1110" in r.get("mitre_attack", []) for r in tagged)


def test_l2t_csv_has_the_17_plaso_columns(conn):
    out = io.StringIO()
    n = exports.l2t_csv(conn, out)
    rows = list(csv.reader(io.StringIO(out.getvalue())))
    assert rows[0] == exports.L2T_HEADER and len(rows) == n + 1
    assert all(len(r) == 17 for r in rows)
    assert re.match(r"^\d\d/\d\d/\d{4}$", rows[1][0]) and rows[1][2] == "UTC"
    assert any("R1-brute-force" in r[14] for r in rows[1:])


def test_stix_bundle_has_only_external_attacker_ips(conn):
    b = exports.stix_bundle(conn)
    assert b["type"] == "bundle"
    ids = {o["id"] for o in b["objects"]}
    for o in b["objects"]:
        assert ID_RE.match(o["id"]), o["id"]
        if o["type"] != "ipv4-addr":
            assert o["spec_version"] == "2.1"
        for ref in [o.get("sighting_of_ref"), o.get("source_ref"), o.get("target_ref"), *o.get("object_refs", [])]:
            assert ref is None or ref in ids                    # every reference resolves inside the bundle
    patterns = [o["pattern"] for o in b["objects"] if o["type"] == "indicator"]
    assert "[ipv4-addr:value = '203.0.113.45']" in patterns
    assert not any("10.0.0." in p for p in patterns)           # the pivot is internal: not an IOC
    techniques = {r["external_id"] for o in b["objects"] if o["type"] == "attack-pattern"
                  for r in o["external_references"]}
    assert {"T1110", "T1078", "T1021.004"} <= techniques


@pytest.mark.parametrize("ip, external", [
    ("203.0.113.45", True), ("198.51.100.7", True), ("8.8.8.8", True), ("2001:db8::1", True),
    ("10.0.0.15", False), ("192.168.5.11", False), ("172.20.1.1", False), ("127.0.0.1", False),
    ("100.64.1.1", False), ("fe80::1", False), ("::ffff:10.0.0.1", False), ("not-an-ip", False),
])
def test_external_ip_rule(ip, external):
    assert exports.is_external(ip) is external


def test_case_bundle_contains_the_exports(conn):
    z = zipfile.ZipFile(io.BytesIO(report.build_case_bundle(conn)))
    names = set(z.namelist())
    assert {"exports/" + n for n in exports.FILES.values()} <= names
    assert json.loads(z.read("exports/iocs_stix2.json"))["type"] == "bundle"
