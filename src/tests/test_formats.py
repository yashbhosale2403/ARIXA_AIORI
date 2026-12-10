"""
Tests for the extra log formats: journald JSON and Windows Security events.
Run with:   python -m pytest -q
"""
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import config  # noqa: E402
from src import database, detect, parsers, pipeline, validate  # noqa: E402

KOLKATA = {"timezone": "Asia/Kolkata", "skew_seconds": 0, "year": 2026}
SAMPLES = Path(__file__).resolve().parents[1] / "sample_uploads"


def parse(line, notes=None):
    """(event, details) for a parsed line, or the gap reason as a string."""
    event, reason = parsers.parse_line(line, "test.log", KOLKATA, set() if notes is None else notes)
    if reason:
        return reason
    return event, parsers.details_from_raw(event["log_format"], line)


@pytest.fixture()
def case(tmp_path):
    saved = {name: getattr(config, name) for name in validate.PATH_SETTINGS}
    validate._point_config_at(tmp_path)
    yield tmp_path
    for name, value in saved.items():
        setattr(config, name, value)


def test_journald_json_is_parsed_as_linux_auth():
    line = json.dumps({"__REALTIME_TIMESTAMP": "1791494043512318", "_HOSTNAME": "bastion01",
                       "SYSLOG_IDENTIFIER": "sshd", "_PID": "2211",
                       "MESSAGE": "Failed password for root from 203.0.113.45 port 50122 ssh2"})
    event, details = parse(line)
    assert (event["timestamp_utc"], event["log_format"]) == ("2026-10-08T21:14:03Z", parsers.AUTH)
    assert details["kind"] == "auth_fail" and event["source_ip"] == "203.0.113.45"
    assert details["host"] == "bastion01"


def test_journald_byte_array_message_is_decoded():
    msg = list("Accepted password for alice from 10.0.0.9 port 1 ssh2".encode())
    line = json.dumps({"__REALTIME_TIMESTAMP": "1791494043000000", "_HOSTNAME": "h",
                       "SYSLOG_IDENTIFIER": "sshd", "MESSAGE": msg})
    assert parse(line)[1]["kind"] == "auth_success"


def test_other_json_stays_a_gap_with_a_clear_reason():
    reason = parse('{"event": "deny", "src": "1.2.3.4"}')
    assert isinstance(reason, str) and "neither a journald export" in reason


WEVTUTIL = ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
            "<Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>{eid}</EventID>"
            "<TimeCreated SystemTime='2026-10-10T05:31:{sec:02d}.1234567Z'/><Computer>DC01.corp.local</Computer>"
            "</System><EventData>{data}</EventData></Event>")


def _evt(eid, sec, **data):
    return WEVTUTIL.format(eid=eid, sec=sec, data="".join(f"<Data Name='{k}'>{v}</Data>" for k, v in data.items()))


def test_windows_xml_failed_logon():
    line = _evt(4625, 3, TargetUserName="administrator", IpAddress="::ffff:198.51.100.23", LogonType="3")
    event, details = parse(line)
    assert (event["timestamp_utc"], event["log_format"]) == ("2026-10-10T05:31:03Z", parsers.WINEVT)
    assert details["kind"] == "auth_fail" and event["source_ip"] == "198.51.100.23"
    assert event["username"] == "administrator" and details["host"] == "DC01.corp.local"


def test_wevtutil_output_on_one_line_is_split_into_events():
    line = _evt(4688, 1, SubjectUserName="a", CommandLine="whoami") + _evt(4688, 2, SubjectUserName="a",
                                                                            CommandLine="net user x /add")
    assert len(parsers.split_records(line)) == 2
    assert parsers.split_records("<Events>") == []


def test_pretty_printed_xml_gets_a_helpful_gap():
    reason = parse("<Event xmlns='x'><System><EventID>4625</EventID>")
    assert isinstance(reason, str) and "wevtutil" in reason


def test_xml_entities_are_refused():
    evil = '<!DOCTYPE x [<!ENTITY a "b">]><Event><System><EventID>1</EventID></System></Event>'
    assert isinstance(parse(evil), str)


def test_winlogbeat_and_nxlog_json():
    beat = json.dumps({"@timestamp": "2026-10-10T05:32:05.000Z", "winlog": {
        "event_id": 4624, "computer_name": "FS01", "provider_name": "Microsoft-Windows-Security-Auditing",
        "event_data": {"TargetUserName": "bob", "IpAddress": "10.0.0.5", "LogonType": "10"}}})
    event, details = parse(beat)
    assert event["log_format"] == parsers.WINEVT and details["kind"] == "auth_success"
    assert event["source_ip"] == "10.0.0.5"
    notes = set()
    nx = json.dumps({"EventTime": "2026-10-10 11:02:05", "EventID": 4688, "Hostname": "FS01",
                     "SubjectUserName": "bob", "CommandLine": "net user x /add"})
    event, details = parse(nx, notes)
    assert event["timestamp_utc"] == "2026-10-10T05:32:05Z"   # no offset -> the source's time zone (IST)
    assert details["kind"] == "process" and details["command"] == "net user x /add"
    assert any("assumed Asia/Kolkata" in n for n in notes)


def test_windows_sample_raises_the_expected_alerts(case):
    summary = pipeline.ingest([SAMPLES / "fs01_security.xml"], verbose=False)
    assert summary["gaps"] == 0
    rules = {d["rule"] for d in database.get_detections(database.connect())}
    assert {"R1-brute-force", "R2-successful-brute-force", "R8-T1136.001", "R8-T1098",
            "R8-T1003.002", "R8-T1490", "R8-T1059.001", "R8-T1070.001"} <= rules


def test_windows_commands_map_to_techniques():
    def technique(cmd):
        hits = [m for p, m, _, _ in detect.SENSITIVE_COMMANDS if p.search(cmd)]
        return hits[0] if hits else None
    assert technique("net user svc /add") == "T1136.001"
    assert technique("NET.EXE localgroup Administrators svc /add") == "T1098"
    assert technique(r"reg save HKLM\SAM C:\x.save") == "T1003.002"
    assert technique("vssadmin.exe Delete Shadows /all /quiet") == "T1490"
    assert technique("powershell -nop -enc SQBFAFgA") == "T1059.001"
    assert technique("wevtutil cl Security") == "T1070.001"
    assert technique("net user alice") is None               # reading accounts is not creating one
    assert technique("notepad.exe report.txt") is None


def test_folder_scan_picks_up_windows_and_json_exports(tmp_path):
    for name in ("auth.log", "sec.evtx", "journal.jsonl", "sec.xml", "notes.docx"):
        (tmp_path / name).write_text("x", encoding="utf-8")
    assert sorted(p.name for p in pipeline.find_log_files([tmp_path])) == \
        ["auth.log", "journal.jsonl", "sec.evtx", "sec.xml"]
