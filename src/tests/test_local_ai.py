"""
Local AI (Ollama in Docker) and the Local / Cloud switch.
No test starts Docker or talks to a real model: the model server is replaced by fakes.
"""
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import config  # noqa: E402
from src import ai_helper, database, evidence, local_ai, parsers  # noqa: E402

KOLKATA = {"timezone": "Asia/Kolkata", "skew_seconds": 0, "year": 2026}


@pytest.fixture(autouse=True)
def temp_dirs(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "OUTPUT_DIR", tmp_path / "output")
    monkeypatch.setattr(config, "EVIDENCE_DIR", tmp_path / "evidence")
    monkeypatch.setattr(config, "CUSTODY_LOG_PATH", tmp_path / "evidence" / "custody.log")
    monkeypatch.setattr(config, "AI_SUMMARY_PATH", tmp_path / "output" / "ai_summary.json")
    monkeypatch.delenv("AI_MODE", raising=False)
    monkeypatch.setattr(ai_helper, "_read_env_file", lambda: {})
    return tmp_path


def _case():
    conn = database.connect(":memory:")
    line = "Oct  9 02:31:10 h sshd[1]: Failed password for root from 203.0.113.45 port 1 ssh2"
    database.replace_source(conn, "t/auth.log", [parsers.parse_line(line, "t/auth.log", KOLKATA, set())[0]], [], [])
    database.save_detections(conn, [{"rule": "x", "severity": "HIGH", "title": "t", "description": "d",
                                     "event_ids": [1]}])
    return conn


def _custody():
    return [l for l in evidence.read_custody_log() if "AI_" in l]


# --- the switch -------------------------------------------------------------
def test_mode_defaults_to_cloud_and_is_saved():
    assert ai_helper.get_mode() == "cloud"
    ai_helper.set_mode("local", "analyst")
    assert ai_helper.get_mode() == "local"
    assert any("AI_MODE_CHANGED" in l and '"to": "local"' in l for l in _custody())


@pytest.mark.parametrize("bad", ["", "LOCAL", "both", "gemini", "local; rm -rf /"])
def test_mode_rejects_anything_else(bad):
    with pytest.raises(ValueError):
        ai_helper.set_mode(bad)
    assert ai_helper.get_mode() == "cloud"


def test_mode_can_come_from_env(monkeypatch):
    monkeypatch.setenv("AI_MODE", "local")
    assert ai_helper.get_mode() == "local"


# --- local mode never falls back to the cloud ----------------------------
def test_local_failure_never_calls_the_cloud(monkeypatch):
    ai_helper.set_mode("local")
    called = []
    monkeypatch.setattr(ai_helper, "_ask_gemini", lambda p, f: called.append(f) or {"narrative": "x [#1]."})
    monkeypatch.setattr(local_ai, "ready", lambda: (True, "fake"))
    monkeypatch.setattr(local_ai, "generate", lambda p: (_ for _ in ()).throw(TimeoutError()))
    result = ai_helper.explain_incident(_case())
    assert result["source"] == "rule-based"
    assert called == []
    assert any("AI_CALL_FAILED" in l and '"where": "local"' in l for l in _custody())


def test_local_not_running_gives_rule_based_without_a_call(monkeypatch):
    ai_helper.set_mode("local")
    monkeypatch.setattr(ai_helper, "_ask_gemini", lambda p, f: pytest.fail("cloud was called"))
    monkeypatch.setattr(local_ai, "ready", lambda: (False, "Local AI: not running"))
    assert ai_helper.explain_incident(_case())["source"] == "rule-based"
    assert not [l for l in _custody() if "AI_CALL" in l]


def test_local_story_is_checked_and_logged(monkeypatch):
    ai_helper.set_mode("local")
    seen = []
    monkeypatch.setattr(local_ai, "ready", lambda: (True, "fake"))
    monkeypatch.setattr(local_ai, "model", lambda: "qwen2.5:7b")
    monkeypatch.setattr(local_ai, "generate",
                        lambda p: seen.append(p) or json.dumps({"narrative": "IP_1 tried root [#1]."}))
    result = ai_helper.explain_incident(_case())
    assert result["source"] == "ai" and result["model"] == "qwen2.5:7b (local)"
    assert "203.0.113.45" in result["text"]                  # put back locally
    assert "203.0.113.45" not in seen[0]                     # still redacted in the prompt
    assert any('"where": "local"' in l and "prompt_sha256" in l for l in _custody())
    # An invented event number is still thrown away, same as in cloud mode.
    monkeypatch.setattr(local_ai, "generate", lambda p: json.dumps({"narrative": "Root [#1, #77]."}))
    assert ai_helper.explain_incident(_case())["source"] == "rule-based"


def test_cloud_mode_uses_gemini(monkeypatch):
    monkeypatch.setattr(local_ai, "generate", lambda p: pytest.fail("local was called"))
    monkeypatch.setattr(ai_helper, "_ask_gemini", lambda p, f: {"narrative": "Root [#1].", "_model": "g"})
    assert ai_helper.explain_incident(_case())["source"] == "ai"


# --- the container: fixed commands only ------------------------------------
def test_model_name_is_checked(monkeypatch):
    for good in ("qwen2.5:7b", "llama3.2:3b", "phi4-mini"):
        monkeypatch.setenv("OLLAMA_MODEL", good)
        assert local_ai.model() == good
    for bad in ("qwen; rm -rf /", "../x", "a b", "x:y:z", "$(id)"):
        monkeypatch.setenv("OLLAMA_MODEL", bad)
        with pytest.raises(ValueError):
            local_ai.model()


def test_pull_args_refuse_bad_names():
    assert local_ai._pull_args("qwen2.5:7b") == ["exec", "arixa-ollama", "ollama", "pull", "qwen2.5:7b"]
    with pytest.raises(ValueError):
        local_ai._pull_args("x && whoami")


def test_up_and_down_args():
    gpu = local_ai._up_args(gpu=True)
    cpu = local_ai._up_args(gpu=False)
    assert str(local_ai.COMPOSE_GPU) in gpu and str(local_ai.COMPOSE_GPU) not in cpu
    assert gpu[-2:] == ["up", "-d"]
    down = local_ai._down_args()
    assert down[-1] == "down" and "-v" not in down          # never deletes the downloaded model


def test_container_listens_on_this_computer_only():
    text = local_ai.COMPOSE.read_text(encoding="utf-8")
    assert '"127.0.0.1:11434:11434"' in text


def test_unknown_job_action_is_refused():
    with pytest.raises(ValueError):
        local_ai.start_job("pull-anything")


def test_status_when_nothing_is_running(monkeypatch):
    monkeypatch.setenv("OLLAMA_URL", "http://127.0.0.1:9")    # closed port
    s = local_ai.status(fresh=True)
    assert s["running"] is False and s["model_ready"] is False
    ok, msg = local_ai.ready()
    assert not ok and "not running" in msg


def test_progress_bars_collapse_to_one_line(monkeypatch):
    """Ollama and Docker redraw progress bars in place; the job log keeps one line per bar."""
    import io
    redraw = "\x1b[?25l\x1b[1G"
    text = (redraw.join(f"{s} pulling manifest" for s in "⠋⠙⠹") + "\x1b[K\n"
            + "".join(f"\x1b[1Gpulling 2bada8a74506:  {p}% ▕██  ▏ {p/20:.1f} GB/4.7 GB\x1b[K" for p in (10, 36, 100))
            + "\nab12cd34ef56 Downloading 1.1GB\rab12cd34ef56 Downloading 1.9GB\rab12cd34ef56 Pull complete\nsuccess\n")

    class FakeProc:
        stdout = io.StringIO(text)
        def wait(self): return 0
        def kill(self): pass

    monkeypatch.setattr(local_ai.labctl, "docker_path", lambda: "docker")
    monkeypatch.setattr(local_ai.subprocess, "Popen", lambda *a, **k: FakeProc())
    local_ai._job["output"] = []
    assert local_ai._run(["version"], 10) == 0
    out = local_ai._job["output"]
    assert out == ["pulling manifest", "pulling 2bada8a74506:  100% ▕██  ▏ 5.0 GB/4.7 GB",
                   "ab12cd34ef56 Pull complete", "success"], out


def test_redrawn_block_does_not_repeat():
    """`ollama pull` redraws "pulling manifest" and the bar together on every update; the log
    must still show each of them once (it used to grow by a pair of lines per update)."""
    local_ai._job["output"] = []
    for p in (59, 60, 61, 62):
        local_ai._say("pulling manifest")
        local_ai._say(f"pulling 2bada8a74506:  {p}% ▕███ ▏ 2.9 GB/4.7 GB  5.4 MB/s")
    assert local_ai._job["output"] == ["pulling manifest",
                                       "pulling 2bada8a74506:  62% ▕███ ▏ 2.9 GB/4.7 GB  5.4 MB/s"]
    local_ai._say("verifying sha256 digest")
    local_ai._say("success")
    assert local_ai._job["output"][-2:] == ["verifying sha256 digest", "success"]


def test_bare_citations_are_bracketed_and_still_checked():
    """A local model's "#12" counts as a citation, but must still be a real flagged event."""
    from src import ai_helper
    assert ai_helper.bracket_citations("Web shell (#182, #198) then [#8, #9] and x#5") == \
        "Web shell ([#182], [#198]) then [#8, #9] and x#5"
    assert ai_helper.bracket_citations("#18088 to #18405 failed") == "[#18088] to [#18405] failed"


# --- what the story sees, and the check shown next to it --------------------
def _events(n):
    return {i: {"id": i, "timestamp_utc": f"2026-10-09T02:{i // 60:02d}:{i % 60:02d}Z"} for i in range(1, n + 1)}


def test_story_always_sees_every_alert_and_the_newest_events():
    events = _events(300)
    detections = [
        {"severity": "HIGH", "event_ids": list(range(1, 201))},     # long brute force
        {"severity": "CRITICAL", "event_ids": [201]},                # the successful login
        {"severity": "WARN", "event_ids": [5, 150]},
        {"severity": "CRITICAL", "event_ids": [298, 299]},
    ]
    picked = ai_helper.pick_story_events(detections, events, 20)
    assert len(picked) == 20 and picked == sorted(picked)
    for must in (1, 200, 201, 5, 150, 298, 299, 300):              # each alert's first + last, newest
        assert must in picked
    # The old way (first 60 by time) would have shown only the brute force.
    assert ai_helper.pick_story_events(detections, events, 500) == list(range(1, 301))


def test_story_reports_how_well_it_is_backed(monkeypatch):
    monkeypatch.setattr(ai_helper, "_ask_gemini", lambda p, f: {"narrative": "Root was tried [#1].", "_model": "g"})
    result = ai_helper.explain_incident(_case())
    assert result["verification"] == {"cited": 1, "verified": 1, "alerts": 1, "alerts_cited": 1,
                                      "events_sent": 1, "events_flagged": 1}
    saved = json.loads(config.AI_SUMMARY_PATH.read_text(encoding="utf-8"))
    assert saved["verification"]["verified"] == 1


def test_warm_up_runs_once_and_only_when_needed(monkeypatch):
    calls = []
    monkeypatch.setattr(local_ai, "_warm_up", lambda: calls.append(1))
    base = {"running": True, "model": "m", "model_ready": True, "loaded": False, "gpu": None, "error": None}
    monkeypatch.setattr(local_ai, "status", lambda fresh=False: dict(base))
    local_ai._warming["busy"] = True                              # already warming -> nothing new
    assert local_ai.warm_up_in_background() is False
    local_ai._warming["busy"] = False
    assert local_ai.warm_up_in_background() is True
    for _ in range(100):
        if not local_ai.warming():
            break
        import time; time.sleep(0.01)
    assert calls == [1] and not local_ai.warming()
    for state in ({"loaded": True}, {"model_ready": False}, {"running": False}):
        monkeypatch.setattr(local_ai, "status", lambda fresh=False, st=state: {**base, **st})
        assert local_ai.warm_up_in_background() is False
    assert calls == [1]
