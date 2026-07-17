"""Environment capture: content-addressed blob store plus pre/post file images
recorded through the recorder."""

import pytest

from tracewall import capture, recorder, session
from tracewall.config import Config
from tracewall.schema import EV_TOOL_CALL, EV_TOOL_RESULT, MODE_ENFORCE


@pytest.fixture(autouse=True)
def isolated_home(tmp_path, monkeypatch):
    monkeypatch.setenv("TRACEWALL_HOME", str(tmp_path / "tw"))
    yield


def test_blob_roundtrip_and_dedup():
    a = capture.put_text("hello world")
    b = capture.put_text("hello world")
    assert a == b, "identical content must dedup to one blob"
    assert capture.get_text(a) == "hello world"


def test_blob_scrubs_secrets():
    sha = capture.put_text("token=ghp_abcdefghijklmnopqrstuvwxyz0123456789")
    stored = capture.get_text(sha)
    assert "ghp_abcdefghijklmnop" not in stored
    assert "redacted:github-token" in stored


def test_snapshot_missing_file_is_none():
    assert capture.snapshot_file("/does/not/exist", None) is None


def test_snapshot_reads_file(tmp_path):
    f = tmp_path / "note.txt"
    f.write_text("original contents")
    sha = capture.snapshot_file(str(f), None)
    assert capture.get_text(sha) == "original contents"


def _cfg():
    c = Config()
    c.mode = MODE_ENFORCE
    return c


def test_recorder_captures_pre_and_post_images(tmp_path):
    target = tmp_path / "app.py"
    target.write_text("print('before')\n")
    sid = "cap-1"
    cfg = _cfg()

    # PreToolUse for a Write -> pre-image captured from current disk contents.
    recorder.handle_tool_call(cfg=cfg, session_id=sid, tool="Write",
                              tool_input={"file_path": str(target),
                                          "content": "print('after')\n"},
                              cwd=str(tmp_path))
    # The tool "runs": the file now has new contents.
    target.write_text("print('after')\n")
    # PostToolUse -> post-image captured.
    recorder.handle_tool_result(cfg=cfg, session_id=sid, tool="Write",
                                tool_response={"ok": True},
                                tool_input={"file_path": str(target)},
                                cwd=str(tmp_path))

    events = session.read_events(sid)
    call = next(e for e in events if e.get("event") == EV_TOOL_CALL)
    result = next(e for e in events if e.get("event") == EV_TOOL_RESULT)
    assert capture.get_text(call["pre_blob"]) == "print('before')\n"
    assert capture.get_text(result["post_blob"]) == "print('after')\n"


def test_capture_disabled_records_no_blobs(tmp_path):
    target = tmp_path / "x.txt"
    target.write_text("data")
    cfg = _cfg()
    cfg.capture = False
    recorder.handle_tool_call(cfg=cfg, session_id="cap-2", tool="Write",
                              tool_input={"file_path": str(target), "content": "y"},
                              cwd=str(tmp_path))
    call = next(e for e in session.read_events("cap-2") if e.get("event") == EV_TOOL_CALL)
    assert call["pre_blob"] is None
