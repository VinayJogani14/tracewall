"""Log retention: select which sessions to prune, and garbage-collect blobs no
surviving session references."""

import pytest

from tracewall import capture, recorder, session
from tracewall.config import Config
from tracewall.schema import MODE_ENFORCE


@pytest.fixture(autouse=True)
def isolated_home(tmp_path, monkeypatch):
    monkeypatch.setenv("TRACEWALL_HOME", str(tmp_path))
    yield


def test_select_prunable_keep_last():
    entries = [("a", 100.0), ("b", 200.0), ("c", 300.0)]
    doomed = session.select_prunable(entries, now=400, max_age_days=None, keep_last=1)
    assert set(doomed) == {"a", "b"}  # keep only newest (c)


def test_select_prunable_max_age():
    now = 1_000_000.0
    entries = [("old", now - 40 * 86400), ("new", now - 1 * 86400)]
    doomed = session.select_prunable(entries, now=now, max_age_days=30, keep_last=None)
    assert doomed == ["old"]


def test_select_prunable_nothing_when_no_policy():
    entries = [("a", 1.0), ("b", 2.0)]
    assert session.select_prunable(entries, now=10, max_age_days=None, keep_last=None) == []


def test_gc_removes_orphaned_blob():
    sha = capture.put_text("orphaned data")
    assert capture.get_text(sha) == "orphaned data"
    removed = capture.gc_blobs(set())          # nothing is referenced
    assert removed >= 1
    assert capture.get_text(sha) is None


def test_gc_keeps_referenced_blob():
    sha = capture.put_text("keep me")
    capture.gc_blobs({sha})
    assert capture.get_text(sha) == "keep me"


def test_referenced_blobs_collects_from_sessions():
    cfg = Config()
    cfg.mode = MODE_ENFORCE
    recorder.handle_tool_call(cfg=cfg, session_id="s", tool="Read",
                              tool_input={"file_path": "/tmp/x"}, cwd="/p")
    recorder.handle_tool_result(cfg=cfg, session_id="s", tool="Read",
                                tool_response="content the agent read",
                                tool_input={"file_path": "/tmp/x"})
    refs = capture.referenced_blobs()
    assert len(refs) >= 1
    # A GC that passes the real reference set must not delete it.
    capture.gc_blobs(refs)
    assert capture.referenced_blobs() == refs
