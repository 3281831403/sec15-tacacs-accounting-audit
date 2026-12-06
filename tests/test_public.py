"""Public acceptance tests for the TACACS+ accounting audit exercise."""

from __future__ import annotations

import pytest

from tacaudit import (
    STAGES,
    build_report,
    decode_packet,
    evaluate_sessions,
    merge_records,
    pair_records,
    profile,
    run_audit,
)


def packet(
    seq=1,
    session_id=100,
    acct_flags=1,
    address="192.0.2.10",
    args=None,
    version=12,
    kind=2,
    length=64,
):
    body = {
        "user": "alice",
        "port": "tty0",
        "rem_addr": address,
        "flags": acct_flags,
        "args": ["task_id=t1", "service=shell"] if args is None else args,
    }
    return {
        "version": version,
        "type": kind,
        "seq": seq,
        "flags": 0,
        "session_id": session_id,
        "length": length,
        "body": body,
    }


START = ["task_id=t1", "service=shell", "start_time=100"]
STOP = ["task_id=t1", "service=shell", "stop_time=160", "elapsed_time=60", "status=success"]


def test_vocabulary_and_envelope():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["version"] == 12 and front["type"] == 2
    assert decode_packet(packet())["state"] == "decoded"
    assert decode_packet(packet())["stages"] == ["decode"]

    with pytest.raises(ValueError):
        decode_packet(packet(version=192))
    with pytest.raises(ValueError):
        decode_packet(packet(kind=3))
    with pytest.raises(ValueError):
        decode_packet({key: value for key, value in packet().items() if key != "body"})


def test_sequence_and_session_bounds():
    with pytest.raises(ValueError):
        decode_packet(packet(seq=0))
    assert decode_packet(packet(seq=255))["state"] == "decoded"
    with pytest.raises(ValueError):
        decode_packet(packet(session_id=0))
    assert decode_packet(packet(session_id=2 ** 32 - 1))["state"] == "decoded"
    with pytest.raises(ValueError):
        decode_packet(packet(session_id=2 ** 32))


def test_argument_syntax():
    with pytest.raises(ValueError):
        decode_packet(packet(args=["task_id=t1", "SERVICE=shell"]))
    with pytest.raises(ValueError):
        decode_packet(packet(args=["task_id="]))
    with pytest.raises(ValueError):
        decode_packet(packet(args=["task_id = t1"]))
    with pytest.raises(ValueError):
        decode_packet(packet(args=["task_id=t1", "task_id=t2"]))
    with pytest.raises(ValueError):
        decode_packet(packet(args=["service=shell"]))
    many = ["task_id=t1"] + ["arg%d=v" % index for index in range(8)]
    with pytest.raises(ValueError):
        decode_packet(packet(args=many))


def test_merge_keeps_tasks_apart():
    first = decode_packet(packet(seq=2, args=["task_id=t1", "service=shell"]))
    second = decode_packet(packet(seq=1, args=["task_id=t2", "service=shell"]))
    merged = merge_records([first, second])
    assert merged["state"] == "merged" and merged["stages"] == ["decode", "merge"]
    assert [(item["session_id"], item["task_id"]) for item in merged["groups"]] == [
        (100, "t1"),
        (100, "t2"),
    ]


def test_elapsed_must_match_exactly():
    skewed = ["task_id=t1", "service=shell", "stop_time=160", "elapsed_time=61", "status=success"]
    report = run_audit([packet(seq=1, acct_flags=1, args=START), packet(seq=2, acct_flags=2, args=skewed)])
    assert report["state"] == "reported" and report["stages"] == list(STAGES)
    assert report["sessions"][0]["state"] == "rejected"
    assert report["sessions"][0]["reason"] == "inconsistent_elapsed"
    assert report["counts"]["rejected"] == 1

    good = run_audit([packet(seq=1, acct_flags=1, args=START), packet(seq=2, acct_flags=2, args=STOP)])
    assert good["sessions"][0]["state"] == "settled"
    assert good["counts"]["settled"] == 1