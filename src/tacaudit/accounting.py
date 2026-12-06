"""TACACS+ accounting audit: decode, merge, pair, evaluate and report."""

from __future__ import annotations

import re

ERROR = "invalid accounting record"
STAGES = ("decode", "merge", "pair", "evaluate", "report")
PACKET_KEYS = ("version", "type", "seq", "flags", "session_id", "length", "body")
BODY_KEYS = ("user", "port", "rem_addr", "flags", "args")
STATES = ("settled", "failed", "rejected", "open", "orphan", "corrupt")
MAX_RECORDS = 64
MAX_ARGS = 8
PLAIN64 = re.compile(r"^[\x20-\x7e]{1,64}$")
PLAIN32 = re.compile(r"^[\x20-\x7e]{1,32}$")
ARG = re.compile(r"^[a-z_]{1,20}=[\x21-\x7e]{1,128}$")


def _fail():
    raise ValueError(ERROR)


def _int(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool) or not low <= value <= high:
        _fail()
    return value


def _mapping(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _text(value, pattern):
    if not isinstance(value, str) or pattern.match(value) is None:
        _fail()
    return value


def _ipv4(value):
    text = _text(value, PLAIN64)
    parts = text.split(".")
    if len(parts) != 4:
        _fail()
    for part in parts:
        if not part.isdigit():
            _fail()
        if len(part) > 1 and part[0] == "0":
            _fail()
        if not 0 <= int(part) <= 255:
            _fail()
    return ".".join(str(int(part)) for part in parts)


def profile():
    """Report accounting vocabulary, limits and report states."""
    return {
        "stages": list(STAGES),
        "version": 12,
        "type": 2,
        "flags": [1, 2, 3],
        "states": list(STATES),
        "max_records": MAX_RECORDS,
        "max_args": MAX_ARGS,
    }


def decode_packet(packet):
    """Validate one accounting packet and normalize its body."""
    _mapping(packet, PACKET_KEYS)
    if packet["version"] != 12:
        _fail()
    if packet["type"] != 2:
        _fail()
    seq = _int(packet["seq"], 1, 255)
    flags = _int(packet["flags"], 0, 7)
    session_id = _int(packet["session_id"], 1, 2 ** 32 - 1)
    length = _int(packet["length"], 1, 4096)
    body = _mapping(packet["body"], BODY_KEYS)
    user = _text(body["user"], PLAIN64)
    port = _text(body["port"], PLAIN32)
    rem_addr = _ipv4(body["rem_addr"])
    acct_flags = _int(body["flags"], 1, 3)
    args = {}
    for item in _items(body["args"], 0, MAX_ARGS):
        text = _text(item, ARG)
        key, value = text.split("=", 1)
        if key in args:
            _fail()
        args[key] = value
    task_id = args.get("task_id")
    if task_id is None:
        _fail()
    return {
        "state": "decoded",
        "stage": "decode",
        "stages": [STAGES[0]],
        "record": {
            "session_id": session_id,
            "seq": seq,
            "flags": flags,
            "user": user,
            "port": port,
            "rem_addr": rem_addr,
            "length": length,
            "acct_flags": acct_flags,
            "task_id": task_id,
            "args": args,
        },
    }


def _rejected(stage, reason):
    index = STAGES.index(stage)
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: index + 1]),
        "reason": reason,
        "sessions": [],
        "counts": {},
        "audit": [],
    }


def merge_records(decoded):
    """Group records by session and task, then order each group by sequence."""
    _items(decoded, 1, MAX_RECORDS)
    groups = {}
    for item in decoded:
        if not isinstance(item, dict) or item.get("state") != "decoded":
            _fail()
        record = item["record"]
        key = (record["session_id"], record["task_id"])
        groups.setdefault(key, []).append(record)
    merged = []
    for key in sorted(groups):
        records = sorted(groups[key], key=lambda record: record["seq"])
        sequences = [record["seq"] for record in records]
        if len(sequences) != len(set(sequences)):
            _fail()
        merged.append(
            {
                "session_id": key[0],
                "task_id": key[1],
                "records": records,
            }
        )
    return {
        "state": "merged",
        "stage": "merge",
        "stages": list(STAGES[:2]),
        "groups": merged,
    }


def pair_records(merged):
    """Pair the start and stop records of every accounting task."""
    if merged.get("state") != "merged":
        return merged
    pairs = []
    for group in merged["groups"]:
        kinds = [record["acct_flags"] for record in group["records"]]
        if 1 not in kinds:
            state = "orphan"
        elif kinds[0] != 1 or kinds.count(1) != 1:
            state = "corrupt"
        elif kinds.count(2) > 1:
            state = "corrupt"
        elif 2 not in kinds:
            state = "open"
        elif kinds[-1] != 2:
            state = "corrupt"
        else:
            state = "complete"
        pairs.append(
            {
                "session_id": group["session_id"],
                "task_id": group["task_id"],
                "records": group["records"],
                "state": state,
            }
        )
    return {
        "state": "paired",
        "stage": "pair",
        "stages": list(STAGES[:3]),
        "pairs": pairs,
    }


def _seconds(args, name):
    text = args.get(name)
    if text is None or not text.isdigit():
        return None
    return int(text)


def evaluate_sessions(paired):
    """Check time consistency and the terminal status of every closed task."""
    if paired.get("state") != "paired":
        return paired
    sessions = []
    for pair in paired["pairs"]:
        record = {
            "session_id": pair["session_id"],
            "task_id": pair["task_id"],
            "state": pair["state"],
            "reason": None,
            "outcome": None,
        }
        if pair["state"] != "complete":
            sessions.append(record)
            continue
        start_args = pair["records"][0]["args"]
        stop_args = pair["records"][-1]["args"]
        start_time = _seconds(start_args, "start_time")
        stop_time = _seconds(stop_args, "stop_time")
        if start_time is None or stop_time is None:
            record["state"] = "rejected"
            record["reason"] = "missing_time"
            sessions.append(record)
            continue
        if stop_time <= start_time:
            record["state"] = "rejected"
            record["reason"] = "time_order"
            sessions.append(record)
            continue
        if "elapsed_time" in stop_args:
            elapsed = _seconds(stop_args, "elapsed_time")
            if elapsed is None or stop_time - start_time != elapsed:
                record["state"] = "rejected"
                record["reason"] = "inconsistent_elapsed"
                sessions.append(record)
                continue
        status = stop_args.get("status")
        if status not in ("success", "failure"):
            record["state"] = "rejected"
            record["reason"] = "bad_status"
            sessions.append(record)
            continue
        record["state"] = "settled" if status == "success" else "failed"
        record["outcome"] = status
        sessions.append(record)
    sessions.sort(key=lambda item: (item["session_id"], item["task_id"]))
    return {
        "state": "evaluated",
        "stage": "evaluate",
        "stages": list(STAGES[:4]),
        "sessions": sessions,
    }


def build_report(evaluated):
    """Summarize the evaluated sessions into the audit report."""
    if evaluated.get("state") != "evaluated":
        return evaluated
    sessions = evaluated["sessions"]
    counts = {state: 0 for state in STATES}
    for item in sessions:
        if item["state"] not in counts:
            _fail()
        counts[item["state"]] += 1
    return {
        "state": "reported",
        "stage": "report",
        "stages": list(STAGES),
        "sessions": [dict(item) for item in sessions],
        "counts": counts,
        "audit": [
            {
                "session_id": item["session_id"],
                "task_id": item["task_id"],
                "state": item["state"],
            }
            for item in sessions
        ],
    }


def run_audit(packets):
    """Drive decode, merge, pair, evaluate and report with stage rollback."""
    try:
        decoded = [decode_packet(packet) for packet in _items(packets, 1, MAX_RECORDS)]
    except (ValueError, TypeError, KeyError):
        return _rejected("decode", "malformed_record")
    try:
        merged = merge_records(decoded)
    except (ValueError, TypeError, KeyError):
        return _rejected("merge", "duplicate_sequence")
    try:
        paired = pair_records(merged)
    except (ValueError, TypeError, KeyError):
        return _rejected("pair", "malformed_group")
    return build_report(evaluate_sessions(paired))