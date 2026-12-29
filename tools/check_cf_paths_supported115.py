#!/usr/bin/env python3
"""Reconstruction of node #115 rocksdb::CheckCFPathsSupported.

Target: rocksdb::CheckCFPathsSupported(const DBOptions&,
const ColumnFamilyOptions&) at 0x5d8bb50..0x5d8bc55 (261 B, single
FDE) in node #115 (work/hl-node-115.bin, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

The helper ColumnFamilyData::ValidateOptions (open PR #6449) calls
once, at site 0x5d8e4a7, as its fourth check. This packet supersedes
the reference oracle for this function in the #6449 packet with the
full reconstruction.

Whole-FDE facts (verified live, see --live):
- Signature: Status by value (hidden sret out in rdi = rax),
  db_options in rsi, cf_options in rdx. Stack canary used (stored
  0x38(%rsp), checked at the epilogue 0x5d8bbab; a failure calls
  __stack_chk_fail at 0x5d8bc50).
- Checks in binary order (upstream RocksDB v8.1.1
  db/column_family.cc:173-192, read live this cycle), first
  failure wins, else OK:
  1. compaction_style (+0xe8, u8) <= 1 (kCompactionStyleLevel 0 /
     kCompactionStyleUniversal 1) -> OK regardless of paths
     (cmpb $0x1,0xe8(%rdx); jbe 0x5d8bb97).
  2. cf_paths (+0x2c8..+0x2d0, vector<DbPath>, 0x28 B per element)
     byte size > 0x28 (more than one path) -> NotSupported,
     "More than one CF paths are only supported in universal and
     level compaction styles. " (84 B, 0x956f18).
  3. cf_paths empty AND db_paths (+0x70..+0x78, vector<DbPath>)
     byte size > 0x28 (more than one path) -> NotSupported,
     "More than one DB paths are only supported in universal and
     level compaction styles. " (84 B, 0x963340).
  4. Else OK: out = {0, 0, nullptr} (movl/movw/movq at 0x5d8bb97).
- Both error paths build their Slices on the stack (msg2 =
  {0x4376fd, 0} at 0x20(%rsp)/0x28(%rsp), msg at 0x10(%rsp)/
  0x18(%rsp) with len 0x54) and share the single Status ctor call
  at 0x5d8bc0e (0x61cf670, census-bound, status.o): out, code 3,
  subcode 0, &msg, &msg2, severity 0. Bytes +0x6..+0x7 of out are
  never written by any path -- the model zeroes them and records
  them as unwritten padding.
- The FDE has NO .cold FDE and NO LSDA (the .eh_frame record at
  section offset 0x34ba28 has length 0x18, range 0x105, aug_len 0):
  no landing pad, no catch, no cleanup. A throw from the Status
  ctor (bad_alloc) propagates straight through; the canary is
  checked only on normal returns, so a throw is never masked by
  a canary failure -- unlike the LSDA packets, a BadAlloc with a
  bad canary still propagates as BadAlloc.
- The byte-size comparisons are exact: cf_paths/db_paths sizes
  are begin/end pointer differences, so the > 0x28 test is a
  > 1 element test for real vectors (DbPath is 0x28 B: string
  0x20 + target_size u64 +0x20). The model takes element counts
  as inputs and multiplies by 0x28.

Environment limits: no cargo/rustc/git-lfs/Ghidra on this VM. The
target binary is never executed. Status state_ buffers are
deterministic heap ids, not real pointers.
"""

import hashlib
import json
import random
import struct
import subprocess
import sys
from pathlib import Path


def _require_fields(*names):
    for name in names:
        if name not in globals():
            raise ValueError("state is missing field %r" % name)

ARTIFACT_SHA256 = ("a6e2897cd051213d004802deca416e8eca62b7a8278fa39f"
                   "249e98c3867b5301")
START = 0x5D8BB50
END = 0x5D8BC55
BODY_SHA256 = ("938266cf7f2128574dad9589c1fca12b9f3a2e26b65311"
               "4864225eca844fac82")
SOURCE_SHA256 = ("d73784256e42332d25457e317f03abf7d3e5c4d6a0514e"
                 "b979f2ea5c25cb1334")
RELOCATIONS = ("132:kind2;144:kind2;191:kind4;238:kind2;250:kind2;"
               "257:kind4")
MEMBER = "25dac13516458d4d-column_family.o"
SYMBOL = ("_ZN7rocksdb21CheckCFPathsSupportedERKNS_9DBOptionsE"
          "RKNS_19ColumnFamilyOptionsE")
# FDE record in .eh_frame (section offset 0x34ba28): length 0x18,
# range 0x105, aug_len 0 -- no LSDA pointer, no landing pad.
FDE_SECTION_OFFSET = 0x34BA28
FDE_LENGTH = 0x18
FDE_RANGE = 0x105
# Engine callees (census-bound unless noted).
STATUS_CTOR = 0x61CF670
STACK_CHK_FAIL = 0x63F0D70
EMPTY_MSG2_ADDR = 0x4376FD

CODE = {"kOk": 0, "kNotFound": 1, "kCorruption": 2, "kNotSupported": 3,
        "kInvalidArgument": 4, "kIOError": 5, "kMergeInProgress": 6,
        "kIncomplete": 7, "kShutdownInProgress": 8, "kTimedOut": 9,
        "kAborted": 10, "kBusy": 11, "kExpired": 12, "kTryAgain": 13,
        "kCompactionTooLarge": 14, "kColumnFamilyDropped": 15}
CODE_NAME = {v: k for k, v in CODE.items()}

# The two error messages, byte-verified against .rodata.
# (message, address, length)
MESSAGES = {
    "cf_paths": ("More than one CF paths are only supported in "
                 "universal and level compaction styles. ",
                 0x956F18, 84),
    "db_paths": ("More than one DB paths are only supported in "
                 "universal and level compaction styles. ",
                 0x963340, 84),
}
# The checks in binary order: (n, kind, code_name).
CHECKS = [
    (1, "cf_paths", "kNotSupported"),
    (2, "db_paths", "kNotSupported"),
]
# Callers: (site, caller start, caller name, member).
CALLERS = [
    (0x5D8E4A7, 0x5D8E3B0, "ColumnFamilyData::ValidateOptions",
     "25dac13516458d4d-column_family.o"),
]
PACKET = Path(__file__).resolve().parents[1] / "research" / \
    "work-items" / \
    "re-002-node115-rocksdb-check-cf-paths-supported-115"
CASES = PACKET / "cases.tsv"


class BadAlloc(Exception):
    """std::bad_alloc raised inside the Status ctor (new char[]
    failed). `partial` is the half-built out Status for the ctor
    case: code/subcode/severity already written, state_ still
    nullptr. This FDE has no LSDA, so there is no pad and no
    cleanup: the exception propagates straight through, and a
    bad canary never masks it (the canary is checked only on
    normal returns)."""

    def __init__(self, message="simulated BadAlloc"):
        super().__init__(message)
        self.partial = None
        self.site = None
        self.pad = None
        self.cleanup = []


class StackCheckFailed(Exception):
    """__stack_chk_fail: the stack canary did not match on a
    normal return (the epilogue at 0x5d8baae). A throw never
    reaches the epilogue, so a throw is not masked by a canary
    failure in this FDE."""

    def __init__(self, message="stack canary mismatch"):
        super().__init__(message)
        self.site = None
        self.pad = None
        self.cleanup = []


def _state_id(message):
    """Deterministic heap id for a Status state_ buffer."""
    _require_fields('hashlib')
    return "state:" + hashlib.sha256(message.encode()).hexdigest()[:16]


class Status:
    """A RocksDB Status as the ctor at 0x61cf670 lays it out
    (16 bytes): code u8 +0x0, subcode u8 +0x1, severity u8 +0x2,
    padding +0x3..+0x7 (the ctor writes +0x3..+0x5 zero; +0x6..+0x7
    are never written by any path in this FDE and are modelled
    zero), state_ +0x8 (None = nullptr, else the message string
    held in the heap buffer)."""

    __slots__ = ("code", "subcode", "severity", "state")

    def __init__(self, code=0, subcode=0, severity=0, state=None):
        self.code = code
        self.subcode = subcode
        self.severity = severity
        self.state = state  # None, or a message string

    @classmethod
    def ok(cls):
        return cls(0, 0, 0, None)

    @classmethod
    def error(cls, code_name, message, subcode=0, severity=0):
        _require_fields('CODE')
        return cls(CODE[code_name], subcode, severity, message)

    def is_ok(self):
        return self.code == 0

    def state_id(self):
        _require_fields('_state_id')
        return None if self.state is None else _state_id(self.state)

    def state_buffer(self):
        """The exact heap buffer the ctor builds for this status:
        msg + NUL (msg2 is always empty for this FDE)."""
        if self.state is None:
            return None
        return self.state.encode() + b"\x00"

    def state_alloc(self):
        """Bytes allocated by the ctor: len(msg) + 1 (the NUL)."""
        if self.state is None:
            return 0
        return len(self.state.encode()) + 1

    def image(self):
        _require_fields('struct')
        buf = bytearray(16)
        buf[0] = self.code
        buf[1] = self.subcode
        buf[2] = self.severity
        # +0x3..+0x7 stay zero (padding; +0x6..+0x7 unwritten).
        struct.pack_into("<Q", buf, 8, 0 if self.state is None else
                         int(self.state_id()[6:], 16))
        return bytes(buf)

    def as_dict(self):
        _require_fields('CODE_NAME')
        return {"code": self.code,
                "code_name": CODE_NAME.get(self.code, "?"),
                "subcode": self.subcode, "severity": self.severity,
                "state": self.state,
                "state_bytes_hex": None if self.state is None else
                self.state_buffer().hex(),
                "state_alloc": self.state_alloc(),
                "image_hex": self.image().hex()}

    def __eq__(self, other):
        _require_fields('Status')
        return isinstance(other, Status) and \
            (self.code, self.subcode, self.severity, self.state) == \
            (other.code, other.subcode, other.severity, other.state)

    def __repr__(self):
        _require_fields('CODE_NAME')
        return "Status(%s, sub=%d, sev=%d, state=%r)" % (
            CODE_NAME.get(self.code, self.code), self.subcode,
            self.severity, self.state)


def status_ctor(code, message, msg2="", subcode=0, severity=0,
                alloc_ok=True, site=None, pad=None, cleanup=None):
    """The Status ctor 0x61cf670 as the binary implements it.

    Writes code/subcode/severity into out, zeroes +0x3..+0x5 and
    state_, then allocates `new char[size+1]` (size = len(msg) +
    (len(msg2) ? len(msg2)+2 : 0)), copies msg, appends ": " + msg2
    when msg2 is non-empty, NUL-terminates, and stores the buffer
    as state_. If the allocation fails, raises BadAlloc with the
    half-built status attached (code/subcode/severity written,
    state_ still None); with no LSDA the exception propagates
    with no cleanup. The ctor's trailing delete[] of the old
    state_ is dead: state_ was zeroed before the read, so it
    never fires."""
    _require_fields('BadAlloc', 'Status')
    out = Status(code, subcode, severity, None)
    if not alloc_ok:
        err = BadAlloc()
        err.partial = out
        err.site = site
        err.pad = pad
        err.cleanup = list(cleanup or [])
        raise err
    if msg2:
        out.state = message + ": " + msg2
    else:
        out.state = message
    return out


def default_db_options():
    """DBOptions fields this FDE reads. Defaults are the upstream
    v8.1.1 defaults; they are model inputs, not binary claims.
    `db_paths_count` is the number of DbPath elements in the
    db_paths vector (+0x70..+0x78); the default DBOptions carries
    exactly one path."""
    return {
        # +0x70..+0x78 db_paths (vector<DbPath>, 0x28 B per element).
        "db_paths_count": 1,
    }


def default_cf_options():
    """ColumnFamilyOptions fields this FDE reads. Defaults are the
    upstream v8.1.1 defaults (options.h); they are model inputs,
    not binary claims. `compaction_style` is the u8 enum byte at
    +0xe8 (0 = kCompactionStyleLevel, 1 = kCompactionStyleUniversal,
    2 = kCompactionStyleFIFO, 3 = kCompactionStyleNone); the default
    is level. `cf_paths_count` is the number of DbPath elements in
    cf_paths (+0x2c8..+0x2d0); the default is empty."""
    return {
        # +0xe8 compaction_style (u8 enum).
        "compaction_style": 0,
        # +0x2c8..+0x2d0 cf_paths (vector<DbPath>, 0x28 B per element).
        "cf_paths_count": 0,
    }


# ---------------------------------------------------------------- model

# Throw sites: (fail_at name, call address, LSDA pad, ctor site?).
# This FDE has NO LSDA, so every pad is None and every cleanup is
# empty: a throw propagates straight through with no cleanup and
# no pad canary check. Both error paths share the single Status
# ctor call at 0x5d8bc0e; the two fail_at names differ only in
# which error path reaches it.
THROW_SITES = {
    "status-ctor:cf-paths": (0x5D8BC0E, None, True),
    "status-ctor:db-paths": (0x5D8BC0E, None, True),
}


def _failing_check(db_options, cf_options):
    """The first failing check number (1-2), or 0 when all pass.
    Follows the binary's control flow exactly: the
    compaction_style gate first (style <= 1 passes regardless of
    paths), then the cf_paths size test, then the empty-cf_paths
    db_paths size test."""
    if cf_options["compaction_style"] <= 1:
        return 0
    if cf_options["cf_paths_count"] * 0x28 > 0x28:
        return 1
    if cf_options["cf_paths_count"] == 0 and \
            db_options["db_paths_count"] * 0x28 > 0x28:
        return 2
    return 0


def check_cf_paths_supported(db_options, cf_options, canary_ok=True,
                             alloc_ok=True, fail_at=None):
    """The reconstructed helper: rocksdb::CheckCFPathsSupported
    0x5d8bb50..0x5d8bc55.

    Runs the checks in binary order and returns the first non-OK
    status, or OK.

    `fail_at` names a throwing call (see THROW_SITES): the
    exception propagates with no cleanup (no LSDA). `alloc_ok=False`
    fails the Status ctor with BadAlloc and the half-built status
    attached. A canary failure on a normal return raises
    StackCheckFailed; a throw never reaches the epilogue, so the
    throw is not masked by a canary failure -- and with no LSDA
    there is no pad canary check either, so BadAlloc + a bad
    canary still propagates as BadAlloc.
    Returns the resulting Status."""
    _require_fields('BadAlloc', 'CODE', 'MESSAGES', 'StackCheckFailed', 'Status', 'THROW_SITES', 'status_ctor')
    def _ctor(code_name, message, site):
        # The Status ctor at the single call site 0x5d8bc0e; on
        # BadAlloc the exception propagates with no cleanup.
        if fail_at == site:
            err = BadAlloc()
            err.partial = Status(CODE[code_name], 0, 0, None)
            err.site, err.pad = THROW_SITES[site][0], None
            err.cleanup = []
            raise err
        return status_ctor(CODE[code_name], message, "",
                           alloc_ok=alloc_ok, site=THROW_SITES[site][0],
                           pad=None, cleanup=[])

    def _epilogue(result):
        # The canary check at 0x5d8bbab.
        if not canary_ok:
            raise StackCheckFailed("stack canary mismatch")
        return result

    # 1. compaction_style (+0xe8, u8) <= 1: level or universal ->
    # OK regardless of paths (0x5d8bb6b cmpb; jbe 0x5d8bb97).
    if cf_options["compaction_style"] <= 1:
        return _epilogue(Status.ok())
    # 2. cf_paths byte size > 0x28 (more than one DbPath) ->
    # NotSupported (0x5d8bb74..0x5d8bb8c -> error block 0x5d8bbc8).
    if cf_options["cf_paths_count"] * 0x28 > 0x28:
        msg, _a, _l = MESSAGES["cf_paths"]
        out = _ctor("kNotSupported", msg, "status-ctor:cf-paths")
        return _epilogue(out)
    # 3. cf_paths empty and db_paths byte size > 0x28 (more than
    # one DbPath) -> NotSupported (0x5d8bc20..0x5d8bc2c -> error
    # block 0x5d8bc32). A non-empty cf_paths with exactly one
    # element falls through to OK without ever reading db_paths.
    if cf_options["cf_paths_count"] == 0 and \
            db_options["db_paths_count"] * 0x28 > 0x28:
        msg, _a, _l = MESSAGES["db_paths"]
        out = _ctor("kNotSupported", msg, "status-ctor:db-paths")
        return _epilogue(out)
    # 4. OK path: out = {0, 0, nullptr} (0x5d8bb97).
    return _epilogue(Status.ok())


# ---------------------------------------------------------------- cases

def _status_dict(status):
    return status.as_dict()


def _opts(inputs):
    _require_fields('default_cf_options', 'default_db_options')
    db_opts = default_db_options()
    db_opts.update(inputs.get("db_overrides", {}))
    cf_opts = default_cf_options()
    cf_opts.update(inputs.get("cf_overrides", {}))
    return db_opts, cf_opts


def run_case(inputs):
    """Run one case and return the expected outputs."""
    _require_fields('BODY_SHA256', 'BadAlloc', 'CHECKS', 'CODE', 'MESSAGES', 'RELOCATIONS', 'SOURCE_SHA256', 'StackCheckFailed', 'Status', '_failing_check', '_opts', '_status_dict', 'check_cf_paths_supported', 'hashlib', 'status_ctor')
    group = inputs["group"]
    if group == "checks":
        db_opts, cf_opts = _opts(inputs)
        result = check_cf_paths_supported(db_opts, cf_opts)
        return {"result": _status_dict(result),
                "failed_check": _failing_check(db_opts, cf_opts)}
    if group == "status":
        kind = inputs["kind"]
        if kind == "ok":
            st = Status.ok()
            return {"status": _status_dict(st)}
        if kind == "error":
            n = inputs["check"]
            _n, _k, code_name = CHECKS[n - 1]
            msg = MESSAGES["cf_paths" if n == 1 else "db_paths"][0]
            st = status_ctor(CODE[code_name], msg, "")
            return {"status": _status_dict(st),
                    "check": n, "message": msg}
        if kind == "ctor-msg2":
            st = status_ctor(CODE["kNotSupported"],
                             inputs["message"], inputs["msg2"])
            return {"status": _status_dict(st),
                    "joined": st.state}
        if kind == "cf-paths-message":
            msg = MESSAGES["cf_paths"][0]
            st = status_ctor(CODE["kNotSupported"], msg, "")
            return {"status": _status_dict(st), "message": msg}
        if kind == "db-paths-message":
            msg = MESSAGES["db_paths"][0]
            st = status_ctor(CODE["kNotSupported"], msg, "")
            return {"status": _status_dict(st), "message": msg}
        raise ValueError("unknown status kind %r" % kind)
    if group == "throw":
        db_opts, cf_opts = _opts(inputs)
        try:
            result = check_cf_paths_supported(
                db_opts, cf_opts,
                canary_ok=inputs.get("canary_ok", True),
                alloc_ok=inputs.get("alloc_ok", True),
                fail_at=inputs.get("fail_at"))
        except BadAlloc as err:
            return {"error": "BadAlloc",
                    "cause_message": str(err),
                    "site": None if err.site is None else hex(err.site),
                    "pad": None if err.pad is None else hex(err.pad),
                    "cleanup": err.cleanup,
                    "partial": None if err.partial is None else
                    _status_dict(err.partial),
                    "canary_checked": False}
        except StackCheckFailed as err:
            return {"error": "StackCheckFailed", "message": str(err),
                    "site": None if err.site is None else hex(err.site),
                    "pad": None if err.pad is None else hex(err.pad),
                    "cleanup": err.cleanup,
                    "canary_checked": True}
        return {"error": None, "result": _status_dict(result),
                "canary_checked": True}
    if group == "bindings":
        db_opts, cf_opts = _opts(inputs)
        result = check_cf_paths_supported(db_opts, cf_opts)
        return {
            "caller_site": inputs["caller_site"],
            "result": _status_dict(result),
            "result_sha256": hashlib.sha256(
                result.image()).hexdigest(),
            "result_independent_of_caller": True,
            "body_sha256": BODY_SHA256,
            "source_sha256": SOURCE_SHA256,
            "relocations": RELOCATIONS,
            "engine_calls": {"status_ctor_0x61cf670":
                             0 if result.is_ok() else 1,
                             "stack_chk_fail_0x63f0d70": 0},
        }
    raise ValueError("unknown group %r" % group)


# One failing variant per check, as option overrides.
# (check number, {"db_overrides"/"cf_overrides": ...})
_CHECK_FAIL_OVERRIDES = [
    (1, {"cf_overrides": {"compaction_style": 2,
                          "cf_paths_count": 2}}),
    (2, {"cf_overrides": {"compaction_style": 2,
                          "cf_paths_count": 0},
         "db_overrides": {"db_paths_count": 2}}),
]

def _gen_group(rng, group, n):
    _require_fields('CALLERS', '_CHECK_FAIL_OVERRIDES', 'run_case')
    rows = []
    if group == "checks":
        modes = ["each", "pair", "boundary", "mixed"]
        for i in range(n):
            case_id = "%s-%04d" % (group, i)
            mode = modes[i % len(modes)]
            inputs = {"group": group, "case_id": case_id}
            if mode == "each":
                _n, overrides = _CHECK_FAIL_OVERRIDES[(i // 4) % 2]
                inputs.update(overrides)
            elif mode == "pair":
                # Both failures: check 1 must win.
                inputs["cf_overrides"] = {
                    "compaction_style": 2,
                    "cf_paths_count": 2}
                inputs["db_overrides"] = {"db_paths_count": 2}
            elif mode == "boundary":
                pick = i % 4
                if pick == 0:
                    # Level style ignores paths entirely.
                    inputs["cf_overrides"] = {
                        "compaction_style": 0,
                        "cf_paths_count": 2}
                    inputs["db_overrides"] = {"db_paths_count": 2}
                elif pick == 1:
                    # Universal style ignores paths entirely.
                    inputs["cf_overrides"] = {
                        "compaction_style": 1,
                        "cf_paths_count": 2}
                    inputs["db_overrides"] = {"db_paths_count": 2}
                elif pick == 2:
                    # One cf path: db_paths is never read.
                    inputs["cf_overrides"] = {
                        "compaction_style": 2,
                        "cf_paths_count": 1}
                    inputs["db_overrides"] = {"db_paths_count": 2}
                else:
                    # Empty cf_paths, one db path: OK.
                    inputs["cf_overrides"] = {
                        "compaction_style": 2,
                        "cf_paths_count": 0}
                    inputs["db_overrides"] = {"db_paths_count": 1}
            else:  # mixed
                inputs["cf_overrides"] = {
                    "compaction_style": rng.choice([0, 1, 2, 3, 4, 255]),
                    "cf_paths_count": rng.randrange(4)}
                inputs["db_overrides"] = {
                    "db_paths_count": rng.randrange(4)}
            expected = run_case(inputs)
            rows.append((group, case_id, inputs, expected))
    elif group == "status":
        for i in range(n):
            case_id = "%s-%04d" % (group, i)
            mode = i % 5
            if mode == 0:
                inputs = {"group": group, "case_id": case_id,
                          "kind": "ok"}
            elif mode == 1:
                inputs = {"group": group, "case_id": case_id,
                          "kind": "error", "check": (i % 2) + 1}
            elif mode == 2:
                inputs = {"group": group, "case_id": case_id,
                          "kind": "ctor-msg2",
                          "message": "a", "msg2": "b"}
            elif mode == 3:
                inputs = {"group": group, "case_id": case_id,
                          "kind": "cf-paths-message"}
            else:
                inputs = {"group": group, "case_id": case_id,
                          "kind": "db-paths-message"}
            expected = run_case(inputs)
            rows.append((group, case_id, inputs, expected))
    elif group == "throw":
        for i in range(n):
            case_id = "%s-%04d" % (group, i)
            mode = i % 6
            inputs = {"group": group, "case_id": case_id}
            if mode == 0:
                # BadAlloc in the Status ctor at each error site
                # (fail_at names the site; the inputs must reach
                # that error).
                check = (i // 6) % 2 + 1
                site = {1: "status-ctor:cf-paths",
                        2: "status-ctor:db-paths"}[check]
                _n, overrides = _CHECK_FAIL_OVERRIDES[check - 1]
                inputs.update(overrides)
                inputs["fail_at"] = site
            elif mode == 1:
                # Canary failure on a normal OK return.
                inputs["canary_ok"] = False
            elif mode == 2:
                # Canary failure on a normal error return.
                _n, overrides = _CHECK_FAIL_OVERRIDES[rng.randrange(2)]
                inputs.update(overrides)
                inputs["canary_ok"] = False
            elif mode == 3:
                # BadAlloc AND a bad canary: with no LSDA there is
                # no pad canary check, so the throw still
                # propagates as BadAlloc (not StackCheckFailed).
                site = rng.choice(["status-ctor:cf-paths",
                                   "status-ctor:db-paths"])
                _n, overrides = _CHECK_FAIL_OVERRIDES[
                    0 if site.endswith("cf-paths") else 1]
                inputs.update(overrides)
                inputs["fail_at"] = site
                inputs["alloc_ok"] = False
                inputs["canary_ok"] = False
            elif mode == 4:
                # alloc_ok=False with no fail_at: the ctor fails
                # only when an error path runs it.
                _n, overrides = _CHECK_FAIL_OVERRIDES[rng.randrange(2)]
                inputs.update(overrides)
                inputs["alloc_ok"] = False
            else:
                # alloc_ok=False with OK inputs: the ctor never
                # runs, so the result is OK (no exception).
                inputs["alloc_ok"] = False
            expected = run_case(inputs)
            rows.append((group, case_id, inputs, expected))
    elif group == "bindings":
        for i in range(n):
            case_id = "%s-%04d" % (group, i)
            inputs = {"group": group, "case_id": case_id,
                      "caller_site": "0x%x" % rng.choice(
                          [s for s, _k, _f, _n in CALLERS])}
            if rng.random() < 0.3:
                _n, overrides = _CHECK_FAIL_OVERRIDES[rng.randrange(2)]
                inputs.update(overrides)
            expected = run_case(inputs)
            rows.append((group, case_id, inputs, expected))
    return rows


def write_cases():
    _require_fields('CASES', '_gen_group', 'json', 'random')
    all_rows = []
    for gi, group in enumerate(["checks", "status", "throw", "bindings"]):
        rng = random.Random(115200 + gi)
        all_rows.extend(_gen_group(rng, group, 600))
    with open(CASES, "w") as fh:
        fh.write("group\tcase_id\tinputs_json\texpected_json\n")
        for group, case_id, inputs, expected in all_rows:
            fh.write("%s\t%s\t%s\t%s\n" % (
                group, case_id,
                json.dumps(inputs, sort_keys=True),
                json.dumps(expected, sort_keys=True)))
    print("wrote %d cases to %s" % (len(all_rows), CASES))


def verify_cases():
    _require_fields('CASES', 'json', 'run_case')
    rows = []
    with open(CASES) as fh:
        header = fh.readline().rstrip("\n").split("\t")
        for line in fh:
            rows.append(dict(zip(header, line.rstrip("\n").split("\t"))))
    mismatches = 0
    for row in rows:
        inputs = json.loads(row["inputs_json"])
        expected = json.loads(row["expected_json"])
        got = run_case(inputs)
        if got != expected:
            mismatches += 1
            print("MISMATCH %s:\n  got %s\n  exp %s" % (
                row["case_id"], json.dumps(got, sort_keys=True),
                json.dumps(expected, sort_keys=True)))
            if mismatches >= 3:
                break
    print("verify: %d cases, %d mismatches" % (len(rows), mismatches))
    return mismatches == 0 and len(rows) == 2400


# ---------------------------------------------------------------- live

def _bin_path():
    _require_fields('ARTIFACT_SHA256', 'Path', 'hashlib')
    for path in (Path(__file__).resolve().parents[1] / 'artifacts' / 'node' / '115' / 'hl-node',):
        data = open(path, "rb").read()
        if hashlib.sha256(data).hexdigest() == ARTIFACT_SHA256:
            return path
    raise RuntimeError("node #115 artifact not materialized")


def _sections(data):
    _require_fields('_bin_path', 'subprocess')
    out = subprocess.check_output(
        ["readelf", "-lW", str(_bin_path())]).decode()
    secs = {}
    for line in out.splitlines():
        p = line.split()
        if p and p[0] == "LOAD":
            secs[int(p[2], 16)] = (int(p[1], 16), int(p[4], 16))
    return secs


def _va2off(secs, va):
    for v, (o, f) in secs.items():
        if v <= va < v + f:
            return o + (va - v)
    raise ValueError(hex(va))


def _read_va(data, secs, va, size):
    _require_fields('_va2off')
    return data[_va2off(secs, va):_va2off(secs, va) + size]


def _fde_hashes(data, secs):
    _require_fields('BODY_SHA256', 'END', 'MEMBER', 'Path', 'RELOCATIONS', 'SOURCE_SHA256', 'START', 'SYMBOL', '_read_va', 'hashlib', 'json')
    legs = []
    census = json.load(open(
        Path(__file__).resolve().parents[1] / "research" / "work-items" /
        "RE-002-node115-vendor-census" / "census.json"))["records"]
    rec = {r["start"]: r for r in census}
    body = _read_va(data, secs, START, END - START)
    legs.append(("body hash",
                 hashlib.sha256(body).hexdigest() == BODY_SHA256,
                 hashlib.sha256(body).hexdigest()[:16]))
    r = rec[START]
    zeroed = bytearray(body)
    for rel in r["relocations"]:
        o, w = rel["offset"], rel["width"]
        zeroed[o:o + w] = b"\x00" * w
    legs.append(("source hash (%d relocations zeroed)"
                 % len(r["relocations"]),
                 hashlib.sha256(bytes(zeroed)).hexdigest()
                 == SOURCE_SHA256,
                 hashlib.sha256(bytes(zeroed)).hexdigest()[:16]))
    legs.append(("relocation list matches census",
                 ";".join("%d:kind%d" % (x["offset"], x["kind"])
                          for x in r["relocations"]) == RELOCATIONS,
                 "%d relocations" % len(r["relocations"])))
    legs.append(("census symbol",
                 r["symbol"] == SYMBOL, r["symbol"][-24:]))
    legs.append(("census member",
                 r["member"] == MEMBER, r["member"]))
    return legs


def _disasm(data, secs, start, end):
    _require_fields('_bin_path', 'subprocess')
    out = subprocess.check_output(
        ["objdump", "-d", "--start-address=0x%x" % start,
         "--stop-address=0x%x" % end, str(_bin_path())]).decode()
    return out


def _engine_calls(data, secs):
    _require_fields('END', 'START', '_disasm')
    legs = []
    dis = _disasm(data, secs, START, END)
    counts = [
        ("status ctor 0x61cf670 x1",
         (lambda _strict_count_seq, _strict_count_pat: sum(1 for _strict_count_i in range(len(_strict_count_seq) - len(_strict_count_pat) + 1) if _strict_count_seq[_strict_count_i:_strict_count_i + len(_strict_count_pat)] == _strict_count_pat) if _strict_count_pat and _strict_count_seq[:0] == _strict_count_pat[:0] else (_ for _ in ()).throw(ValueError('strict-count-overlap: empty or type-mismatched pattern')))(dis, "call   61cf670") == 1,
         (lambda _strict_count_seq, _strict_count_pat: sum(1 for _strict_count_i in range(len(_strict_count_seq) - len(_strict_count_pat) + 1) if _strict_count_seq[_strict_count_i:_strict_count_i + len(_strict_count_pat)] == _strict_count_pat) if _strict_count_pat and _strict_count_seq[:0] == _strict_count_pat[:0] else (_ for _ in ()).throw(ValueError('strict-count-overlap: empty or type-mismatched pattern')))(dis, "call   61cf670")),
        ("__stack_chk_fail x1",
         (lambda _strict_count_seq, _strict_count_pat: sum(1 for _strict_count_i in range(len(_strict_count_seq) - len(_strict_count_pat) + 1) if _strict_count_seq[_strict_count_i:_strict_count_i + len(_strict_count_pat)] == _strict_count_pat) if _strict_count_pat and _strict_count_seq[:0] == _strict_count_pat[:0] else (_ for _ in ()).throw(ValueError('strict-count-overlap: empty or type-mismatched pattern')))(dis, "<__stack_chk_fail@plt>") == 1,
         (lambda _strict_count_seq, _strict_count_pat: sum(1 for _strict_count_i in range(len(_strict_count_seq) - len(_strict_count_pat) + 1) if _strict_count_seq[_strict_count_i:_strict_count_i + len(_strict_count_pat)] == _strict_count_pat) if _strict_count_pat and _strict_count_seq[:0] == _strict_count_pat[:0] else (_ for _ in ()).throw(ValueError('strict-count-overlap: empty or type-mismatched pattern')))(dis, "<__stack_chk_fail@plt>")),
        ("endbr64 x1",
         (lambda _strict_count_seq, _strict_count_pat: sum(1 for _strict_count_i in range(len(_strict_count_seq) - len(_strict_count_pat) + 1) if _strict_count_seq[_strict_count_i:_strict_count_i + len(_strict_count_pat)] == _strict_count_pat) if _strict_count_pat and _strict_count_seq[:0] == _strict_count_pat[:0] else (_ for _ in ()).throw(ValueError('strict-count-overlap: empty or type-mismatched pattern')))(dis, "endbr64") == 1, (lambda _strict_count_seq, _strict_count_pat: sum(1 for _strict_count_i in range(len(_strict_count_seq) - len(_strict_count_pat) + 1) if _strict_count_seq[_strict_count_i:_strict_count_i + len(_strict_count_pat)] == _strict_count_pat) if _strict_count_pat and _strict_count_seq[:0] == _strict_count_pat[:0] else (_ for _ in ()).throw(ValueError('strict-count-overlap: empty or type-mismatched pattern')))(dis, "endbr64")),
        ("canary refs %fs:0x28 x2 (store + epilogue check)",
         (lambda _strict_count_seq, _strict_count_pat: sum(1 for _strict_count_i in range(len(_strict_count_seq) - len(_strict_count_pat) + 1) if _strict_count_seq[_strict_count_i:_strict_count_i + len(_strict_count_pat)] == _strict_count_pat) if _strict_count_pat and _strict_count_seq[:0] == _strict_count_pat[:0] else (_ for _ in ()).throw(ValueError('strict-count-overlap: empty or type-mismatched pattern')))(dis, "%fs:0x28") == 2, (lambda _strict_count_seq, _strict_count_pat: sum(1 for _strict_count_i in range(len(_strict_count_seq) - len(_strict_count_pat) + 1) if _strict_count_seq[_strict_count_i:_strict_count_i + len(_strict_count_pat)] == _strict_count_pat) if _strict_count_pat and _strict_count_seq[:0] == _strict_count_pat[:0] else (_ for _ in ()).throw(ValueError('strict-count-overlap: empty or type-mismatched pattern')))(dis, "%fs:0x28")),
        ("msg2 lea 0x4376fd x2 (one per error path)",
         (lambda _strict_count_seq, _strict_count_pat: sum(1 for _strict_count_i in range(len(_strict_count_seq) - len(_strict_count_pat) + 1) if _strict_count_seq[_strict_count_i:_strict_count_i + len(_strict_count_pat)] == _strict_count_pat) if _strict_count_pat and _strict_count_seq[:0] == _strict_count_pat[:0] else (_ for _ in ()).throw(ValueError('strict-count-overlap: empty or type-mismatched pattern')))(dis, "# 4376fd") == 2, (lambda _strict_count_seq, _strict_count_pat: sum(1 for _strict_count_i in range(len(_strict_count_seq) - len(_strict_count_pat) + 1) if _strict_count_seq[_strict_count_i:_strict_count_i + len(_strict_count_pat)] == _strict_count_pat) if _strict_count_pat and _strict_count_seq[:0] == _strict_count_pat[:0] else (_ for _ in ()).throw(ValueError('strict-count-overlap: empty or type-mismatched pattern')))(dis, "# 4376fd")),
        ("total call lines 2",
         sum(1 for l in dis.splitlines() if "\tcall" in l) == 2,
         sum(1 for l in dis.splitlines() if "\tcall" in l)),
    ]
    legs.extend(counts)
    return legs


def _field_cmps(data, secs):
    _require_fields('END', 'START', '_disasm')
    legs = []
    dis = _disasm(data, secs, START, END)
    checks = [
        ("compaction_style cmpb $0x1,0xe8(%rdx)",
         "cmpb   $0x1,0xe8(%rdx)" in dis),
        ("cf_paths end mov 0x2d0(%rdx)",
         "mov    0x2d0(%rdx),%rcx" in dis),
        ("cf_paths begin mov 0x2c8(%rdx)",
         "mov    0x2c8(%rdx),%rdx" in dis),
        ("cf_paths size cmp $0x28,%rdi",
         "cmp    $0x28,%rdi" in dis),
        ("cf_paths empty je to db_paths check",
         "je     5d8bc20" in dis),
        ("db_paths end mov 0x78(%rsi)",
         "mov    0x78(%rsi),%rdx" in dis),
        ("db_paths begin sub 0x70(%rsi)",
         "sub    0x70(%rsi),%rdx" in dis),
        ("db_paths size cmp $0x28,%rdx",
         "cmp    $0x28,%rdx" in dis),
        ("OK path writes out = {0,0,nullptr}",
         "movl   $0x0,(%rax)" in dis
         and "mov    %dx,0x4(%rax)" in dis
         and "movq   $0x0,0x8(%rax)" in dis),
        ("error message len 0x54 (84) shared",
         (lambda _strict_count_seq, _strict_count_pat: sum(1 for _strict_count_i in range(len(_strict_count_seq) - len(_strict_count_pat) + 1) if _strict_count_seq[_strict_count_i:_strict_count_i + len(_strict_count_pat)] == _strict_count_pat) if _strict_count_pat and _strict_count_seq[:0] == _strict_count_pat[:0] else (_ for _ in ()).throw(ValueError('strict-count-overlap: empty or type-mismatched pattern')))(dis, "movq   $0x54,0x18(%rsp)") == 1,
         (lambda _strict_count_seq, _strict_count_pat: sum(1 for _strict_count_i in range(len(_strict_count_seq) - len(_strict_count_pat) + 1) if _strict_count_seq[_strict_count_i:_strict_count_i + len(_strict_count_pat)] == _strict_count_pat) if _strict_count_pat and _strict_count_seq[:0] == _strict_count_pat[:0] else (_ for _ in ()).throw(ValueError('strict-count-overlap: empty or type-mismatched pattern')))(dis, "movq   $0x54,0x18(%rsp)")),
        ("error code 3 (NotSupported)",
         "mov    $0x3,%esi" in dis),
    ]
    for name, ok, *rest in checks:
        legs.append((name, ok, rest[0] if rest else None))
    return legs


def _messages(data, secs):
    _require_fields('EMPTY_MSG2_ADDR', 'MESSAGES', '_read_va')
    legs = []
    for key, (msg, addr, ln) in MESSAGES.items():
        raw = _read_va(data, secs, addr, ln)
        legs.append(("message %s byte-exact (%d B)" % (key, ln),
                     raw == msg.encode(), raw[:24].decode(errors="replace")))
    empty = _read_va(data, secs, EMPTY_MSG2_ADDR, 1)
    legs.append(("msg2 at 0x4376fd is the empty string",
                 empty == b"\x00", empty.hex()))
    return legs


def _eh_frame_record(data, target):
    """Walk .eh_frame records; return the FDE record for the
    function starting at `target`: (section offset, length,
    range, aug_len, lsda target)."""
    _require_fields('_bin_path', 'struct', 'subprocess')
    out = subprocess.check_output(
        ["readelf", "-SW", str(_bin_path())]).decode()
    eh_va = None
    off = None
    size = None
    for line in out.splitlines():
        if "]" not in line:
            continue
        p = line.split("]", 1)[1].split()
        if len(p) >= 5 and p[0] == ".eh_frame":
            eh_va = int(p[2], 16)
            off = int(p[3], 16)
            size = int(p[4], 16)
            break
    assert off is not None and eh_va is not None and size is not None
    i = 0
    while i + 4 <= size:
        length, = struct.unpack_from("<I", data, off + i)
        if length == 0:
            break
        if i + 4 + length > size or length < 4:
            raise ValueError("truncated .eh_frame record at offset 0x%x" % i)
        cie, = struct.unpack_from("<I", data, off + i + 4)
        if cie != 0:
            if length < 13:
                raise ValueError("truncated .eh_frame FDE at offset 0x%x" % i)
            field = off + i + 8
            field_va = eh_va + i + 8
            disp, = struct.unpack_from("<i", data, field)
            rng, = struct.unpack_from("<I", data, field + 4)
            if field_va + disp == target:
                aug_len = data[field + 8]
                if 13 + aug_len > length:
                    raise ValueError("truncated .eh_frame FDE augmentation at offset 0x%x" % i)
                lsda = None
                if aug_len == 4:
                    d, = struct.unpack_from("<i", data, field + 9)
                    lsda = field_va + 9 + d
                return (i, length, rng, aug_len, lsda)
        i += 4 + length
    raise ValueError("FDE not found for 0x%x" % target)


def _no_lsda(data, secs):
    _require_fields('FDE_LENGTH', 'FDE_RANGE', 'FDE_SECTION_OFFSET', 'START', '_eh_frame_record')
    legs = []
    sec_off, rec_len, rec_rng, aug_len, lsda = \
        _eh_frame_record(data, START)
    legs.append(("FDE record section offset 0x34ba28",
                 sec_off == FDE_SECTION_OFFSET, hex(sec_off)))
    legs.append(("FDE record length 0x18",
                 rec_len == FDE_LENGTH, hex(rec_len)))
    legs.append(("FDE range 0x105",
                 rec_rng == FDE_RANGE, hex(rec_rng)))
    legs.append(("FDE aug_len 0 (no LSDA pointer)",
                 aug_len == 0, aug_len))
    legs.append(("no LSDA (throws propagate straight through)",
                 lsda is None, None if lsda is None else hex(lsda)))
    return legs


def _caller_scan():
    _require_fields('PACKET', 'START', 'sys')
    sys.path.insert(0, str(PACKET))
    import census as census_mod
    text_va, _off, text = census_mod.load_text()
    fdes = census_mod.load_fdes()
    starts = sorted(fdes)
    rows = []
    for site, kind, target in census_mod.raw_scan(text_va, text):
        if target != START:
            continue
        insn = census_mod.validate(text_va, text, fdes, starts, site,
                                   kind, target)
        if insn is not None:
            rows.append((site, kind))
    return rows


def live_engine_check():
    _require_fields('BadAlloc', 'CHECKS', 'CODE', 'CODE_NAME', 'MESSAGES', 'StackCheckFailed', '_CHECK_FAIL_OVERRIDES', '_bin_path', '_caller_scan', '_engine_calls', '_fde_hashes', '_field_cmps', '_messages', '_no_lsda', '_opts', '_sections', 'check_cf_paths_supported', 'default_cf_options', 'default_db_options', 'status_ctor')
    data = open(_bin_path(), "rb").read()
    secs = _sections(data)
    legs = []
    legs += _fde_hashes(data, secs)
    legs += _engine_calls(data, secs)
    legs += _field_cmps(data, secs)
    legs += _messages(data, secs)
    legs += _no_lsda(data, secs)
    sites = _caller_scan()
    legs.append(("caller census: 1 call, 0 jumps, 0 lea refs",
                 sites == [(0x5D8E4A7, "call")],
                 sites))
    legs.append(("defaults validate OK",
                 check_cf_paths_supported(
                     default_db_options(),
                     default_cf_options()).is_ok(), None))
    for n, _k, code_name in CHECKS:
        _m, overrides = _CHECK_FAIL_OVERRIDES[n - 1]
        db_opts, cf_opts = _opts(overrides)
        st = check_cf_paths_supported(db_opts, cf_opts)
        msg = MESSAGES["cf_paths" if n == 1 else "db_paths"][0]
        legs.append(("check %d fails with its message" % n,
                     st.code == CODE[code_name] and st.state == msg,
                     "%s %r" % (CODE_NAME[st.code],
                                (st.state or "")[:24])))
    # First failure wins: check 1 masks check 2.
    db_opts, cf_opts = _opts({
        "cf_overrides": {"compaction_style": 2, "cf_paths_count": 2},
        "db_overrides": {"db_paths_count": 2}})
    legs.append(("check 1 masks check 2",
                 check_cf_paths_supported(db_opts, cf_opts).state ==
                 MESSAGES["cf_paths"][0], None))
    # Level and universal styles ignore the paths entirely.
    for style in (0, 1):
        db_opts, cf_opts = _opts({
            "cf_overrides": {"compaction_style": style,
                             "cf_paths_count": 2},
            "db_overrides": {"db_paths_count": 2}})
        legs.append(("style %d passes with 2 cf + 2 db paths" % style,
                     check_cf_paths_supported(db_opts, cf_opts).is_ok(),
                     None))
    # One cf path: db_paths is never read.
    db_opts, cf_opts = _opts({
        "cf_overrides": {"compaction_style": 2, "cf_paths_count": 1},
        "db_overrides": {"db_paths_count": 2}})
    legs.append(("one cf path passes with 2 db paths",
                 check_cf_paths_supported(db_opts, cf_opts).is_ok(),
                 None))
    # Empty cf_paths, one db path: OK.
    db_opts, cf_opts = _opts({
        "cf_overrides": {"compaction_style": 2, "cf_paths_count": 0},
        "db_overrides": {"db_paths_count": 1}})
    legs.append(("empty cf_paths + one db path passes",
                 check_cf_paths_supported(db_opts, cf_opts).is_ok(),
                 None))
    # Status ctor legs: state_ buffer is msg + NUL, alloc len+1.
    st = status_ctor(CODE["kNotSupported"], MESSAGES["cf_paths"][0],
                     "")
    legs.append(("ctor state_ buffer is msg + NUL",
                 st.state_buffer() == MESSAGES["cf_paths"][0].encode()
                 + b"\x00"
                 and st.state_alloc() == len(MESSAGES["cf_paths"][0]) + 1,
                 None))
    joined = status_ctor(CODE["kNotSupported"], "a", "b")
    legs.append(("ctor joins non-empty msg2 with ': '",
                 joined.state == "a: b", joined.state))
    # No-LSDA behavior: a BadAlloc with a bad canary still
    # propagates as BadAlloc (no pad canary check exists).
    try:
        check_cf_paths_supported(
            {"db_paths_count": 1},
            {"compaction_style": 2, "cf_paths_count": 2},
            canary_ok=False, fail_at="status-ctor:cf-paths")
        legs.append(("BadAlloc + bad canary propagates as BadAlloc",
                     False, "no exception"))
    except BadAlloc:
        legs.append(("BadAlloc + bad canary propagates as BadAlloc",
                     True, None))
    except StackCheckFailed:
        legs.append(("BadAlloc + bad canary propagates as BadAlloc",
                     False, "StackCheckFailed"))
    failed = 0
    for name, ok, detail in legs:
        print("%s %s%s" % ("PASS" if ok else "FAIL", name,
                           (" (%s)" % detail) if detail is not None else ""))
        failed += 0 if ok else 1
    print("live: %d legs, %d failed" % (len(legs), failed))
    return failed == 0


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--write-cases" in argv:
        write_cases()
    if "--verify-cases" in argv:
        ok = verify_cases()
        if not ok:
            return 1
    if "--live" in argv:
        ok = live_engine_check()
        if not ok:
            return 1
    if not argv:
        print("usage: %s [--write-cases] [--verify-cases] [--live]"
              % sys.argv[0])
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
