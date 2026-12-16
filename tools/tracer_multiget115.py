#!/usr/bin/env python3
"""Python model of node #115's rocksdb::Tracer::MultiGet.

Reconstructs one function from the node #115 binary
(work/hl-node-115.bin, SHA-256 a6e2897c...):

  * Tracer::MultiGet  0x61b2cf0
    (FDE 0x61b2cf0..0x61b3596, 2214 bytes; census
    node115-vendor-61b2cf0; body SHA-256 fb5c6ee0...; source
    SHA-256 af7540b0... reproduced exactly by zeroing its 45
    census relocations, kinds 2/4/42 -- the single kind-42 site,
    offset 321, is the gotpcrelx-mov-lea relaxation of the
    SystemClockWrapper::NowMicros address load)

MultiGet is the fifth and last of the five recording methods (Write,
Get, IteratorSeek, IteratorSeekForPrev, MultiGet) that feed the
gate modelled in tools/tracer_header_footer115.py (open PR #5870,
same author): it stamps a Trace with the tracer clock, sets the
kMultiGetSize, kMultiGetCFIDs and kMultiGetKeys bits in the payload
map, serializes the number of keys (as a fixed u32) and the two
blobs it builds first -- the CF ids (each a fixed u32) and the keys
(each length-prefixed) -- as two length-prefixed slices, and hands
the trace to WriteTrace.  The binary is never executed; this tool
is a behavioural model of the one function only.

Order of operations in the binary (0x61b2cf0..0x61b3596):

  1. Size check (0x61b2d08..0x61b2d3f): n_keys =
     (keys.end - keys.begin) >> 4 (16-byte Slices) and n_cf =
     (column_families.end - column_families.begin) >> 3 (8-byte
     pointers).  When they differ, MultiGet returns at once
     (0x61b2d41..0x61b2db1) with Status::Corruption("the CFs size
     and keys size does not match!") -- the 42-byte message at
     .rodata 0x966820, built by the Status(code, subcode, msg,
     msg2) constructor at 0x61cf670 with code 2 (kCorruption),
     subcode 0 and an empty second message, so the state is the
     message alone.  The gate and the clock are never consulted
     on this path, and the sampling counter is untouched.  This
     check runs BEFORE the gate.
  2. Trace.type = 13 (kTraceMultiGet, the immediate byte at
     0x61b2dc0).  The type byte lives in its own stack slot
     (rsp+0x5b) and is passed by address to ShouldSkipTrace (lea
     0x5b(%rsp) at 0x61b2dbb); it is copied into trace.type
     (rsp+0xc8) only after the gate passes (movzbl at 0x61b2f2a,
     store at 0x61b2f3f).
  3. ShouldSkipTrace(this, type) (0x61b1930, call at 0x61b2dc8):
     a set return skips at once and MultiGet returns Status::OK()
     without consulting the clock or the writer.
  4. ts = clock_->NowMicros(): the SystemClockWrapper::NowMicros
     (0x5d4d490) fast path as in WriteHeader/WriteFooter/Write/
     Get/IteratorSeek/IteratorSeekForPrev, here unrolled over 10
     layers (9 compared layers, the 10th called directly):
     each compared layer's vtable slot 19 (+0x98) is compared
     against 0x5d4d490 (the expected function as an immediate,
     lea at 0x61b2e2e -- the kind-42 site) and followed through
     +0x20; the first layer whose slot differs calls that slot's
     function directly (0x61b2f20).  The observable result is the
     innermost clock's NowMicros().  (The unroll depth is a
     code-generation artifact: IteratorSeekForPrev unrolls 12
     layers; the observable result is identical.)
  5. TracerHelper::SetPayloadMap(trace.payload_map, 8) (0x61b18b0,
     call at 0x61b2f46), SetPayloadMap(trace.payload_map, 9)
     (call at 0x61b2f53), SetPayloadMap(trace.payload_map, 10)
     (call at 0x61b2f60): bts bits 8 (kMultiGetSize), 9
     (kMultiGetCFIDs) and 10 (kMultiGetKeys) -- so the in-memory
     payload_map becomes 0x700 (1792).  It starts at 0.
  6. Two blobs are built first (both std::string locals, SSO
     buffers at rsp+0x90 and rsp+0xb0).  For each i in
     0..multiget_size-1 (multiget_size is the LOW 32 bits of
     keys.size(); the loop bound is the zero-extended u32 at
     0x61b2fc4, and the byte offset r15 steps by 8 while
     r15 < multiget_size * 8):
       a. cfids blob (rsp+0x80): PutFixed32(column_families[i]->
          GetID()) -- the CF id via the ColumnFamilyHandle vtable
          slot 3 (+0x18, call at 0x61b3000), its 4 little-endian
          bytes appended (with the std::string length guard).
       b. keys blob (rsp+0xa0): PutLengthPrefixedSlice(keys[i]) --
          EncodeVarint32(char*, uint32_t) (0x61bd410, its own FDE
          0x61bd410..0x61bd4e9) writes the LEB128 varint of the
          LOW 32 BITS of the key size (mov 0x8(%r14),%esi -- a
          32-bit load -- at 0x61b3062) into a 5-byte stack buffer
          at rsp+0xf9, then the varint bytes and the key bytes
          are appended (each with the length guard).  Note the
          split: the varint encodes (uint32_t)size while the
          append copies the full size_t -- a >4 GiB key would
          prefix the truncated length; untestable at that scale,
          recorded from the disassembly.
     When multiget_size is 0 the loop is skipped and both blobs
     stay empty.
  7. PutFixed64(&payload, payload_map): the 8 little-endian bytes
     of the map appended to the payload string (the map word is
     first copied to rsp+0x70 at 0x61b30f8, then appended with
     the std::string length guard).
  8. PutFixed32(&payload, multiget_size): the (uint32_t) key
     count (mov 0x30(%rsp),%eax -- a 32-bit load -- at 0x61b3150)
     appended as 4 little-endian bytes.
  9. PutLengthPrefixedSlice(&payload, cfids_payload): varint of
     (uint32_t)cfids_size (mov r12d,%esi at 0x61b31c3) into a
     5-byte stack buffer at rsp+0xfe, then the varint bytes and
     the cfids bytes.
  10. PutLengthPrefixedSlice(&payload, keys_payload): varint of
      (uint32_t)keys_size (mov r12d,%esi at 0x61b3272) into a
      5-byte stack buffer at rsp+0x103, then the varint bytes
      and the keys bytes.
  11. return WriteTrace(trace) (0x61b1a10, call at 0x61b3318):
      EncodeTrace + TraceWriter::Write (slot 2); the returned
      Status is forwarded unchanged (writer errors propagate).

The vectors are {begin at +0x00, end at +0x08}; the model takes
the CF ids (the uint32_t each handle's GetID() returns) and the
key bytes directly.  The size-mismatch path returns the
Corruption status before any gate or clock consultation.

Tracer object layout (from the constructor 0x61b3e60, as in the
header/footer packet): +0x00 SystemClock*, +0x08..0x28 the 32-byte
TraceOptions (word 0 max_trace_file_size, word 1 sampling period,
word 2 per-type skip flags, word 3 preserve_write_order),
+0x28 unique_ptr<TraceWriter>, +0x30 sampling counter.

Trace layout: timestamp u64 at +0x00, type u8 at +0x08,
payload_map u64 at +0x10, payload std::string at +0x18.

Status codes follow rocksdb::Status::Code (kOk=0, kCorruption=2,
kIncomplete=7).  MultiGet returns a Status by value (hidden
sret Status* in rdi): this in rsi, the column-families vector
(const std::vector<ColumnFamilyHandle*>*) in rdx, the keys
vector (const std::vector<Slice>*) in rcx.

Usage:
  python3 tools/tracer_multiget115.py --write-cases <path>
      Regenerate cases.tsv (2,400 rows) from the seeded generator.
  python3 tools/tracer_multiget115.py --demo
      Print a short demo: one traced multiget and one skipped one.
"""

import argparse
import hashlib
import random
import struct
import sys
from pathlib import Path

ARTIFACT_SHA256 = (
    "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
)

# TraceType values (include/rocksdb/trace_record.h, confirmed by the
# codec packet's upstream read).  Only kTraceMultiGet is used here.
K_TRACE_MULTIGET = 13

# TracePayloadType values (trace_replay/trace_replay.h, confirmed by
# the header/footer packet's upstream read).  MultiGet sets bits 8,
# 9 and 10 unconditionally.
K_EMPTY_PAYLOAD = 0
K_WRITE_BATCH_DATA = 1
K_GET_CF_ID = 2
K_GET_KEY = 3
K_ITER_CF_ID = 4
K_ITER_KEY = 5
K_ITER_LOWER_BOUND = 6
K_ITER_UPPER_BOUND = 7
K_MULTIGET_SIZE = 8
K_MULTIGET_CFIDS = 9
K_MULTIGET_KEYS = 10

# Status codes (rocksdb::Status::Code).
K_OK = 0
K_CORRUPTION = 2
K_INCOMPLETE = 7

# The size-mismatch message (trace_replay.cc:949; the 42-byte string
# at .rodata 0x966820, returned as Status::Corruption).
SIZE_MISMATCH_MESSAGE = b"the CFs size and keys size does not match!"

# std::string maximum size (libstdc++ _S_max_size).
MAX_STRING_SIZE = 0x3FFFFFFFFFFFFFFF

# ShouldSkipTrace jump table (rodata 0x97c5f4), as modelled in the
# header/footer packet: the mask bit of this+0x18 tested per type.
_SKIP_MASKS = {
    3: 0x02,  # kTraceWrite
    4: 0x01,  # kTraceGet
    5: 0x04,  # kTraceIteratorSeek
    6: 0x08,  # kTraceIteratorSeekForPrev
    K_TRACE_MULTIGET: 0x10,
}


class LengthError_(ValueError):
    """Mirror of std::length_error from std::string append."""


class Status:
    """A rocksdb::Status value: code + message (empty when OK)."""

    def __init__(self, code=K_OK, message=b""):
        if type(code) is bool or type(code) is float or (isinstance(code, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(code) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("code must be exact")
        _exact_image_data(message, "message")
        self.code = code
        self.message = bytes(message)

    def ok(self):
        return self.code == K_OK

    def __eq__(self, other):
        return (
            isinstance(other, Status)
            and self.code == other.code
            and self.message == other.message
        )

    def __repr__(self):
        if self.ok():
            return "Status(OK)"
        return f"Status(code={self.code}, message={self.message!r})"


class Trace:
    """A rocksdb::Trace value: ts u64, type u8, payload_map u64, payload."""

    def __init__(self, timestamp=0, type_=0, payload_map=0, payload=b""):
        _exact_int(timestamp, "timestamp", 1 << 512, -(1 << 512))
        _exact_int(type_, "type_", 1 << 512, -(1 << 512))
        _exact_int(payload_map, "payload_map", 1 << 512, -(1 << 512))
        _exact_image_data(payload, "payload")
        self.timestamp = timestamp & 0xFFFFFFFFFFFFFFFF
        self.type = type_ & 0xFF
        self.payload_map = payload_map & 0xFFFFFFFFFFFFFFFF
        self.payload = bytes(payload)

    def __eq__(self, other):
        return (
            isinstance(other, Trace)
            and self.timestamp == other.timestamp
            and self.type == other.type
            and self.payload_map == other.payload_map
            and self.payload == other.payload
        )

    def __repr__(self):
        return (
            f"Trace(ts={self.timestamp}, type={self.type}, "
            f"payload_map={self.payload_map}, "
            f"payload={self.payload!r})"
        )


def _exact_int(value, label, maximum=(1 << 64) - 1, minimum=0):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError("%s must be an exact integer in range" % label)
    return value


def _exact_data(data):
    if type(data) is not bytes:
        raise ValueError("data must be exact bytes")
    return data


def _exact_str(value, label):
    if type(value) is not str:
        raise ValueError("%s must be exact text" % label)
    return value


def _exact_bytes(value, label):
    if type(value) is not bytes:
        raise ValueError("%s must be exact bytes" % label)
    return value


def _exact_bool(value, label):
    if type(value) is not bool:
        raise ValueError("%s must be an exact bool" % label)
    return value


def _exact_float(value, label):
    if type(value) is not float:
        raise ValueError("%s must be an exact float" % label)
    return value


def _exact_list(value, label):
    if type(value) is not list:
        raise ValueError("%s must be an exact list" % label)
    return value


def _exact_tuple(value, label, length=None):
    if type(value) is not tuple or (length is not None and len(value) != length):
        raise ValueError("%s must be an exact tuple" % label)
    return value


def _exact_dict(value, label):
    if type(value) is not dict:
        raise ValueError("%s must be an exact dict" % label)
    return value


def _exact_set(value, label):
    if type(value) is not set:
        raise ValueError("%s must be an exact set" % label)
    return value


def _exact_hex_table(table, label):
    _exact_dict(table, label)
    if not table:
        raise ValueError("%s must be nonempty" % label)
    for va, expect in table.items():
        _exact_int(va, label + " address")
        if type(expect) is not str or not expect or len(expect) % 2:
            raise ValueError("%s values must be exact hex text" % label)
        bytes.fromhex(expect)
    return table


def _exact_int_table(table, label):
    _exact_dict(table, label)
    if not table:
        raise ValueError("%s must be nonempty" % label)
    for va, target in table.items():
        _exact_int(va, label + " address")
        _exact_int(target, label + " target")
    return table


def _exact_calls(calls, label="calls"):
    _exact_tuple(calls, label)
    if not calls:
        raise ValueError("%s must be nonempty" % label)
    for call in calls:
        _exact_tuple(call, label + " entry", 2)
        _exact_int(call[0], label + " address")
        _exact_int(call[1], label + " target")
    return calls


def _exact_references(references):
    _exact_tuple(references, "references")
    if not references:
        raise ValueError("references must be nonempty")
    for reference in references:
        _exact_tuple(reference, "reference", 4)
        va, prefix, length, target = reference
        _exact_int(va, "reference address")
        if type(prefix) is not bytes or not prefix:
            raise ValueError("reference prefix must be exact nonempty bytes")
        _exact_int(length, "reference length", 64)
        if length <= len(prefix):
            raise ValueError("reference length must exceed its prefix")
        _exact_int(target, "reference target")
    return references


def _exact_spans(spans, label="spans"):
    _exact_tuple(spans, label)
    if not spans:
        raise ValueError("%s must be nonempty" % label)
    for span in spans:
        _exact_tuple(span, label + " entry", 2)
        _exact_int(span[0], label + " start")
        _exact_int(span[1], label + " end")
        if span[1] <= span[0]:
            raise ValueError("%s must be nonempty ranges" % label)
    return spans


def _exact_fdes(fdes):
    _exact_list(fdes, "fdes")
    if not fdes:
        raise ValueError("fdes must be nonempty")
    starts = set()
    for fde in fdes:
        _exact_dict(fde, "fde")
        start = _exact_int(fde.get("start"), "fde start")
        end = _exact_int(fde.get("end"), "fde end")
        if end <= start or start in starts:
            raise ValueError("fde extents must be nonempty and unique")
        starts.add(start)
    return fdes


def _exact_result(value, label="result"):
    if type(value) is dict:
        for key, item in value.items():
            if type(key) is not str:
                raise ValueError("%s keys must be exact text" % label)
            _exact_result(item, label)
    elif type(value) is list:
        for item in value:
            _exact_result(item, label)
    elif type(value) not in (str, int, float, bool, type(None)):
        raise ValueError("%s values must be exact JSON values" % label)
    return value


def _exact_path(value, label):
    from pathlib import Path as _Path
    if type(value) not in (_Path, type(_Path())):
        raise ValueError("%s must be an exact Path" % label)
    return value


def _exact_path_or_text(value, label):
    if type(value) is str:
        return value
    return _exact_path(value, label)


def _exact_argv(argv):
    if argv is not None and (type(argv) is not list or any(
            type(arg) is not str for arg in argv)):
        raise ValueError("argv must be an exact list of exact text")
    return argv


def _exact_rel(rel, label="relocations"):
    _exact_dict(rel, label)
    for va, target in rel.items():
        _exact_int(va, label + " address")
        _exact_int(target, label + " target", (1 << 64) - 1, -(1 << 63))
    return rel



def _exact_value(value, label):
    if type(value) is dict:
        for key, item in value.items():
            if type(key) not in (str, int, bytes, tuple):
                raise ValueError("%s keys must be exact" % label)
            _exact_value(key, label)
            _exact_value(item, label)
    elif type(value) in (list, tuple, set, frozenset):
        for item in value:
            _exact_value(item, label)
    elif type(value) not in (str, bytes, int, float, bool, type(None)):
        raise ValueError("%s values must be exact" % label)
    return value


def _exact_data_mutable(data):
    if type(data) not in (bytes, bytearray):
        raise ValueError("data must be exact bytes or bytearray")
    return data


def _exact_sections(secs):
    _exact_list(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for sec in secs:
        _exact_dict(sec, "section")
        if set(sec) != {"type", "flags", "address", "offset", "size", "name"}:
            raise ValueError("section keys must be exact")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec[field], "section " + field)
        _exact_str(sec["name"], "section name")
    return secs


def _exact_rows(rows, label="rows"):
    _exact_dict(rows, label)
    for va, row in rows.items():
        _exact_int(va, label + " address")
        _exact_tuple(row, label + " entry", 2)
        if type(row[0]) is not str or not row[0] or len(row[0]) % 2:
            raise ValueError("%s bytes must be exact hex text" % label)
        bytes.fromhex(row[0])
        _exact_str(row[1], label + " text")
    return rows


def _exact_range(entry, label):
    _exact_tuple(entry, label, 2)
    _exact_int(entry[0], label + " start")
    _exact_int(entry[1], label + " end")
    if entry[1] <= entry[0]:
        raise ValueError("%s end must exceed start" % label)
    return entry

def _exact_pinned(value, label, allow_bool=False, allow_float=False):
    if type(value) is dict:
        if not value:
            raise ValueError("%s must be nonempty" % label)
        for key, item in value.items():
            if type(key) not in (str, int, bytes, tuple, float, bool):
                raise ValueError("%s keys must be exact" % label)
            _exact_pinned(key, label, allow_bool, allow_float)
            _exact_pinned(item, label, allow_bool, allow_float)
    elif type(value) in (list, tuple, set, frozenset):
        if not value:
            raise ValueError("%s must be nonempty" % label)
        for item in value:
            _exact_pinned(item, label, allow_bool, allow_float)
    elif type(value) is bool:
        if not allow_bool:
            raise ValueError("%s values must not be bool" % label)
    elif type(value) is float:
        if not allow_float:
            raise ValueError("%s values must not be float" % label)
    elif type(value) is int:
        if not -(1 << 512) <= value <= (1 << 512):
            raise ValueError("%s values must be in range" % label)
    elif type(value) not in (str, bytes, type(None)):
        raise ValueError("%s values must be exact" % label)
    return value


def _exact_hex_text(value, label):
    _exact_str(value, label)
    if not value or len(value) % 2:
        raise ValueError("%s must be exact hex text" % label)
    bytes.fromhex(value)
    return value




def _exact_callable(value, label):
    if not callable(value):
        raise ValueError("%s must be callable" % label)
    return value


def _exact_out_int(value, label):
    _exact_list(value, label)
    if len(value) != 1:
        raise ValueError("%s must hold one value" % label)
    _exact_int(value[0], label + " value")
    return value


def _exact_out_result(value):
    _exact_list(value, "result")
    if len(value) != 1 or (value[0] is not None and type(value[0]) is not bytes):
        raise ValueError("result must hold exact bytes or None")
    return value


def _exact_out_fragment(value):
    if value is None:
        return value
    _exact_list(value, "fragment checksum")
    if len(value) != 1 or (value[0] is not None and type(value[0]) is not int):
        raise ValueError("fragment checksum must hold an exact integer or None")
    return value


def _exact_param(param):
    _exact_dict(param, "param")
    _exact_value(param, "param")
    return param


def _exact_case(case):
    _exact_dict(case, "case")
    for field in ("group", "scenario", "param", "expected"):
        _exact_str(case.get(field), "case " + field)
    if "id" in case:
        _exact_str(case["id"], "case id")
    return case


def _exact_script(script, label="script"):
    _exact_list(script, label)
    for entry in script:
        _exact_dict(entry, label + " entry")
        _exact_value(entry, label + " entry")
    return script


def _exact_secs(secs):
    _exact_list(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for sec in secs:
        _exact_dict(sec, "section")
        for field in ("type", "address", "offset", "size"):
            _exact_int(sec.get(field), "section " + field)
        if "name" in sec:
            _exact_str(sec["name"], "section name")
        if "flags" in sec:
            _exact_int(sec["flags"], "section flags")
    return secs


def _exact_extents(extents, label="extents"):
    if type(extents) not in (list, set, tuple) or not extents:
        raise ValueError("%s must be an exact nonempty container" % label)
    for extent in extents:
        _exact_tuple(extent, label + " entry", 2)
        _exact_int(extent[0], label + " start")
        _exact_int(extent[1], label + " end")
        if extent[1] <= extent[0]:
            raise ValueError("%s must be nonempty ranges" % label)
    return extents


def _exact_roles(roles):
    _exact_list(roles, "roles")
    if not roles or any(type(role) is not str for role in roles):
        raise ValueError("roles must be exact text")
    return roles



def _exact_by_offset(by_offset):
    _exact_dict(by_offset, "relocations")
    for va, entry in by_offset.items():
        _exact_int(va, "relocation address")
        _exact_tuple(entry, "relocation entry", 2)
        _exact_str(entry[0], "relocation kind")
        if type(entry[1]) is int:
            _exact_int(entry[1], "relocation target", 1 << 64, -(1 << 63))
        else:
            _exact_str(entry[1], "relocation target")
    return by_offset


def _exact_targets(targets):
    if type(targets) not in (list, tuple, set) or not targets:
        raise ValueError("targets must be an exact nonempty container")
    for target in targets:
        _exact_int(target, "target")
    return targets


def _exact_handle(handle):
    _exact_dict(handle, "handle")
    if set(handle) != {"root", "height", "size"}:
        raise ValueError("handle keys must be exact")
    for field in ("root", "height", "size"):
        _exact_int(handle[field], "handle " + field)
    return handle


def _exact_pin_table(table, hex_text=False):
    _exact_dict(table, "pin table")
    for label, entry in table.items():
        _exact_str(label, "pin label")
        _exact_tuple(entry, "pin entry", 2)
        _exact_int(entry[0], "pin site")
        if hex_text:
            _exact_hex_text(entry[1], "pin bytes")
        elif type(entry[1]) is not bytes or not entry[1]:
            raise ValueError("pin bytes must be exact nonempty bytes")
    return table


def _exact_secs_map(secs):
    _exact_dict(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for name, sec in secs.items():
        _exact_str(name, "section name")
        _exact_dict(sec, "section")
        if set(sec) != {"type", "flags", "address", "offset", "size", "name"}:
            raise ValueError("section keys must be exact")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec[field], "section " + field)
        _exact_str(sec["name"], "section name")
    return secs


def _exact_starts(starts, by_start):
    _exact_list(starts, "starts")
    if not starts:
        raise ValueError("starts must be nonempty")
    for start in starts:
        _exact_int(start, "start")
    _exact_dict(by_start, "bodies")
    for start, body in by_start.items():
        _exact_int(start, "body start")
        _exact_dict(body, "body")
        _exact_int(body.get("start"), "body start")
        _exact_int(body.get("end"), "body end")
        if body["end"] <= body["start"]:
            raise ValueError("body extents must be nonempty")
    return starts



def _exact_image_data(value, label="data"):
    if type(value) in (bytes, bytearray):
        return value
    if type(value).__name__ == "mmap" and type(value).__module__ == "mmap":
        return value
    raise ValueError("%s must be exact bytes, bytearray or mmap" % label)


def _exact_spec(spec):
    _exact_dict(spec, "spec")
    for key in spec:
        _exact_str(key, "spec key")
    _exact_value(spec, "spec")
    return spec


def _exact_image(image):
    if type(image) in (str, bytes, bytearray, int, float, bool, list, tuple,
                       dict, set, frozenset, type(None)):
        raise ValueError("image must be an exact image object")
    if not (callable(getattr(image, "read", None)) or
            callable(getattr(image, "offset", None))):
        raise ValueError("image must be an exact image object")
    return image


def _exact_secs(secs):
    _exact_list(secs, "sections")
    for sec in secs:
        _exact_dict(sec, "section")
        for key, value in sec.items():
            _exact_str(key, "section key")
            if key == "name":
                _exact_str(value, "section name")
            else:
                _exact_int(value, "section " + key, 1 << 64, -(1 << 63))
    return secs


def _exact_fde(fde):
    _exact_dict(fde, "fde")
    for key, value in fde.items():
        _exact_str(key, "fde key")
        if value is not None:
            _exact_int(value, "fde " + key)
    return fde


def _exact_condition(condition, message):
    _exact_bool(condition, "condition")
    _exact_str(message, "message")
    return condition


def _exact_secs_any(secs, label="sections"):
    if type(secs) is dict:
        rows = list(secs.values())
        for key in secs:
            _exact_str(key, label + " key")
    elif type(secs) is list:
        rows = secs
    else:
        raise ValueError("%s must be an exact list or dict" % label)
    if not rows:
        raise ValueError("%s must be nonempty" % label)
    for sec in rows:
        _exact_dict(sec, label + " entry")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec.get(field), label + " " + field)
        _exact_str(sec.get("name"), label + " name")
    return secs


def _exact_segs(segs):
    _exact_list(segs, "segments")
    if not segs:
        raise ValueError("segments must be nonempty")
    for seg in segs:
        _exact_tuple(seg, "segment", 3)
        for value in seg:
            _exact_int(value, "segment field")
    return segs


def _exact_obj(value, label):
    if type(value) in (str, bytes, bytearray, int, float, bool, list,
                       tuple, dict, set, frozenset, type(None)):
        raise ValueError("%s must be an exact object" % label)
    return value


def _exact_schedule(schedule):
    if schedule is None:
        return schedule
    if type(schedule) not in (list, tuple):
        raise ValueError("schedule must be an exact list or tuple")
    for entry in schedule:
        if entry is not None:
            _exact_int(entry, "schedule entry")
    return schedule


def _exact_feat(feat):
    _exact_dict(feat, "features")
    for key, value in feat.items():
        _exact_str(key, "feature name")
        _exact_bool(value, "feature " + key)
    return feat


def _exact_params(parameters):
    _exact_dict(parameters, "parameters")
    if not parameters:
        raise ValueError("parameters must be nonempty")
    for key, value in parameters.items():
        _exact_str(key, "parameter name")
        _exact_int(value, "parameter " + key, 1 << 128, -(1 << 128))
    return parameters


def _exact_int_dict(value, label):
    _exact_dict(value, label)
    for key, item in value.items():
        _exact_int(key, label + " key", 1 << 128, -(1 << 128))
        _exact_int(item, label + " value", 1 << 128, -(1 << 128))
    return value



def _exact_tables():
    _exact_str(ARTIFACT_SHA256, "artifact sha256")
    _exact_int(K_CORRUPTION, "k corruption", 1 << 512, -(1 << 512))
    _exact_int(K_EMPTY_PAYLOAD, "k empty payload", 1 << 512, -(1 << 512))
    _exact_int(K_GET_CF_ID, "k get cf id", 1 << 512, -(1 << 512))
    _exact_int(K_GET_KEY, "k get key", 1 << 512, -(1 << 512))
    _exact_int(K_INCOMPLETE, "k incomplete", 1 << 512, -(1 << 512))
    _exact_int(K_ITER_CF_ID, "k iter cf id", 1 << 512, -(1 << 512))
    _exact_int(K_ITER_KEY, "k iter key", 1 << 512, -(1 << 512))
    _exact_int(K_ITER_LOWER_BOUND, "k iter lower bound", 1 << 512, -(1 << 512))
    _exact_int(K_ITER_UPPER_BOUND, "k iter upper bound", 1 << 512, -(1 << 512))
    _exact_int(K_MULTIGET_CFIDS, "k multiget cfids", 1 << 512, -(1 << 512))
    _exact_int(K_MULTIGET_KEYS, "k multiget keys", 1 << 512, -(1 << 512))
    _exact_int(K_MULTIGET_SIZE, "k multiget size", 1 << 512, -(1 << 512))
    _exact_int(K_OK, "k ok", 1 << 512, -(1 << 512))
    _exact_int(K_TRACE_MULTIGET, "k trace multiget", 1 << 512, -(1 << 512))
    _exact_int(K_WRITE_BATCH_DATA, "k write batch data", 1 << 512, -(1 << 512))
    _exact_int(MAX_STRING_SIZE, "max string size", 1 << 512, -(1 << 512))
    _exact_bytes(SIZE_MISMATCH_MESSAGE, "size mismatch message")
    _exact_dict(_SKIP_MASKS, " skip masks")
    _exact_pinned(_SKIP_MASKS, " skip masks")

def _check_append(cur_len, add_len):
    """std::string append capacity guard: throws length_error when the
    remaining capacity (0x3fffffffffffffff - size) is <= the chunk."""
    _exact_int(cur_len, "cur_len", 1 << 512, -(1 << 512))
    _exact_int(add_len, "add_len", 1 << 512, -(1 << 512))
    if MAX_STRING_SIZE - cur_len <= add_len:
        raise LengthError_("basic_string::_M_append: length_error")


def encode_trace(trace, out=b""):
    """Model of TracerHelper::EncodeTrace (0x61b1260).

    Adapted from tools/tracer_helper115.py (open PR #5863, same
    author), as in the header/footer packet.  Appends timestamp
    (8 bytes LE), the type byte, the payload length as a u32 LE
    (low 32 bits of the payload size), then the payload bytes.
    Returns the new bytes object.
    """
    _exact_obj(trace, "trace")
    _exact_image_data(out, "out")
    out = bytearray(out)
    _check_append(len(out), 8)
    out += struct.pack("<Q", trace.timestamp & 0xFFFFFFFFFFFFFFFF)
    _check_append(len(out), 1)
    out += bytes([trace.type & 0xFF])
    _check_append(len(out), 4)
    out += struct.pack("<I", len(trace.payload) & 0xFFFFFFFF)
    _check_append(len(out), len(trace.payload))
    out += trace.payload
    return bytes(out)


def set_payload_map(payload_map, payload_type):
    """Model of TracerHelper::SetPayloadMap (0x61b18b0, its own FDE
    0x61b18b0..0x61b18c8, not in the vendor census).

    Copied from the header/footer packet.  The binary is
    `bts %rsi, %rdx` on the payload_map word: it sets bit
    `payload_type` (the index is taken mod 64, as x86-64 bts does)
    and returns whether the bit changed (setne).  MultiGet calls
    it with kMultiGetSize (8), kMultiGetCFIDs (9) and
    kMultiGetKeys (10), discarding every return value.  Returns
    (new_payload_map, changed).
    """
    _exact_int(payload_map, "payload_map", 1 << 512, -(1 << 512))
    _exact_int(payload_type, "payload_type", 1 << 512, -(1 << 512))
    new = (payload_map & 0xFFFFFFFFFFFFFFFF) | (1 << (payload_type & 63))
    return new & 0xFFFFFFFFFFFFFFFF, new != payload_map


def encode_varint32(value):
    """Model of rocksdb::EncodeVarint32 (0x61bd410, its own FDE
    0x61bd410..0x61bd4e9, not in the vendor census).

    LEB128: 7 payload bits per byte, low group first, continuation
    bit set on every byte but the last.  The binary unrolls the
    1/2/3/4/5-byte paths (thresholds 0x7f, 0x3fff, 0x1fffff,
    0xfffffff) and stores the 4-byte path with one 32-bit store;
    the emitted bytes are identical to this loop.  Returns the
    1..5 encoded bytes.
    """
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    value &= 0xFFFFFFFF
    out = bytearray()
    while value >= 0x80:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value & 0x7F)
    return bytes(out)


def put_fixed64(payload, value):
    """Model of rocksdb::PutFixed64 (coding.h): append the 8
    little-endian bytes of the u64, with the std::string guard."""
    _exact_image_data(payload, "payload")
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _check_append(len(payload), 8)
    return payload + struct.pack("<Q", value & 0xFFFFFFFFFFFFFFFF)


def put_fixed32(payload, value):
    """Model of rocksdb::PutFixed32 (coding.h): append the 4
    little-endian bytes of the u32, with the std::string guard."""
    _exact_image_data(payload, "payload")
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _check_append(len(payload), 4)
    return payload + struct.pack("<I", value & 0xFFFFFFFF)


def put_length_prefixed_slice(payload, data):
    """Model of rocksdb::PutLengthPrefixedSlice (coding.h).

    Appends EncodeVarint32((uint32_t)len(data)) then the data
    bytes, each with the std::string length guard.  The varint
    encodes the LOW 32 bits of the size (the binary moves the
    size through esi -- a 32-bit load -- before EncodeVarint32)
    while the append copies the full size -- see the module
    docstring.
    """
    _exact_image_data(payload, "payload")
    _exact_image_data(data, "data")
    varint = encode_varint32(len(data) & 0xFFFFFFFF)
    _check_append(len(payload), len(varint))
    payload += varint
    _check_append(len(payload), len(data))
    return payload + bytes(data)


def build_multiget_payload(cf_ids, keys):
    """The payload Tracer::MultiGet builds (0x61b2cf0, steps 5..10).

    The two blobs first: cfids_payload is the concatenation of
    PutFixed32(cf_id) over the CF ids in order, keys_payload the
    concatenation of PutLengthPrefixedSlice(key) over the keys in
    order.  Then PutFixed64(payload_map) (map 0x700: bits 8, 9,
    10), PutFixed32(multiget_size) (the (uint32_t) key count),
    PutLengthPrefixedSlice(cfids_payload) and
    PutLengthPrefixedSlice(keys_payload).  The payload_map is NOT
    serialized by EncodeTrace, so the map value is visible only
    as these 8 payload bytes.  Callers must pass equal-length
    lists; the size-mismatch check lives in multiget(), not here.
    """
    _exact_list(cf_ids, "cf_ids") if type(cf_ids) is list else _exact_tuple(cf_ids, "cf_ids")
    for _v in cf_ids:
        _exact_int(_v, "cf_ids entry", 1 << 512, -(1 << 512))
    _exact_list(keys, "keys") if type(keys) is list else _exact_tuple(keys, "keys")
    for _v in keys:
        _exact_bytes(_v, "keys entry")
    assert len(cf_ids) == len(keys)
    cfids_payload = b""
    keys_payload = b""
    for cf_id, key in zip(cf_ids, keys):
        cfids_payload = put_fixed32(cfids_payload, cf_id)
        keys_payload = put_length_prefixed_slice(keys_payload, key)
    payload_map, _c1 = set_payload_map(0, K_MULTIGET_SIZE)
    payload_map, _c2 = set_payload_map(payload_map, K_MULTIGET_CFIDS)
    payload_map, _c3 = set_payload_map(payload_map, K_MULTIGET_KEYS)
    payload = put_fixed64(b"", payload_map)
    payload = put_fixed32(payload, len(keys))
    payload = put_length_prefixed_slice(payload, cfids_payload)
    payload = put_length_prefixed_slice(payload, keys_payload)
    return payload


class SystemClock:
    """Minimal SystemClock: NowMicros() returns a u64 microsecond
    timestamp.  The binary calls it through the (possibly wrapped)
    SystemClock at Tracer+0x00: each SystemClockWrapper::NowMicros
    (0x5d4d490) forwards to the wrapped clock's NowMicros (vtable
    slot 19, 0x98), so the observable result is the innermost
    clock's NowMicros()."""

    def now_micros(self):
        raise NotImplementedError


class FakeClock(SystemClock):
    """A clock returning a fixed value (tests / case generation)."""

    def __init__(self, value=0):
        if type(value) is bool or type(value) is float or (isinstance(value, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(value) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("value must be exact")
        self.value = value & 0xFFFFFFFFFFFFFFFF
        self.calls = 0

    def now_micros(self):
        self.calls += 1
        return self.value


class TraceWriter:
    """Minimal TraceWriter: Write(Slice) -> Status (vtable slot 2,
    0x10) and GetFileSize() -> u64 (vtable slot 4, 0x20)."""

    def write(self, data):
        _exact_image_data(data, "data")
        raise NotImplementedError

    def get_file_size(self):
        raise NotImplementedError


class FakeWriter(TraceWriter):
    """An in-memory writer: records every Write call and reports a
    configurable file size and Write status."""

    def __init__(self, file_size=0, write_status=None):
        _exact_int(file_size, "file_size", 1 << 512, -(1 << 512))
        if write_status is not None:
            _exact_obj(write_status, "write_status")
        self.file_size = file_size
        self.write_status = write_status if write_status is not None \
            else Status()
        self.written = []
        self.write_calls = 0

    def write(self, data):
        _exact_image_data(data, "data")
        self.write_calls += 1
        self.written.append(bytes(data))
        return self.write_status

    def get_file_size(self):
        return self.file_size


class Tracer:
    """Behavioural model of rocksdb::Tracer for Tracer::MultiGet.

    The gate (ShouldSkipTrace) and WriteTrace are copied from the
    header/footer packet (tools/tracer_header_footer115.py, open PR
    #5870, same author), because that PR is not on upstream main
    yet; the MultiGet-specific part is build_multiget_trace /
    multiget.  Constructed post-construction: the binary
    constructor (0x61b3e60) zeroes the sampling counter and calls
    WriteHeader once; that one-time header write is the caller's
    business, not this model.
    """

    def __init__(self, clock, max_trace_file_size=64 * 1024 * 1024 * 1024,
                 sampling_period=0, skip_flags=0, options_word3=0,
                 writer=None):
        _exact_obj(clock, "clock")
        _exact_int(max_trace_file_size, "max_trace_file_size", 1 << 512, -(1 << 512))
        _exact_int(sampling_period, "sampling_period", 1 << 512, -(1 << 512))
        _exact_int(skip_flags, "skip_flags", 1 << 512, -(1 << 512))
        _exact_int(options_word3, "options_word3", 1 << 512, -(1 << 512))
        if writer is not None:
            _exact_obj(writer, "writer")
        self.clock = clock
        self.max_trace_file_size = max_trace_file_size & 0xFFFFFFFFFFFFFFFF
        self.sampling_period = sampling_period & 0xFFFFFFFFFFFFFFFF
        self.skip_flags = skip_flags & 0xFFFFFFFFFFFFFFFF
        # TraceOptions word 3 (Tracer+0x20): preserve_write_order
        # (bool, padded to a u64 word) -- copied by the constructor
        # but not read by MultiGet.
        self.options_word3 = options_word3 & 0xFFFFFFFFFFFFFFFF
        self.writer = writer
        self.counter = 0

    def file_size_exceeded(self):
        """The outlined helper at 0x61b1910 (its own FDE, not in the
        vendor census): trace_writer_->GetFileSize() (TraceWriter
        vtable slot 4) > max_trace_file_size (Tracer+0x08).  Strictly
        greater: a file exactly at the limit does not trip the gate.
        """
        return self.writer.get_file_size() > self.max_trace_file_size

    def should_skip_trace(self, trace_type):
        """Model of Tracer::ShouldSkipTrace (0x61b1930).

        trace_type is read as one byte (movzbl).  Returns True when
        the trace must be skipped, False when it is recorded.
        """
        _exact_int(trace_type, "trace_type", 1 << 512, -(1 << 512))
        if self.file_size_exceeded():
            return True
        t = trace_type & 0xFF
        # sub $3, cmp $10 (8-bit): types 3..13 go to the jump table.
        d = (t - 3) & 0xFF
        if d <= 10:
            mask = _SKIP_MASKS.get(t)
            if mask is not None:
                # Bit set in this+0x18 -> skip at once, without
                # advancing the sampling counter.
                if self.skip_flags & mask:
                    return True
            # Types 7..12 fall through here with no flag test.
        # Sampling counter (this+0x30 vs period at this+0x10):
        # increment, skip while below the period, record (and reset
        # to 0) once the counter reaches it.  Period 0 or 1 records
        # every trace that reaches this point.
        self.counter = (self.counter + 1) & 0xFFFFFFFFFFFFFFFF
        if self.counter < self.sampling_period:
            return True
        self.counter = 0
        return False

    def write_trace(self, trace):
        """Model of Tracer::WriteTrace (0x61b1a10).

        Encodes the trace into a stack std::string with EncodeTrace,
        then calls trace_writer_->Write(Slice) (TraceWriter vtable
        slot 2) and returns that Status by value.
        """
        _exact_obj(trace, "trace")
        data = encode_trace(trace)
        return self.writer.write(data)

    def build_multiget_trace(self, cf_ids, keys):
        """Build the Trace Tracer::MultiGet records (0x61b2cf0).

        Returns None when the gate skips this multiget (the clock
        is never consulted on that path).  Otherwise Trace{ts =
        clock_->NowMicros(), type = kTraceMultiGet (13),
        payload_map = 0x700 (bits 8, 9, 10), payload =
        PutFixed64(map) + PutFixed32(multiget_size) +
        PutLengthPrefixedSlice(cfids_payload) +
        PutLengthPrefixedSlice(keys_payload)}.  Callers must pass
        equal-length lists; the size-mismatch check lives in
        multiget(), not here.
        """
        _exact_list(cf_ids, "cf_ids") if type(cf_ids) is list else _exact_tuple(cf_ids, "cf_ids")
        for _v in cf_ids:
            _exact_int(_v, "cf_ids entry", 1 << 512, -(1 << 512))
        _exact_list(keys, "keys") if type(keys) is list else _exact_tuple(keys, "keys")
        for _v in keys:
            _exact_bytes(_v, "keys entry")
        if self.should_skip_trace(K_TRACE_MULTIGET):
            return None
        payload_map, _c1 = set_payload_map(0, K_MULTIGET_SIZE)
        payload_map, _c2 = set_payload_map(payload_map, K_MULTIGET_CFIDS)
        payload_map, _c3 = set_payload_map(payload_map, K_MULTIGET_KEYS)
        trace = Trace(timestamp=self.clock.now_micros(),
                      type_=K_TRACE_MULTIGET,
                      payload_map=payload_map, payload=b"")
        trace.payload = build_multiget_payload(cf_ids, keys)
        return trace

    def multiget(self, cf_ids, keys):
        """Model of Tracer::MultiGet (0x61b2cf0).

        cf_ids is the list of uint32_t each handle's GetID()
        returns and keys the list of Slice bytes.  When the two
        lists differ in length, returns Status::Corruption("the
        CFs size and keys size does not match!") at once -- before
        the gate, the clock or the writer are consulted.  Returns
        Status::OK() at once when the gate skips; otherwise
        WriteTrace's Status, forwarded unchanged.
        """
        _exact_list(cf_ids, "cf_ids") if type(cf_ids) is list else _exact_tuple(cf_ids, "cf_ids")
        for _v in cf_ids:
            _exact_int(_v, "cf_ids entry", 1 << 512, -(1 << 512))
        _exact_list(keys, "keys") if type(keys) is list else _exact_tuple(keys, "keys")
        for _v in keys:
            _exact_bytes(_v, "keys entry")
        if len(cf_ids) != len(keys):
            return Status(K_CORRUPTION, SIZE_MISMATCH_MESSAGE)
        trace = self.build_multiget_trace(cf_ids, keys)
        if trace is None:
            return Status()
        return self.write_trace(trace)


# ---------------------------------------------------------------------------
# Deterministic case generation (cases.tsv: kind<TAB>input<TAB>want).
#
# multiget rows (1,200): input is
#   "clock|flags|period|max|fsize|counter0|cf_ids|keys
#    [|err=2][|steps=N][|mismatch]"
#   where cf_ids is a comma-separated list of u32s ("" for empty) and
#   keys is a comma-separated list of hex strings ("" for empty), and
#   want is "SKIP|clock_calls" (gate skipped; the clock is never
#   consulted), "R,S,R,...|counter" for a sampling sequence
#   (steps>1), "STATUS|code|message_hex" for a writer error or a
#   size mismatch, or the full encoded record as hex.
# multiget_payload rows (600): input is "cf_ids|keys" and want is
#   the payload bytes as hex (PutFixed64(map) + PutFixed32(size) +
#   PutLengthPrefixedSlice(cfids_payload) +
#   PutLengthPrefixedSlice(keys_payload)).
# encode_varint32 rows (600): input is the u32 (decimal) and want
#   is the LEB128 bytes as hex.
# ---------------------------------------------------------------------------

def _cf_ids_keys(i, rng, n=None):
    """One (cf_ids, keys) pair: n keys (0..6 unless given), CF ids
    from 0/1/2/3/2^32-1/random, key sizes 0/1/3/127/128/256/1000/
    16383/16384/random."""
    _exact_int(i, "i", 1 << 512, -(1 << 512))
    _exact_obj(rng, "rng")
    if n is not None:
        _exact_int(n, "n", 1 << 512, -(1 << 512))
    if n is None:
        n = [0, 1, 2, 3, 4, 5, 6][i % 7]
    cf_ids = [[0, 1, 2, 3, 0xFFFFFFFF, rng.randrange(1 << 32)][(i + j) % 6]
              for j in range(n)]
    keys = []
    for j in range(n):
        # Single-key rows keep the full boundary range (up to 16384
        # bytes); multi-key rows cap each key at 1000 bytes so the
        # committed ledger stays near the sibling packets' size.
        sizes = ([0, 1, 3, 127, 128, 256, 1000, 16383, 16384,
                  rng.randrange(600)] if n <= 1 else
                 [0, 1, 3, 127, 128, 256, 1000, rng.randrange(600)])
        klen = sizes[(i + j) % len(sizes)]
        keys.append(bytes(rng.randrange(256) for _ in range(klen)))
    return cf_ids, keys


def _fmt_lists(cf_ids, keys):
    _exact_list(cf_ids, "cf_ids") if type(cf_ids) is list else _exact_tuple(cf_ids, "cf_ids")
    for _v in cf_ids:
        _exact_int(_v, "cf_ids entry", 1 << 512, -(1 << 512))
    _exact_list(keys, "keys") if type(keys) is list else _exact_tuple(keys, "keys")
    for _v in keys:
        _exact_bytes(_v, "keys entry")
    # "-" marks an empty list: a one-element list holding an empty
    # key serializes as "" (one empty element), which must stay
    # distinct from the empty list.
    return (",".join(str(c) for c in cf_ids) if cf_ids else "-",
            ",".join(k.hex() for k in keys) if keys else "-")


def _gen_multiget(rng):
    _exact_obj(rng, "rng")
    rows = []
    # 200 rows: MultiGet flag set (0x10) -> SKIP at once, clock
    # untouched.
    for i in range(200):
        clock = [0, 1, 1 << 63, (1 << 64) - 1,
                 rng.randrange(1 << 64)][i % 5]
        flags = [0x10, 0x11, 0x1F, 0x18][i % 4]
        cf_ids, keys = _cf_ids_keys(i, rng)
        cf_s, k_s = _fmt_lists(cf_ids, keys)
        tr = Tracer(FakeClock(clock), skip_flags=flags,
                    writer=FakeWriter())
        status = tr.multiget(cf_ids, keys)
        assert status.ok() and not tr.writer.written
        rows.append(("multiget",
                     f"{clock}|{flags}|0|{1 << 26}|0|0|{cf_s}|{k_s}",
                     f"SKIP|{tr.clock.calls}"))
    # 200 rows: file-size gate (fsize above max) -> SKIP at once.
    for i in range(200):
        clock = [0, 1, 1 << 63, (1 << 64) - 1,
                 rng.randrange(1 << 64)][i % 5]
        max_size = 1 << 26
        fsize = [max_size + 1, max_size + 1000, (1 << 64) - 1][i % 3]
        cf_ids, keys = _cf_ids_keys(i, rng)
        cf_s, k_s = _fmt_lists(cf_ids, keys)
        tr = Tracer(FakeClock(clock), max_trace_file_size=max_size,
                    writer=FakeWriter(file_size=fsize))
        status = tr.multiget(cf_ids, keys)
        assert status.ok() and not tr.writer.written
        rows.append(("multiget",
                     f"{clock}|0|0|{max_size}|{fsize}|0|{cf_s}|{k_s}",
                     f"SKIP|{tr.clock.calls}"))
    # 200 rows: sampling sequences (6 consecutive multigets, one tracer).
    for i in range(200):
        period = [0, 1, 2, 3, 5, 10][i % 6]
        counter0 = [0, 1, max(period - 1, 0)][i % 3]
        clock = rng.randrange(1 << 64)
        cf_ids, keys = _cf_ids_keys(i, rng)
        cf_s, k_s = _fmt_lists(cf_ids, keys)
        tr = Tracer(FakeClock(clock), sampling_period=period,
                    writer=FakeWriter())
        tr.counter = counter0
        pattern = []
        for _ in range(6):
            before = len(tr.writer.written)
            tr.multiget(cf_ids, keys)
            pattern.append("R" if len(tr.writer.written) > before else "S")
        rows.append(("multiget",
                     f"{clock}|0|{period}|{1 << 26}|0|{counter0}|"
                     f"{cf_s}|{k_s}|steps=6",
                     f"{','.join(pattern)}|{tr.counter}"))
    # 50 rows: writer-error rows: the writer's Status is returned as-is.
    for i in range(50):
        clock = rng.randrange(1 << 64)
        cf_ids, keys = _cf_ids_keys(i, rng)
        cf_s, k_s = _fmt_lists(cf_ids, keys)
        err = Status(K_CORRUPTION, b"disk full")
        tr = Tracer(FakeClock(clock), writer=FakeWriter(write_status=err))
        status = tr.multiget(cf_ids, keys)
        rows.append(("multiget",
                     f"{clock}|0|0|{1 << 26}|0|0|{cf_s}|{k_s}|err=2",
                     f"STATUS|{status.code}|{status.message.hex()}"))
    # 100 rows: size-mismatch rows: the Corruption status is
    # returned at once, before the gate or the clock.  Half of them
    # also set the MultiGet flag (0x10) or an oversized file, to
    # pin that the mismatch check precedes the gate.
    for i in range(100):
        clock = rng.randrange(1 << 64)
        n_cf = [0, 1, 2, 3][i % 4]
        n_keys = [1, 0, 3, 2][i % 4]
        cf_ids, _ = _cf_ids_keys(i, rng, n=n_cf)
        _, keys = _cf_ids_keys(i + 1, rng, n=n_keys)
        cf_s, k_s = _fmt_lists(cf_ids, keys)
        flags = 0x10 if i % 2 == 0 else 0
        fsize = (1 << 26) + 1 if i % 4 == 1 else 0
        tr = Tracer(FakeClock(clock), skip_flags=flags,
                    writer=FakeWriter(file_size=fsize))
        counter0 = tr.counter
        status = tr.multiget(cf_ids, keys)
        assert status == Status(K_CORRUPTION, SIZE_MISMATCH_MESSAGE)
        assert tr.clock.calls == 0 and not tr.writer.written
        assert tr.counter == counter0
        rows.append(("multiget",
                     f"{clock}|{flags}|0|{1 << 26}|{fsize}|0|{cf_s}|{k_s}"
                     f"|mismatch",
                     f"STATUS|{status.code}|{status.message.hex()}"))
    # 450 rows: full records over boundary clocks, CF ids and key
    # sizes.
    for i in range(450):
        clock = [0, 1, 123456789, 1 << 63, (1 << 64) - 1,
                 rng.randrange(1 << 64)][i % 6]
        if i == 0:
            # The empty multiget: no CFs, no keys (sizes match).
            cf_ids, keys = [], []
        elif i % 10 == 0:
            # A realistic multiget: CFs 0 and 1, keys "key1"/"key2".
            cf_ids, keys = [0, 1], [b"key1", b"key2"]
        else:
            cf_ids, keys = _cf_ids_keys(i, rng)
        cf_s, k_s = _fmt_lists(cf_ids, keys)
        tr = Tracer(FakeClock(clock), writer=FakeWriter())
        status = tr.multiget(cf_ids, keys)
        assert status.ok() and len(tr.writer.written) == 1
        rows.append(("multiget",
                     f"{clock}|0|0|{1 << 26}|0|0|{cf_s}|{k_s}",
                     tr.writer.written[0].hex()))
    return rows


def _gen_multiget_payload(rng):
    _exact_obj(rng, "rng")
    rows = []
    for i in range(600):
        if i == 0:
            cf_ids, keys = [], []
        elif i % 10 == 0:
            cf_ids, keys = [0, 1], [b"key1", b"key2"]
        else:
            cf_ids, keys = _cf_ids_keys(i, rng)
        cf_s, k_s = _fmt_lists(cf_ids, keys)
        rows.append(("multiget_payload", f"{cf_s}|{k_s}",
                     build_multiget_payload(cf_ids, keys).hex()))
    return rows


def _gen_encode_varint32(rng):
    _exact_obj(rng, "rng")
    rows = []
    bounds = [0, 1, 127, 128, 16383, 16384, 2097151, 2097152,
              268435455, 268435456, 0xFFFFFFFF]
    for i in range(600):
        if i < len(bounds) * 10:
            value = bounds[i % len(bounds)]
        else:
            value = rng.randrange(1 << 32)
        rows.append(("encode_varint32", str(value),
                     encode_varint32(value).hex()))
    return rows


def generate_cases():
    rng = random.Random(115)
    rows = []
    rows += _gen_multiget(rng)
    rows += _gen_multiget_payload(rng)
    rows += _gen_encode_varint32(rng)
    assert len(rows) == 2400, len(rows)
    return rows


def write_cases(path):
    _exact_path_or_text(path, "path")
    rows = generate_cases()
    with open(path, "w") as fh:
        fh.write("kind\tinput\twant\n")
        for kind, inp, want in rows:
            fh.write(f"{kind}\t{inp}\t{want}\n")
    return len(rows)


def demo():
    clock = FakeClock(1700000000000000)
    writer = FakeWriter()
    tracer = Tracer(clock, writer=writer)
    print("multiget([0, 1], ['key1', 'key2']) ->",
          tracer.multiget([0, 1], [b"key1", b"key2"]))
    print("record:", writer.written[0].hex())
    print("payload:",
          build_multiget_payload([0, 1], [b"key1", b"key2"]).hex())
    print("multiget([0, 1], ['only']) ->",
          tracer.multiget([0, 1], [b"only"]))
    skipped = Tracer(FakeClock(1), skip_flags=0x10,
                     writer=FakeWriter())
    print("multiget(flagged) ->",
          skipped.multiget([0], [b"key"]),
          "clock calls:", skipped.clock.calls)


def main(argv=None):
    _exact_argv(argv)
    _exact_tables()
    ap = argparse.ArgumentParser()
    ap.add_argument("--write-cases", metavar="PATH")
    ap.add_argument("--demo", action="store_true")
    args = ap.parse_args(argv)
    if args.write_cases:
        n = write_cases(args.write_cases)
        print(f"wrote {n} cases to {args.write_cases}")
        return 0
    if args.demo:
        demo()
        return 0
    ap.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
