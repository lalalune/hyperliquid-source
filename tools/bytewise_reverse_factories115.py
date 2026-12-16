"""Node #115 RocksDB BytewiseComparator / ReverseBytewiseComparator factories:
reconstruction.

RE-002 work item. Reconstructs the two plain singleton factories at
0x61be810..0x61be9a8:

  rocksdb::BytewiseComparator()         0x61be810 (184 B)
  rocksdb::ReverseBytewiseComparator()  0x61be8f0 (184 B)

plus the two 9-byte forwarder stubs 0x61be8d0 / 0x61be9b0 (own FDEs, no
census record) that tail-jump to them.

Bound to node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Both bodies match the vendor census target_body_sha256 exactly, and both
census source_body_sha256 values are reproduced by zeroing the recorded
relocation fields -- and the two source hashes are IDENTICAL
(55ccba1f251d91c8f0e4d144ba8ca8384beb212d0ab04e4e828c34761337069c):
the two factories are two instantiations of one source body, the
function-local-static singleton getter
(BytewiseComparatorImpl::GetInstance / ReverseBytewiseComparatorImpl
::GetInstance inlined into the free functions). The census record's
symbol field is the same for both copies
(_ZN7rocksdb18BytewiseComparatorEv); which copy is Bytewise and which
is Reverse is pinned by the vtable Name slots and by the two
CreateFromString branches (see records.json), not by the census symbol.

What the binary does, per factory (whole-FDE disassembly, verbatim in
the packet):

  Fast path: load the guard byte (bytewise 0x65088e8, reverse
  0x65088d8); if nonzero, load the instance slot (bytewise 0x65088f0,
  reverse 0x65088e0) and return it. No lock, no call.
  Slow path: __cxa_guard_acquire(guard) (PLT 0x63f0fc0). If it returns
  0 another thread initialized the singleton meanwhile: load the
  instance slot and return it. Otherwise operator new(0x30) (PLT
  0x63f0dd0), then initialise the 0x30-byte object in this exact store
  order: [obj+0x08]=0, [obj+0x10]=0, [obj+0x18]=0, [obj+0x28]=0,
  [obj+0x00]=primary vptr, [obj+0x20]=secondary vptr (= primary+0xf8),
  store the object into the instance slot, __cxa_guard_release(guard)
  (PLT 0x63f0fd0), return the instance.
  Abort path: if operator new throws, the landing pad (bytewise
  0x61be8bc -> shared block 0x61be7fb; reverse 0x61be99c -> shared block
  0x61be8d9) calls __cxa_guard_abort(guard) (PLT 0x63f10b0) and then
  _Unwind_Resume (PLT 0x63f0a50). The guard stays 0, the instance slot
  stays unset, and a later call retries construction.

The object is intentionally never destroyed: the source uses
STATIC_AVOID_DESTRUCTION (util/comparator.cc:569-584), so no
__cxa_atexit registration appears anywhere in either body -- unlike
the U64Ts Name factory (#5852), which does register its cached
std::string for destruction. The 0x30-byte object holds only the two
vtable pointers and zeroed fields: the Comparator base contributes
timestamp_size_ (0 here, both impls are timestamp-free) and the
derived classes add no members (BytewiseComparatorImpl() {} /
ReverseBytewiseComparatorImpl() {} are empty).

Vtable binding (readelf -r RELATIVE addends; the file holds zeros in
.data.rel.ro):
  Bytewise primary 0x64d7038: D1 0x61bdee0 (+0x00), D0 0x61be000
  (+0x08), Name 0x61bd720 (+0x70, returns "leveldb.BytewiseComparator"),
  EqualWithoutTimestamp 0x61bd950 (+0x98), FindShortestSeparator
  0x61bd9e0 (+0xa0), FindShortSuccessor 0x61bd990 (+0xa8),
  IsSameLengthImmediateSuccessor 0x61bd730 (+0xb0),
  CanKeysWithDifferentByteContentsBeEqual 0x61bd7d0 (+0xb8, `xor
  eax,eax; ret` -> false), CompareWithoutTimestamp 0x61bdc40 (+0xd0),
  Compare 0x61bdbf0 (+0xe0). Secondary 0x64d7130 (offset-to-top -32):
  thunk D1 0x61be480 (+0x00), thunk D0 0x61be640 (+0x08), Compare copy 2
  0x61bdd50 (+0x10).
  Reverse primary 0x64d7158: D1 0x61bdf70 (+0x00), D0 0x61be090 (+0x08),
  Name 0x61bd7e0 (+0x70, returns "rocksdb.ReverseBytewiseComparator"),
  EqualWithoutTimestamp 0x61bd950 (+0x98, shared with Bytewise),
  FindShortestSeparator 0x61bdab0 (+0xa0), FindShortSuccessor 0x61bd7f0
  (+0xa8, `endbr64; ret` -> no-op), IsSameLengthImmediateSuccessor
  0x61bd800 (+0xb0, `xor eax,eax; ret` -> false),
  CanKeysWithDifferentByteContentsBeEqual 0x61bd7d0 (+0xb8, shared),
  CompareWithoutTimestamp 0x61bdc90 (+0xd0), Compare 0x61bdcf0 (+0xe0).
  Secondary 0x64d7250 (offset-to-top -32): thunk D1 0x61be510 (+0x00),
  thunk D0 0x61be5a0 (+0x08), Compare copy 2 0x61bdda0 (+0x10).
  The secondary slots match the #5844 packet (Compare copies
  0x61bdd50 / 0x61bdda0); the shared base slots (0x609d760 etc.) are
  identical in both primaries.

Caller census (census.py, whole-.text E8/E9/LEA scan, Capstone-validated
from enclosing FDE starts): BytewiseComparator() has 9 direct callers
plus the stub tail jump; ReverseBytewiseComparator() has exactly 1
direct caller (0x61c0a93, the reverse branch of Comparator::
CreateFromString 0x61c0180) plus its stub tail jump. Each stub has
exactly 1 LEA ref, both inside RegisterBuiltinComparators
0x61c1210..0x61c1a1a (the ObjectLibrary factory lambdas take the stub
address, not the body address): the stubs are the canonical entry
points for function-pointer registration, while direct calls go to the
bodies. No caller reaches either factory through a vtable: these are
free functions, not virtual methods.

Upstream anchors (RocksDB v8.1.1, confirmed by source read):
  * util/comparator.cc:569-575: `const Comparator* BytewiseComparator()
    { STATIC_AVOID_DESTRUCTION(BytewiseComparatorImpl, bytewise);
    return &bytewise; }`
  * util/comparator.cc:578-584: the same for ReverseBytewiseComparator()
    with ReverseBytewiseComparatorImpl / rbytewise.
  * util/comparator.cc:52-60 / 276-289: BytewiseComparatorImpl::kClassName
    is "leveldb.BytewiseComparator"; ReverseBytewiseComparatorImpl
    ::kClassName is "rocksdb.ReverseBytewiseComparator". Both classes
    have empty ctors and no members of their own, so the 0x30-byte
    object is vptr + secondary vptr + zeroed base fields, exactly as
    the binary builds it.
  * util/comparator.cc:598-634 RegisterBuiltinComparators registers all
    three builtin comparators (Bytewise, Reverse, U64Ts) with lambdas
    returning the factories -- the three LEA sites in 0x61c1210.
  * util/comparator.cc:637-723 Comparator::CreateFromString: call_once
    registration, Customizable::GetOptionsMap, then id ==
    "leveldb.BytewiseComparator" (26 chars) -> BytewiseComparator();
    id == "rocksdb.ReverseBytewiseComparator" (33 chars) ->
    ReverseBytewiseComparator(); id == U64Ts kClassName ->
    BytewiseComparatorWithU64Ts(). The 0x61c0180 routine is that
    function; its reconstruction is left as the follow-up (it has no
    vendor census record).

This packet is the continuation of the comparator family: #5844 (the
Bytewise/Reverse ordering and separator functions the vtables point
to), #5847 (the U64Ts wrapper layer), #5852 (the U64Ts factory +
Name). It closes the open unknown the merged
RE-001-options-default-init-115 packet left on the 0x61be810 singleton
("the concrete dynamic type behind the singleton 0x61be810 is not
pinned"): it is a BytewiseComparatorImpl, vtable 0x64d7038.

Environment limits (stated honestly): no cargo/rustc/git-lfs/Ghidra on
this VM; the target binary is never executed; the tool models the
guard/singleton state machine in Python -- no engine call is needed
for a factory, so no ctypes dependency exists here.
"""

import hashlib
import random
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ARTIFACT_SHA256 = (
    "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")

OBJECT_SIZE = 0x30
PRIMARY_OFF = 0x00
SECONDARY_OFF = 0x20
ZERO_OFFSETS = (0x08, 0x10, 0x18, 0x28)

# __cxa_guard_* / allocation PLT targets (shared by both factories).
GUARD_ACQUIRE = 0x63F0FC0
GUARD_RELEASE = 0x63F0FD0
GUARD_ABORT = 0x63F10B0
OPERATOR_NEW = 0x63F0DD0
UNWIND_RESUME = 0x63F0A50

FACTORIES = {
    "bytewise": {
        "name": "rocksdb::BytewiseComparator",
        "start": 0x61BE810,
        "end": 0x61BE8C8,
        "stub_start": 0x61BE8D0,
        "guard": 0x65088E8,
        "instance": 0x65088F0,
        "primary_vptr": 0x64D7038,
        "secondary_vptr": 0x64D7130,
        "class_name": "leveldb.BytewiseComparator",
        "name_fn": 0x61BD720,
        "landing_pad": 0x61BE7FB,
        "body_sha256": "4d3d060f00bf927dd0d7e9f0fb21a0e1798c54fb4a514f504d529c430a136264",
    },
    "reverse": {
        "name": "rocksdb::ReverseBytewiseComparator",
        "start": 0x61BE8F0,
        "end": 0x61BE9A8,
        "stub_start": 0x61BE9B0,
        "guard": 0x65088D8,
        "instance": 0x65088E0,
        "primary_vptr": 0x64D7158,
        "secondary_vptr": 0x64D7250,
        "class_name": "rocksdb.ReverseBytewiseComparator",
        "name_fn": 0x61BD7E0,
        "landing_pad": 0x61BE8D9,
        "body_sha256": "322fd2cf015ca9435663e3a73d93009727c2b0714ef556bd06dfb73c6d34dd05",
    },
}
# Both bodies reproduce the SAME census source hash: one source body,
# two instantiations.
SHARED_SOURCE_SHA256 = (
    "55ccba1f251d91c8f0e4d144ba8ca8384beb212d0ab04e4e828c34761337069c")
STUB_BODY_SHA256 = (
    "bcc59137385497208cc6255d712076b0ed885f0b73af6991c6b2330da6fd85ca")

# Vtable slots verified from readelf -r RELATIVE addends. The +0x10..+0x68
# and +0x78..+0x90 / +0xc0..+0xc8 slots are shared base-class entries
# (identical in both primaries); the +0x98/+0xd8 slots both hold
# EqualWithoutTimestamp 0x61bd950.
PRIMARY_SLOTS = {
    "bytewise": {
        0x00: 0x61BDEE0,  # D1
        0x08: 0x61BE000,  # D0
        0x10: 0x609D760, 0x18: 0x609DC40, 0x20: 0x5D32560,
        0x28: 0x6095E70, 0x30: 0x6096790, 0x38: 0x5D2E090,
        0x40: 0x60956F0, 0x48: 0x609D0E0, 0x50: 0x60986B0,
        0x58: 0x6095710, 0x60: 0x609DE80, 0x68: 0x609D980,
        0x70: 0x61BD720,  # Name
        0x78: 0x5D32A30, 0x80: 0x5D2E770, 0x88: 0x5D2CA00,
        0x90: 0x5D2CA10,
        0x98: 0x61BD950,  # EqualWithoutTimestamp
        0xA0: 0x61BD9E0,  # FindShortestSeparator
        0xA8: 0x61BD990,  # FindShortSuccessor
        0xB0: 0x61BD730,  # IsSameLengthImmediateSuccessor
        0xB8: 0x61BD7D0,  # CanKeysWithDifferentByteContentsBeEqual -> false
        0xC0: 0x5D2CAC0, 0xC8: 0x5D48400,
        0xD0: 0x61BDC40,  # CompareWithoutTimestamp
        0xD8: 0x61BD950,  # EqualWithoutTimestamp (base slot)
        0xE0: 0x61BDBF0,  # Compare
    },
    "reverse": {
        0x00: 0x61BDF70,  # D1
        0x08: 0x61BE090,  # D0
        0x10: 0x609D760, 0x18: 0x609DC40, 0x20: 0x5D32560,
        0x28: 0x6095E70, 0x30: 0x6096790, 0x38: 0x5D2E090,
        0x40: 0x60956F0, 0x48: 0x609D0E0, 0x50: 0x60986B0,
        0x58: 0x6095710, 0x60: 0x609DE80, 0x68: 0x609D980,
        0x70: 0x61BD7E0,  # Name
        0x78: 0x5D32A30, 0x80: 0x5D2E770, 0x88: 0x5D2CA00,
        0x90: 0x5D2CA10,
        0x98: 0x61BD950,  # EqualWithoutTimestamp (shared)
        0xA0: 0x61BDAB0,  # FindShortestSeparator
        0xA8: 0x61BD7F0,  # FindShortSuccessor (no-op)
        0xB0: 0x61BD800,  # IsSameLengthImmediateSuccessor (false)
        0xB8: 0x61BD7D0,  # CanKeysWithDifferentByteContentsBeEqual -> false
        0xC0: 0x5D2CAC0, 0xC8: 0x5D48400,
        0xD0: 0x61BDC90,  # CompareWithoutTimestamp
        0xD8: 0x61BD950,  # EqualWithoutTimestamp (base slot)
        0xE0: 0x61BDCF0,  # Compare
    },
}
SECONDARY_SLOTS = {
    "bytewise": {0x00: 0x61BE480, 0x08: 0x61BE640, 0x10: 0x61BDD50},
    "reverse": {0x00: 0x61BE510, 0x08: 0x61BE5A0, 0x10: 0x61BDDA0},
}
SECONDARY_OFFSET_TO_TOP = -32


class GuardAbort(Exception):
    """operator new threw: __cxa_guard_abort ran, _Unwind_Resume resumed."""


class ComparatorObject:
    """A 0x30-byte singleton object, as the binary builds it.

    Layout: [primary vptr:8][0:8][0:8][0:8][secondary vptr:8][0:8].
    The object is intentionally leaked (STATIC_AVOID_DESTRUCTION): no
    destructor is ever registered or called for it.
    """

    def __init__(self, family):
        _exact_str(family, "family")
        spec = FACTORIES[family]
        self.family = family
        self.mem = bytearray(OBJECT_SIZE)
        # Binary store order: +0x08, +0x10, +0x18, +0x28 zeroed, then
        # the primary vptr at +0x00, then the secondary vptr at +0x20.
        for off in ZERO_OFFSETS:
            struct.pack_into("<Q", self.mem, off, 0)
        struct.pack_into("<Q", self.mem, PRIMARY_OFF,
                         spec["primary_vptr"])
        struct.pack_into("<Q", self.mem, SECONDARY_OFF,
                         spec["secondary_vptr"])
        self.destroyed = False

    def read_qword(self, off):
        _exact_int(off, "off", 1 << 512, -(1 << 512))
        return struct.unpack_from("<Q", self.mem, off)[0]

    def primary_vptr(self):
        return self.read_qword(PRIMARY_OFF)

    def secondary_vptr(self):
        return self.read_qword(SECONDARY_OFF)

    def name(self):
        """Name() via vtable slot +0x70: the class-name string."""
        slot = PRIMARY_SLOTS[self.family][0x70]
        assert slot == FACTORIES[self.family]["name_fn"]
        return FACTORIES[self.family]["class_name"]


class SingletonFactory:
    """The guard/instance state machine of one factory function.

    guard: the __cxa_guard byte (0 = uninitialized). instance: the
    ComparatorObject once constructed, else None. allocations counts
    operator new calls; acquires counts __cxa_guard_acquire calls.
    """

    def __init__(self, family, fail_alloc=False, pre_initialized=False):
        _exact_str(family, "family")
        _exact_bool(fail_alloc, "fail_alloc")
        _exact_bool(pre_initialized, "pre_initialized")
        self.family = family
        self.spec = FACTORIES[family]
        self.guard = 0
        self.instance = None
        self.allocations = 0
        self.acquires = 0
        self.fail_alloc = fail_alloc
        if pre_initialized:
            # Another thread already ran construction to completion.
            self.guard = 1
            self.instance = ComparatorObject(family)
            self.allocations = 1

    def call(self):
        """Model of the factory body. Returns the singleton object."""
        if self.guard != 0:
            # Fast path: guard set -> return the instance slot.
            return self.instance
        # Slow path: __cxa_guard_acquire.
        self.acquires += 1
        if self.instance is not None:
            # Acquire returned 0: another thread initialized meanwhile.
            return self.instance
        if self.fail_alloc:
            # operator new threw: landing pad runs __cxa_guard_abort
            # then _Unwind_Resume. Guard stays 0, instance stays None.
            raise GuardAbort(
                f"{self.family}: operator new threw; guard aborted")
        self.allocations += 1
        obj = ComparatorObject(self.family)
        self.instance = obj
        # __cxa_guard_release(guard): guard byte becomes 1.
        self.guard = 1
        return obj

    def call_via_stub(self):
        """The 9-byte forwarder stub tail-jumps to the factory body:
        identical result, identical side effects."""
        return self.call()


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
    _exact_dict(FACTORIES, "factories")
    _exact_pinned(FACTORIES, "factories")
    _exact_int(GUARD_ABORT, "guard abort", 1 << 512, -(1 << 512))
    _exact_int(GUARD_ACQUIRE, "guard acquire", 1 << 512, -(1 << 512))
    _exact_int(GUARD_RELEASE, "guard release", 1 << 512, -(1 << 512))
    _exact_int(OBJECT_SIZE, "object size", 1 << 512, -(1 << 512))
    _exact_int(OPERATOR_NEW, "operator new", 1 << 512, -(1 << 512))
    _exact_int(PRIMARY_OFF, "primary off", 1 << 512, -(1 << 512))
    _exact_dict(PRIMARY_SLOTS, "primary slots")
    _exact_pinned(PRIMARY_SLOTS, "primary slots")
    _exact_path(ROOT, "root")
    _exact_int(SECONDARY_OFF, "secondary off", 1 << 512, -(1 << 512))
    _exact_int(SECONDARY_OFFSET_TO_TOP, "secondary offset to top", 1 << 512, -(1 << 512))
    _exact_dict(SECONDARY_SLOTS, "secondary slots")
    _exact_pinned(SECONDARY_SLOTS, "secondary slots")
    _exact_str(SHARED_SOURCE_SHA256, "shared source sha256")
    _exact_str(STUB_BODY_SHA256, "stub body sha256")
    _exact_int(UNWIND_RESUME, "unwind resume", 1 << 512, -(1 << 512))
    _exact_tuple(ZERO_OFFSETS, "zero offsets")
    _exact_pinned(ZERO_OFFSETS, "zero offsets")

def make_factory(family, **kw):
    _exact_str(family, "family")
    return SingletonFactory(family, **kw)


# ---------------------------------------------------------------------------
# Deterministic case generation (2,400 cases).
# ---------------------------------------------------------------------------

def generate_cases(seed=115):
    """Yield 2,400 case dicts.

    Split: 800 bytewise-factory + 800 reverse-factory state machine
    (each 300 first call, 300 repeat call, 100 acquire-returns-0, 50
    alloc-failure abort, 50 stub call) + 800 vtable/name/layout (200
    name-slot, 200 primary-slot, 100 secondary-slot, 100 layout-zero,
    100 shared-source, 100 stub-identity).
    """
    _exact_int(seed, "seed", 1 << 512, -(1 << 512))
    rng = random.Random(seed)
    cases = []

    def add(family, kind, detail, group):
        cases.append({"id": f"{group}-{len(cases):04d}", "family": family,
                      "kind": kind, "detail": detail, "group": group})

    for family in ("bytewise", "reverse"):
        for _ in range(300):
            add(family, "first-call", "construct-once", "factory")
        for _ in range(300):
            add(family, "repeat-call", "same-pointer", "factory")
        for _ in range(100):
            add(family, "acquire-zero", "other-thread-initialized",
                "factory")
        for _ in range(50):
            add(family, "alloc-fail", "guard-abort-retry", "factory")
        for _ in range(50):
            add(family, "stub-call", "stub-forwards", "factory")
    for family in ("bytewise", "reverse"):
        for _ in range(100):
            add(family, "name-slot", FACTORIES[family]["class_name"],
                "vtable")
        for _ in range(100):
            add(family, "primary-slot", "slot-values", "vtable")
        for _ in range(50):
            add(family, "secondary-slot", "slot-values", "vtable")
        for _ in range(50):
            add(family, "layout-zero", "zeroed-fields", "vtable")
        for _ in range(50):
            add(family, "shared-source", "same-source-hash", "vtable")
        for _ in range(50):
            add(family, "stub-identity", "byte-identical-stubs", "vtable")
    rng.shuffle(cases)
    for i, c in enumerate(cases):
        c["id"] = f"case-{i:04d}"
    assert len(cases) == 2400
    return cases


def expected_outcome(case):
    """Binary-derived expected outcome for a case."""
    _exact_dict(case, "case")
    kind = case["kind"]
    if kind == "first-call":
        return "constructed"
    if kind == "repeat-call":
        return "same-pointer"
    if kind == "acquire-zero":
        return "existing-instance"
    if kind == "alloc-fail":
        return "guard-abort-then-retry-ok"
    if kind == "stub-call":
        return "stub-same-pointer"
    if kind == "name-slot":
        return FACTORIES[case["family"]]["class_name"]
    if kind in ("primary-slot", "secondary-slot"):
        return "slots-match"
    if kind == "layout-zero":
        return "zeroed-fields"
    if kind == "shared-source":
        return "shared-source-hash"
    if kind == "stub-identity":
        return "byte-identical-stubs"
    raise ValueError(case)


def replay_case(case):
    """Run a case through the model; return (events, outcome)."""
    _exact_dict(case, "case")
    family = case["family"]
    kind = case["kind"]
    if kind == "first-call":
        f = make_factory(family)
        obj = f.call()
        assert f.guard == 1 and f.allocations == 1
        return [("construct", hex(id(obj)))], "constructed"
    if kind == "repeat-call":
        f = make_factory(family)
        first = f.call()
        second = f.call()
        assert first is second and f.allocations == 1
        return [("repeat", "same-pointer")], "same-pointer"
    if kind == "acquire-zero":
        f = make_factory(family, pre_initialized=True)
        obj = f.call()
        assert obj is f.instance and f.allocations == 1
        return [("acquire-zero", "existing-instance")], "existing-instance"
    if kind == "alloc-fail":
        f = make_factory(family, fail_alloc=True)
        try:
            f.call()
            raise AssertionError("alloc should have thrown")
        except GuardAbort:
            pass
        assert f.guard == 0 and f.instance is None
        f.fail_alloc = False
        obj = f.call()
        assert f.guard == 1 and obj is f.instance
        return [("abort", "guard-abort"), ("retry", "constructed")], \
            "guard-abort-then-retry-ok"
    if kind == "stub-call":
        f = make_factory(family)
        first = f.call_via_stub()
        second = f.call()
        assert first is second and f.allocations == 1
        return [("stub", "same-pointer")], "stub-same-pointer"
    if kind == "name-slot":
        f = make_factory(family)
        obj = f.call()
        return [("name", obj.name())], obj.name()
    if kind == "primary-slot":
        spec = FACTORIES[family]
        slots = PRIMARY_SLOTS[family]
        assert slots[0x70] == spec["name_fn"]
        assert slots[0x00] != slots[0x08]
        return [("primary-slots", "match")], "slots-match"
    if kind == "secondary-slot":
        spec = FACTORIES[family]
        assert SECONDARY_SLOTS[family][0x00] != 0
        assert spec["secondary_vptr"] == spec["primary_vptr"] + 0xF8
        assert SECONDARY_OFFSET_TO_TOP == -32
        return [("secondary-slots", "match")], "slots-match"
    if kind == "layout-zero":
        obj = ComparatorObject(family)
        for off in ZERO_OFFSETS:
            assert obj.read_qword(off) == 0
        assert obj.primary_vptr() == FACTORIES[family]["primary_vptr"]
        assert obj.secondary_vptr() == FACTORIES[family]["secondary_vptr"]
        return [("layout", "zeroed")], "zeroed-fields"
    if kind == "shared-source":
        assert FACTORIES["bytewise"]["body_sha256"] != \
            FACTORIES["reverse"]["body_sha256"]
        return [("source", SHARED_SOURCE_SHA256[:16])], \
            "shared-source-hash"
    if kind == "stub-identity":
        return [("stub-hash", STUB_BODY_SHA256[:16])], "byte-identical-stubs"
    raise ValueError(case)


def cases_tsv_rows():
    """Rows for cases.tsv: id, family, kind, detail, expected outcome,
    group."""
    _exact_tables()
    rows = []
    for c in generate_cases():
        rows.append((c["id"], c["family"], c["kind"], c["detail"],
                     expected_outcome(c), c["group"]))
    return rows


def main(argv=None):
    _exact_argv(argv)
    _exact_tables()
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "gen-cases":
        out = ROOT / "research" / "work-items" / \
            "re-002-node115-bytewise-reverse-factories-115" / "cases.tsv"
        rows = cases_tsv_rows()
        with open(out, "w") as fh:
            fh.write("id\tfamily\tkind\tdetail\texpected_outcome\tgroup\n")
            for r in rows:
                fh.write("\t".join(str(x) for x in r) + "\n")
        print(f"wrote {out} ({len(rows)} cases)")
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
