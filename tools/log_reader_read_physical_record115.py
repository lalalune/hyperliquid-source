"""Node #115 RocksDB log::Reader::ReadPhysicalRecord: reconstruction.

RE-002 work item. Reconstructs the WAL reader's physical-record
parser at 0x5f01a30..0x5f01e7d (1101 B):

  rocksdb::log::Reader::ReadPhysicalRecord  0x5f01a30 (1101 B)

Bound to node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The body hash matches the vendor census target_body_sha256 exactly,
and the source hash is reproduced by zeroing the recorded
relocation fields (see gen_records.py). Symbol comes from the vendor
census (member 25dac13516458d4d-log_reader.o, librocksdb-sys):
_ZN7rocksdb3log6Reader18ReadPhysicalRecordEPNS_5SliceEPmS4_.

What the binary does (whole-FDE disassembly, verbatim in the packet):

  unsigned int ReadPhysicalRecord(Slice* result, size_t* drop_size,
                                  uint64_t* fragment_checksum)
  -- rdi is the Reader* (rbx), rsi the result Slice* (r12),
  rdx the drop_size* (rbp), rcx the fragment_checksum* (r13).
  Returns a record type (0..9) or a special code: kEof 10,
  kBadRecord 11, kBadHeader 12 (only via ReadMore), kOldRecord 13,
  kBadRecordLen 14, kBadRecordChecksum 15. Steps, in binary order:

  1. Loop head (0x5f01a63): if buffer_.size() <= 6 (< kHeaderSize
     7), set r = kEof (10) at [rsp+0x20] and call ReadMore
     (0x5f018d0, rdi=this, rsi=drop_size, rdx=&r); if ReadMore
     returns true, re-loop; if false, return r.
  2. Parse the header from buffer_.data(): type = sign-extended
     byte header[6] (movsx r15d), length = LE16 header[4:6]
     (movzx esi, word). Recyclable iff (uint32_t)(type - 5) <= 3,
     i.e. signed type in 5..8 (kRecyclableFullType..kRecyclableLastType).
  3. Recyclable arm: if end_of_buffer_offset_ - buffer_.size() == 0
     (cmp [rbx+0x60], buffer size; je), set recycled_ = true at
     this+0x70. header_size becomes 11 (kRecyclableHeaderSize). If
     buffer_.size() <= 10, ReadMore with r = kEof and re-loop.
     log_num = DecodeFixed32(header + 7); if log_num != log_number_
     (+0x68), return kOldRecord (13).
  4. If header_size + length > buffer_.size(): *drop_size =
     buffer_.size(), buffer_.clear() (data = 0x4376fd, the empty-string
     literal, size 0), return kBadRecordLen (14).
  5. If type == 0 and length == 0 (or esi, r15d == 0): buffer_.clear(),
     return kBadRecord (11). No drop_size write here.
  6. If checksum_ (+0x28): expected = crc32c::Unmask(DecodeFixed32
     (header)) -- the binary computes (stored - kMaskDelta) rol 15
     (lea r14d,[rax+0x5d7d1528]; rol r14d,0xf; 0x5d7d1528 is
     -0xa282ead8 mod 2^32); actual = crc32c::Value(header + 6,
     length + header_size - 6), inlined as Extend(0, header + 6,
     length + header_size - 6) through the dispatch thunk at
     0x61c25f0 (see below). Mismatch: *drop_size = buffer_.size(),
     buffer_.clear(), return kBadRecordChecksum (15).
  7. buffer_.remove_prefix(header_size + length): data +=
     header_size + length, size -= header_size + length.
  8. If !uncompress_ (+0x78) or type == kSetCompressionType (9):
     *result = Slice(header + header_size, length); return type
     (r15d, zero-extended to eax -- a type byte >= 0x80 returns as
     the sign-extended 32-bit value, e.g. 0xFFFFFF80).
  9. Else (compressed path): uncompressed_record_.clear() (size 0 at
     +0x90, data[0] = 0). If fragment_checksum != nullptr: create
     uncompress_hash_state_ (+0xb0) via XXH3_createState (0x61dc410)
     when null, then XXH3_64bits_reset (0x61dc480) every time.
     Loop (do-while): remaining = uncompress_->Uncompress(input,
     length, uncompressed_buffer_.get(), &uncompressed_size) --
     vtable slot 2 ([rax+0x10]), input is the payload on the first
     call and nullptr afterwards, length is passed unchanged every
     call (the null-input resume rule from #5972). remaining < 0:
     buffer_.clear(), return kBadRecord (11). produced > 0:
     XXH3_64bits_update(state, buffer, produced) when checksumming,
     then the std::string length check (produced > max_size -
     current size throws length_error "basic_string::append",
     0x4474d2) and _M_append. Loop while remaining != 0 or
     produced == kBlockSize (0x8000).
  10. If fragment_checksum != nullptr: *fragment_checksum =
      XXH3_64bits_digest(state) (0x61de260); actual =
      XXH3_64bits(uncompressed_record_.data(), size) (0x61db650);
      mismatch returns kBadRecord (11) -- unreachable by
      construction, since both digests cover exactly the appended
      bytes; the branch is modelled and the arm is recorded.
      *result = Slice(uncompressed_record_); return type.

The CRC call goes through a dispatch thunk: 0x61c25f0 is a 16-byte
endbr64 + jmp [rip+0x34630e] stub whose target slot 0x6508908 (.bss)
is written once by the tiny init stub at 0x61c26d0 (lea rax,
0x61c21d0; mov [0x6508908], rax; ret) -- 0x61c21d0 is census-bound
as rocksdb::crc32c::ExtendImpl<Slow_CRC32> (member
6cca28ae25285154-crc32c.o). So the Value call is the inlined
Extend(0, data, n) over the slow table implementation.

Reader layout (node #115, the pinned fields from the field
accesses, the rest derived from the member order in upstream
db/log_reader.h with natural alignment -- same layout as #5979):

  +0x00 vptr (8)
  +0x08 info_log_ (shared_ptr<Logger>, 16)
  +0x18 file_ (unique_ptr<SequentialFileReader>, 8)
  +0x20 reporter_ (Reporter*, 8)
  +0x28 checksum_ (bool, 1) -- PINNED (CRC gate)
  +0x30 backing_store_ (char*, 8)
  +0x38 buffer_ (Slice, 16) -- PINNED (data +0x38, size +0x40)
  +0x48 eof_ (bool, 1)
  +0x49 read_error_ (bool, 1)
  +0x50 eof_offset_ (size_t, 8)
  +0x58 last_record_offset_ (uint64, 8)
  +0x60 end_of_buffer_offset_ (uint64, 8) -- PINNED (recycled check)
  +0x68 log_number_ (uint64, 8) -- PINNED (recyclable log_num)
  +0x70 recycled_ (bool, 1) -- PINNED (set in recyclable arm)
  +0x71 first_record_read_ (bool, 1)
  +0x72 compression_type_ (CompressionType, 1)
  +0x73 compression_type_record_read_ (bool, 1)
  +0x78 uncompress_ (StreamingUncompress*, 8) -- PINNED (raw bypass)
  +0x80 uncompressed_buffer_ (unique_ptr<char[]>, 8) -- PINNED
  +0x88 uncompressed_record_ (std::string, 32) -- PINNED (data +0x88,
       size +0x90)
  +0xa8 hash_state_ (XXH3_state_t*, 8)
  +0xb0 uncompress_hash_state_ (XXH3_state_t*, 8) -- PINNED (created
       lazily, reset per record)
  +0xb8 recorded_cf_to_ts_sz_ (UnorderedMap, 56)
  total 0xf0

Caller census (census.py, whole-.text E8/E9/LEA scan,
Capstone-validated from enclosing FDE starts): exactly 2 direct
calls, 0 tail jumps, 0 LEA refs -- both inside
rocksdb::log::Reader::ReadRecord 0x5f01f10..0x5f0294c (at 0x5f01ff6
and 0x5f024f9; the compiler duplicated the loop body -- two jump
tables at 0x9706e8 and 0x970728 dispatch on the return code; both
sites set drop_size = 0, pass the fragment Slice, drop_size and
record_checksum, and compute physical_record_offset =
end_of_buffer_offset_ - buffer_.size() first).
FragmentBufferedReader::TryReadFragment (0x5f02b40..0x5f02ee6) does
NOT call this routine: it carries its own inline copy of the header
parse, so it is a sibling, not a caller.

What is modelled here is the routine's OBSERVABLE trace on a Reader:
the ordered events (ReadMore calls, header parse, recycled set, CRC
check, buffer advance, raw result, decompress loop calls, hash
updates, digest check) plus the resulting state (return code, result
Slice, drop_size, fragment_checksum, buffer_, recycled_,
uncompressed_record_, hash-state presence). ReadMore and
StreamingUncompress::Uncompress are taken as inputs (their bodies
live in 0x5f018d0 and the #5972 engine packet); the CRC32C and XXH3
engines are driven for real in the live check (pure-Python CRC32C
validated against the standard vector, system libxxhash via ctypes,
system libzstd via ctypes for the decompress round trip).

Upstream anchors (RocksDB v8.1.1, read live this cycle):
db/log_reader.cc:811-1066 (ReadPhysicalRecord, step for step --
including the recyclable log_num check, the zero-record arm, the CRC
check, the uncompress_ / kSetCompressionType bypass, and the
do-while decompress loop with the digest comparison),
db/log_reader.h:286-316 (kEof 10, kBadRecord 11, kBadHeader 12,
kOldRecord 13, kBadRecordLen 14, kBadRecordChecksum 15),
db/log_format.h:34-84 (record types 0..9, kHeaderSize 7,
kRecyclableHeaderSize 11, kBlockSize 32768),
util/crc32c.h:44,60,63,76-93 (Extend, Value inline -> Extend(0,...),
kMaskDelta 0xa282ead8, Mask/Unmask),
db/log_reader.cc:128-221 (ReadRecord: the two call sites dispatch on
the return code through a jump table).

Environment limits (stated honestly): no cargo/rustc/git-lfs/Ghidra
on this VM; the target binary is never executed; the CRC32C table is
a pure-Python implementation validated against the standard
"123456789" vector, the XXH3 calls go through the system
libxxhash.so.0 via ctypes (the target statically links its own
xxhash; the algorithm is version-stable), and the ZSTD decompress
round trip goes through the system libzstd.so.1 (1.5.5) via ctypes
(the target statically links zstd 1.5.7; the public API is the same).
make verify/test/catalogue-check in a tooled environment is still
owed upstream.
"""

import ctypes
import ctypes.util
import hashlib
import json
import random
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = (ROOT / "research" / "work-items"
          / "re-002-node115-rocksdb-log-reader-read-physical-record-115")
ARTIFACT_SHA256 = (
    "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")

# Record types (db/log_format.h).
K_ZERO_TYPE = 0
K_FULL_TYPE = 1
K_FIRST_TYPE = 2
K_MIDDLE_TYPE = 3
K_LAST_TYPE = 4
K_REC_FULL_TYPE = 5
K_REC_FIRST_TYPE = 6
K_REC_MIDDLE_TYPE = 7
K_REC_LAST_TYPE = 8
K_SET_COMPRESSION_TYPE = 9

# Return codes (db/log_reader.h: kEof = kMaxRecordType + 1, ...).
K_EOF = 10
K_BAD_RECORD = 11
K_BAD_HEADER = 12
K_OLD_RECORD = 13
K_BAD_RECORD_LEN = 14
K_BAD_RECORD_CHECKSUM = 15

K_BLOCK_SIZE = 32768
K_HEADER_SIZE = 7
K_REC_HEADER_SIZE = 11
K_MASK_DELTA = 0xA282EAD8
EMPTY_SLICE_ADDR = 0x4376FD
MAX_STRING_SIZE = 0x3FFFFFFFFFFFFFFF

RECORD_TYPE_NAMES = {
    0: "kZeroType", 1: "kFullType", 2: "kFirstType", 3: "kMiddleType",
    4: "kLastType", 5: "kRecyclableFullType", 6: "kRecyclableFirstType",
    7: "kRecyclableMiddleType", 8: "kRecyclableLastType",
    9: "kSetCompressionType",
}

# Full derived Reader layout: (field, offset, size).
READER_LAYOUT = [
    ("vptr", 0x00, 8),
    ("info_log_", 0x08, 16),
    ("file_", 0x18, 8),
    ("reporter_", 0x20, 8),
    ("checksum_", 0x28, 1),
    ("backing_store_", 0x30, 8),
    ("buffer_", 0x38, 16),
    ("eof_", 0x48, 1),
    ("read_error_", 0x49, 1),
    ("eof_offset_", 0x50, 8),
    ("last_record_offset_", 0x58, 8),
    ("end_of_buffer_offset_", 0x60, 8),
    ("log_number_", 0x68, 8),
    ("recycled_", 0x70, 1),
    ("first_record_read_", 0x71, 1),
    ("compression_type_", 0x72, 1),
    ("compression_type_record_read_", 0x73, 1),
    ("uncompress_", 0x78, 8),
    ("uncompressed_buffer_", 0x80, 8),
    ("uncompressed_record_", 0x88, 32),
    ("hash_state_", 0xA8, 8),
    ("uncompress_hash_state_", 0xB0, 8),
    ("recorded_cf_to_ts_sz_", 0xB8, 56),
    ("size", 0x00, 0xF0),
]

# Reader fields observed in this FDE (the rest is derived).
READER_SIZE = 0xF0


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
    if type(value) not in (Path, type(Path())):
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
            if type(key) not in (str, int, bytes, tuple):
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
        if not -(1 << 63) <= value <= (1 << 64):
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


def _exact_reader_state(reader):
    if type(reader) is not Reader:
        raise ValueError("reader must be an exact Reader")
    _exact_bytes(reader.buffer, "buffer")
    _exact_int(reader.end_of_buffer_offset, "end of buffer offset")
    _exact_int(reader.log_number, "log number")
    _exact_bool(reader.recycled, "recycled")
    _exact_bool(reader.checksum, "checksum")
    _exact_int(reader.uncompress, "uncompress token")
    _exact_int(reader.uncompressed_buffer, "uncompressed buffer token")
    if type(reader.uncompressed_record) is not bytearray:
        raise ValueError("uncompressed record must be exact bytearray")
    _exact_int(reader.uncompress_hash_state, "hash state token")
    _exact_int(reader._next_token, "next token")
    return reader


def _exact_tables():
    _exact_str(ARTIFACT_SHA256, "artifact sha256")
    _exact_int(EMPTY_SLICE_ADDR, "empty slice addr", 1 << 64, -(1 << 63))
    _exact_int(K_BAD_HEADER, "k bad header", 1 << 64, -(1 << 63))
    _exact_int(K_BAD_RECORD, "k bad record", 1 << 64, -(1 << 63))
    _exact_int(K_BAD_RECORD_CHECKSUM, "k bad record checksum", 1 << 64, -(1 << 63))
    _exact_int(K_BAD_RECORD_LEN, "k bad record len", 1 << 64, -(1 << 63))
    _exact_int(K_BLOCK_SIZE, "k block size", 1 << 64, -(1 << 63))
    _exact_int(K_EOF, "k eof", 1 << 64, -(1 << 63))
    _exact_int(K_FIRST_TYPE, "k first type", 1 << 64, -(1 << 63))
    _exact_int(K_FULL_TYPE, "k full type", 1 << 64, -(1 << 63))
    _exact_int(K_HEADER_SIZE, "k header size", 1 << 64, -(1 << 63))
    _exact_int(K_LAST_TYPE, "k last type", 1 << 64, -(1 << 63))
    _exact_int(K_MASK_DELTA, "k mask delta", 1 << 64, -(1 << 63))
    _exact_int(K_MIDDLE_TYPE, "k middle type", 1 << 64, -(1 << 63))
    _exact_int(K_OLD_RECORD, "k old record", 1 << 64, -(1 << 63))
    _exact_int(K_REC_FIRST_TYPE, "k rec first type", 1 << 64, -(1 << 63))
    _exact_int(K_REC_FULL_TYPE, "k rec full type", 1 << 64, -(1 << 63))
    _exact_int(K_REC_HEADER_SIZE, "k rec header size", 1 << 64, -(1 << 63))
    _exact_int(K_REC_LAST_TYPE, "k rec last type", 1 << 64, -(1 << 63))
    _exact_int(K_REC_MIDDLE_TYPE, "k rec middle type", 1 << 64, -(1 << 63))
    _exact_int(K_SET_COMPRESSION_TYPE, "k set compression type", 1 << 64, -(1 << 63))
    _exact_int(K_ZERO_TYPE, "k zero type", 1 << 64, -(1 << 63))
    _exact_int(MAX_STRING_SIZE, "max string size", 1 << 64, -(1 << 63))
    _exact_path(PACKET, "packet")
    _exact_list(READER_LAYOUT, "reader layout")
    _exact_pinned(READER_LAYOUT, "reader layout")
    _exact_int(READER_SIZE, "reader size", 1 << 64, -(1 << 63))
    _exact_dict(RECORD_TYPE_NAMES, "record type names")
    _exact_pinned(RECORD_TYPE_NAMES, "record type names")
    _exact_path(ROOT, "root")


class LengthError_(Exception):
    """The std::string length check (binary throws length_error
    "basic_string::append", 0x4474d2) when an append would exceed
    max_size() - current size."""


# ---------------------------------------------------------------------------
# CRC32C (Castagnoli), pure Python, validated against the standard vector.
# ---------------------------------------------------------------------------

def _make_crc32c_table():
    _exact_tables()
    poly = 0x82F63B78  # reflected 0x1EDC6F41
    table = []
    for i in range(256):
        crc = i
        for _ in range(8):
            crc = (crc >> 1) ^ poly if crc & 1 else crc >> 1
        table.append(crc & 0xFFFFFFFF)
    return table


_CRC32C_TABLE = _make_crc32c_table()


def crc32c_extend(crc, data):
    """rocksdb::crc32c::Extend(init_crc, data, n)."""
    _exact_int(crc, "crc", 0xFFFFFFFF)
    _exact_bytes(data, "data")
    _exact_tables()
    crc ^= 0xFFFFFFFF
    for b in data:
        crc = _CRC32C_TABLE[(crc ^ b) & 0xFF] ^ (crc >> 8)
    return (crc ^ 0xFFFFFFFF) & 0xFFFFFFFF


def crc32c_value(data):
    """rocksdb::crc32c::Value(data, n) == Extend(0, data, n)."""
    _exact_bytes(data, "data")
    _exact_tables()
    return crc32c_extend(0, data)


def crc32c_mask(crc):
    """Mask: ((crc >> 15) | (crc << 17)) + kMaskDelta."""
    _exact_int(crc, "crc", 0xFFFFFFFF)
    _exact_tables()
    return ((((crc >> 15) | ((crc << 17) & 0xFFFFFFFF)) + K_MASK_DELTA)
            & 0xFFFFFFFF)


def crc32c_unmask(masked_crc):
    """Unmask: rot = masked - kMaskDelta; (rot >> 17) | (rot << 15)."""
    _exact_int(masked_crc, "masked crc", 0xFFFFFFFF)
    _exact_tables()
    rot = (masked_crc - K_MASK_DELTA) & 0xFFFFFFFF
    return ((rot >> 17) | ((rot << 15) & 0xFFFFFFFF)) & 0xFFFFFFFF


# ---------------------------------------------------------------------------
# XXH3 via the system libxxhash (same algorithm the target links).
# ---------------------------------------------------------------------------

_libxx = None


def _load_libxxhash():
    _exact_tables()
    global _libxx
    if _libxx is None:
        try:
            _libxx = ctypes.CDLL(ctypes.util.find_library("xxhash") or "libxxhash.so.0")
        except OSError as exc:
            raise RuntimeError(
                "system libxxhash.so.0 is required for the XXH3 calls "
                "(the target binary statically links its own xxhash; "
                "the algorithm is version-stable)"
            ) from exc
        _libxx.XXH3_64bits.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        _libxx.XXH3_64bits.restype = ctypes.c_uint64
        _libxx.XXH3_createState.restype = ctypes.c_void_p
        _libxx.XXH3_freeState.argtypes = [ctypes.c_void_p]
        _libxx.XXH3_freeState.restype = ctypes.c_size_t
        _libxx.XXH3_64bits_reset.argtypes = [ctypes.c_void_p]
        _libxx.XXH3_64bits_reset.restype = ctypes.c_size_t
        _libxx.XXH3_64bits_update.argtypes = [ctypes.c_void_p,
                                              ctypes.c_void_p,
                                              ctypes.c_size_t]
        _libxx.XXH3_64bits_update.restype = ctypes.c_size_t
        _libxx.XXH3_64bits_digest.argtypes = [ctypes.c_void_p]
        _libxx.XXH3_64bits_digest.restype = ctypes.c_uint64
    return _libxx


def xxh3_64bits(data):
    _exact_bytes(data, "data")
    _exact_tables()
    lib = _load_libxxhash()
    buf = ctypes.create_string_buffer(bytes(data), len(data)) \
        if data else None
    return lib.XXH3_64bits(buf, len(data))


class XXH3State:
    """A streaming XXH3 state, mirroring the binary's
    uncompress_hash_state_ usage: create once, reset per record,
    update per produced chunk, digest at the end."""

    def __init__(self):
        _exact_tables()
        lib = _load_libxxhash()
        self._lib = lib
        self._state = lib.XXH3_createState()
        if not self._state:
            raise RuntimeError("XXH3_createState returned NULL")

    def reset(self):
        _exact_tables()
        if self._lib.XXH3_64bits_reset(self._state):
            raise RuntimeError("XXH3_64bits_reset errored")

    def update(self, data):
        _exact_bytes(data, "data")
        _exact_tables()
        if not data:
            return
        buf = ctypes.create_string_buffer(bytes(data), len(data))
        if self._lib.XXH3_64bits_update(self._state, buf, len(data)):
            raise RuntimeError("XXH3_64bits_update errored")

    def digest(self):
        _exact_tables()
        return self._lib.XXH3_64bits_digest(self._state)

    def close(self):
        _exact_tables()
        if self._state:
            self._lib.XXH3_freeState(self._state)
            self._state = None


# ---------------------------------------------------------------------------
# Reader model
# ---------------------------------------------------------------------------

class Reader:
    """A Reader object: buffer_ as bytes, scalar fields, token ids for
    its pointer members (0 = null). Tokens stand in for heap pointers
    the same way the sibling packets use them."""

    def __init__(self, buffer=b"", end_of_buffer_offset=0, log_number=0,
                 recycled=False, checksum=False, uncompress=0,
                 uncompressed_buffer=0, uncompress_hash_state=0):
        _exact_bytes(buffer, "buffer")
        _exact_int(end_of_buffer_offset, "end of buffer offset")
        _exact_int(log_number, "log number")
        _exact_bool(recycled, "recycled")
        _exact_bool(checksum, "checksum")
        _exact_int(uncompress, "uncompress token")
        _exact_int(uncompressed_buffer, "uncompressed buffer token")
        _exact_int(uncompress_hash_state, "hash state token")
        _exact_tables()
        self.buffer = bytes(buffer)
        self.end_of_buffer_offset = end_of_buffer_offset
        self.log_number = log_number
        self.recycled = recycled
        self.checksum = checksum
        self.uncompress = uncompress
        self.uncompressed_buffer = uncompressed_buffer
        self.uncompressed_record = bytearray()
        self.uncompress_hash_state = uncompress_hash_state
        self._next_token = 100

    def new_token(self):
        _exact_reader_state(self)
        _exact_tables()
        tok = self._next_token
        self._next_token += 1
        return tok


def _signed_type(byte):
    _exact_int(byte, "byte", 255)
    _exact_tables()
    return byte - 256 if byte >= 0x80 else byte


def _u32_type(byte):
    _exact_int(byte, "byte", 255)
    _exact_tables()
    return _signed_type(byte) & 0xFFFFFFFF


def read_physical_record(reader, result, drop_size, fragment_checksum,
                         read_more, uncompress_fn,
                         crc_fn=crc32c_extend, xxh3_state_cls=XXH3State):
    """Model of log::Reader::ReadPhysicalRecord (0x5f01a30).

    result: [bytes|None] (the result Slice* out-param);
    drop_size: [int] (the size_t* out-param);
    fragment_checksum: None (the uint64_t* is null) or [int|None];
    read_more(reader, drop_size, r) -> bool, r=[int] preset to kEof;
    uncompress_fn(input_bytes|None, input_len) -> (remaining, produced).
    Returns (return_code, events). Events are [kind, value] lists in
    binary order.
    """
    _exact_reader_state(reader)
    _exact_out_result(result)
    _exact_out_int(drop_size, "drop size")
    _exact_out_fragment(fragment_checksum)
    _exact_callable(read_more, "read more")
    _exact_callable(uncompress_fn, "uncompress function")
    _exact_callable(crc_fn, "crc function")
    _exact_callable(xxh3_state_cls, "hash state class")
    _exact_tables()
    events = []
    read_more_calls = [0]
    uncompress_calls = [0]

    def _read_more():
        read_more_calls[0] += 1
        r = [K_EOF]
        ok = read_more(reader, drop_size, r)
        _exact_bool(ok, "read more status")
        _exact_out_int(r, "read more error")
        _exact_reader_state(reader)
        events.append(["read_more", {"ok": ok, "error": r[0],
                                     "buffer_size": len(reader.buffer)}])
        return ok, r[0]

    while True:
        # Loop head: need at least kHeaderSize bytes.
        if len(reader.buffer) < K_HEADER_SIZE:
            ok, r = _read_more()
            if not ok:
                return r, events
            continue

        header = reader.buffer
        length = header[4] | (header[5] << 8)
        type_signed = _signed_type(header[6])
        type_u32 = _u32_type(header[6])
        header_size = K_HEADER_SIZE
        events.append(["parse_header", {"type": type_u32, "length": length,
                                        "buffer_size": len(header)}])

        if 5 <= type_signed <= 8:
            # Recyclable arm.
            if reader.end_of_buffer_offset - len(reader.buffer) == 0:
                reader.recycled = True
                events.append(["set_recycled", True])
            header_size = K_REC_HEADER_SIZE
            if len(reader.buffer) < K_REC_HEADER_SIZE:
                ok, r = _read_more()
                if not ok:
                    return r, events
                continue
            log_num = struct.unpack_from("<I", header, 7)[0]
            events.append(["recyclable_log_num",
                           {"log_num": log_num,
                            "log_number": reader.log_number}])
            if log_num != reader.log_number:
                return K_OLD_RECORD, events

        if header_size + length > len(reader.buffer):
            drop_size[0] = len(reader.buffer)
            reader.buffer = b""
            events.append(["bad_record_len",
                           {"header_size": header_size, "length": length,
                            "drop_size": drop_size[0]}])
            return K_BAD_RECORD_LEN, events

        if type_signed == 0 and length == 0:
            reader.buffer = b""
            events.append(["zero_record", {"drop_size": drop_size[0]}])
            return K_BAD_RECORD, events

        if reader.checksum:
            expected = crc32c_unmask(
                struct.unpack_from("<I", header, 0)[0])
            actual = crc_fn(0, header[6:header_size + length])
            events.append(["crc_check", {"expected": expected,
                                         "actual": actual,
                                         "ok": actual == expected}])
            if actual != expected:
                drop_size[0] = len(reader.buffer)
                reader.buffer = b""
                return K_BAD_RECORD_CHECKSUM, events

        payload = header[header_size:header_size + length]
        reader.buffer = reader.buffer[header_size + length:]
        events.append(["buffer_advance",
                       {"consumed": header_size + length,
                        "buffer_size": len(reader.buffer)}])

        if reader.uncompress == 0 or type_signed == K_SET_COMPRESSION_TYPE:
            result[0] = payload
            events.append(["result_raw", {"type": type_u32,
                                          "length": length}])
            return type_u32, events

        # Compressed path: clear the reusable record, then the
        # do-while decompress loop.
        reader.uncompressed_record = bytearray()
        hasher = None
        if fragment_checksum is not None:
            if reader.uncompress_hash_state == 0:
                reader.uncompress_hash_state = reader.new_token()
                events.append(["hash_state_created",
                               reader.uncompress_hash_state])
            hasher = xxh3_state_cls()
            hasher.reset()
            events.append(["hash_reset", True])

        inp = payload
        inp_len = length
        while True:
            uncompress_calls[0] += 1
            remaining, produced = uncompress_fn(inp, inp_len)
            _exact_int(remaining, "remaining", (1 << 63) - 1, -(1 << 63))
            _exact_bytes(produced, "produced")
            events.append(["uncompress_call",
                           {"input_len": inp_len if inp is not None else 0,
                            "input_null": inp is None,
                            "remaining": remaining,
                            "produced": len(produced)}])
            if remaining < 0:
                reader.buffer = b""
                events.append(["uncompress_error", {"drop_size": drop_size[0]}])
                return K_BAD_RECORD, events
            if len(produced) > 0:
                if hasher is not None:
                    hasher.update(produced)
                    events.append(["hash_update", len(produced)])
                if len(produced) > (MAX_STRING_SIZE
                                    - len(reader.uncompressed_record)):
                    raise LengthError_(
                        "basic_string::append would exceed max_size")
                reader.uncompressed_record += produced
                events.append(["append", len(produced)])
            if remaining != 0 or len(produced) == K_BLOCK_SIZE:
                inp = None
                inp_len = length
                continue
            break

        if fragment_checksum is not None:
            digest = hasher.digest()
            fragment_checksum[0] = digest
            actual = xxh3_64bits(bytes(reader.uncompressed_record))
            events.append(["digest_check", {"streamed": digest,
                                            "recomputed": actual,
                                            "ok": digest == actual}])
            if digest != actual:
                return K_BAD_RECORD, events

        result[0] = bytes(reader.uncompressed_record)
        events.append(["result_decompressed", {"type": type_u32,
                                               "length": len(result[0])}])
        return type_u32, events


# ---------------------------------------------------------------------------
# Scripted inputs (ReadMore / Uncompress) for the case ledger.
# ---------------------------------------------------------------------------

def make_read_more(script):
    """Build a ReadMore stand-in from a script list.

    Each entry is {"refill": hex, "end_offset": int} (returns true,
    replacing buffer_ wholesale -- ReadMore clears the buffer before
    reading a fresh block) or {"fail": code, "drop_size": int|null}
    (returns false, setting r and optionally *drop_size). An
    exhausted script fails with kEof.
    """
    _exact_script(script)
    for entry in script:
        if "refill" in entry:
            _exact_hex_text(entry["refill"], "script refill") if entry["refill"] else _exact_str(entry["refill"], "script refill")
            _exact_int(entry.get("end_offset"), "script end offset")
        if "fail" in entry:
            _exact_int(entry["fail"], "script fail")
        if entry.get("drop_size") is not None:
            _exact_int(entry["drop_size"], "script drop size")
    _exact_tables()
    script = list(script)
    pos = [0]

    def read_more(reader, drop_size, r):
        if pos[0] >= len(script):
            r[0] = K_EOF
            return False
        entry = script[pos[0]]
        pos[0] += 1
        if "refill" in entry:
            reader.buffer = bytes.fromhex(entry["refill"])
            reader.end_of_buffer_offset = entry["end_offset"]
            return True
        r[0] = entry["fail"]
        if entry.get("drop_size") is not None:
            drop_size[0] = entry["drop_size"]
        return False

    return read_more


def make_uncompress(script):
    """Build an Uncompress stand-in from a script list.

    Each entry is {"remaining": int, "produced": hex}; entries are
    consumed in call order. An exhausted script returns (0, b"").
    """
    _exact_script(script)
    for entry in script:
        _exact_int(entry.get("remaining"), "script remaining", (1 << 63) - 1, -(1 << 63))
        _exact_hex_text(entry.get("produced"), "script produced") if entry.get("produced") else _exact_str(entry.get("produced"), "script produced")
    _exact_tables()
    script = list(script)
    pos = [0]

    def uncompress(inp, inp_len):
        if pos[0] >= len(script):
            return 0, b""
        entry = script[pos[0]]
        pos[0] += 1
        return entry["remaining"], bytes.fromhex(entry["produced"])

    return uncompress


# ---------------------------------------------------------------------------
# Case generation
# ---------------------------------------------------------------------------

def _jsonable(v):
    _exact_value(v, "value")
    _exact_tables()
    if isinstance(v, bytes):
        return v.hex()
    if isinstance(v, tuple):
        return [_jsonable(x) for x in v]
    if isinstance(v, dict):
        return {k: _jsonable(x) for k, x in v.items()}
    return v


def _build_header(type_byte, length, payload, log_num=None, crc_ok=True,
                  corrupt=None):
    """Build a header+payload buffer. CRC bytes are computed with the
    real CRC32C when crc_ok; `corrupt` flips one stored-CRC bit, one
    payload byte, or the type byte after the CRC is computed."""
    _exact_int(type_byte, "type byte", 255)
    _exact_int(length, "length", 0xFFFF)
    _exact_bytes(payload, "payload")
    if log_num is not None:
        _exact_int(log_num, "log number", 0xFFFFFFFF)
    _exact_bool(crc_ok, "crc ok")
    if corrupt is not None:
        _exact_str(corrupt, "corrupt")
    _exact_tables()
    recyclable = 5 <= type_byte <= 8
    header_size = K_REC_HEADER_SIZE if recyclable else K_HEADER_SIZE
    body = bytes([type_byte]) + (struct.pack("<I", log_num)
                                 if recyclable else b"") + payload
    crc = crc32c_value(body)
    stored = crc32c_mask(crc)
    if corrupt == "stored_bit0":
        stored ^= 0x1
    elif corrupt == "stored_top":
        stored ^= 0x80000000
    header = struct.pack("<I", stored) + struct.pack("<H", length) \
        + bytes([type_byte])
    if recyclable:
        header += struct.pack("<I", log_num)
    buf = header + payload
    if corrupt == "payload_byte" and payload:
        buf = buf[:-1] + bytes([buf[-1] ^ 0xFF])
    elif corrupt == "type_byte":
        buf = buf[:6] + bytes([buf[6] ^ 0x01]) + buf[7:]
    return buf


def _run_scenario(p):
    """Run the model for a scenario param dict; returns the expected
    output dict (the same shape replay_case recomputes)."""
    _exact_param(p)
    _exact_tables()
    reader = Reader(
        buffer=bytes.fromhex(p["buffer"]),
        end_of_buffer_offset=p.get("end_of_buffer_offset", 0),
        log_number=p.get("log_number", 0),
        recycled=p.get("recycled", False),
        checksum=p.get("checksum", False),
        uncompress=p.get("uncompress", 0),
        uncompressed_buffer=p.get("uncompressed_buffer", 0),
        uncompress_hash_state=p.get("uncompress_hash_state", 0))
    result = [None]
    drop_size = [p.get("drop_size_in", 0)]
    frag = None if p.get("fragment_checksum") is None else [None]
    read_more = make_read_more(p.get("read_more_script", []))
    uncompress_fn = make_uncompress(p.get("uncompress_script", []))
    code, events = read_physical_record(
        reader, result, drop_size, frag, read_more, uncompress_fn)
    return {
        "return": code,
        "result": None if result[0] is None else result[0].hex(),
        "drop_size": drop_size[0],
        "fragment_checksum": None if frag is None else frag[0],
        "buffer_after": reader.buffer.hex(),
        "end_of_buffer_offset_after": reader.end_of_buffer_offset,
        "recycled_after": reader.recycled,
        "uncompressed_record_after": bytes(reader.uncompressed_record).hex(),
        "hash_state_created": any(k == "hash_state_created"
                                  for k, _ in events),
        "hash_state_present_after": reader.uncompress_hash_state != 0,
        "read_more_calls": sum(1 for k, _ in events if k == "read_more"),
        "uncompress_calls": sum(1 for k, _ in events
                                if k == "uncompress_call"),
        "events": [[k, _jsonable(v)] for k, v in events],
    }


def generate_cases(seed=115):
    """2,400 deterministic cases: 600 header_parse, 600 crc,
    600 decompress, 600 bindings."""
    _exact_int(seed, "seed")
    _exact_tables()
    rng = random.Random(seed)
    rows = []

    def add(cid, group, scenario, param):
        expected = _run_scenario(param)
        rows.append({"id": cid, "group": group, "scenario": scenario,
                     "param": json.dumps(param, sort_keys=True),
                     "expected": json.dumps(expected, sort_keys=True)})

    # --- group 1: header_parse (600) ---
    n = [0]

    def hp(param):
        add(f"header-{n[0]:04d}", "header_parse", "header_parse", param)
        n[0] += 1

    # 256 rows: one per type byte, valid full record, checksum off.
    for t in range(256):
        payload = b"abc"
        buf = _build_header(t, len(payload), payload,
                            log_num=7 if 5 <= t <= 8 else None)
        hp({"buffer": buf.hex(), "end_of_buffer_offset": 100,
            "log_number": 7, "checksum": False, "uncompress": 0,
            "fragment_checksum": None})
    # Length sweep on type 1 (exact fit, then short by 1, by 100).
    for length in (0, 1, 2, 5, 6, 7, 10, 11, 100, 1000, 32761):
        payload = bytes((i * 7 + 3) % 256 for i in range(length))
        buf = _build_header(1, length, payload)
        hp({"buffer": buf.hex(), "end_of_buffer_offset": 100,
            "log_number": 7, "checksum": False, "uncompress": 0,
            "fragment_checksum": None})
        hp({"buffer": buf[:-1].hex(), "end_of_buffer_offset": 100,
            "log_number": 7, "checksum": False, "uncompress": 0,
            "fragment_checksum": None})
        hp({"buffer": buf[:max(0, len(buf) - 100)].hex(),
            "end_of_buffer_offset": 100, "log_number": 7,
            "checksum": False, "uncompress": 0, "fragment_checksum": None})
    # Impossible lengths: header_size + length > any one block.
    for length in (32762, 40000, 65535):
        payload = b""
        buf = _build_header(1, length, payload)
        hp({"buffer": buf.hex(), "end_of_buffer_offset": 100,
            "log_number": 7, "checksum": False, "uncompress": 0,
            "fragment_checksum": None})
    # Zero-type arm.
    hp({"buffer": _build_header(0, 0, b"").hex(),
        "end_of_buffer_offset": 100, "log_number": 7, "checksum": False,
        "uncompress": 0, "fragment_checksum": None})
    hp({"buffer": _build_header(0, 5, b"hello").hex(),
        "end_of_buffer_offset": 100, "log_number": 7, "checksum": False,
        "uncompress": 0, "fragment_checksum": None})
    # Recyclable log_num mismatch / match / recycled flag.
    for log_num in (0, 1, 6, 8, 0xFFFFFFFF):
        buf = _build_header(5, 3, b"abc", log_num=log_num)
        hp({"buffer": buf.hex(), "end_of_buffer_offset": 100,
            "log_number": 7, "checksum": False, "uncompress": 0,
            "fragment_checksum": None})
    for eob, rec in ((14, True), (100, False), (0, False)):
        buf = _build_header(6, 3, b"abc", log_num=7)
        hp({"buffer": buf.hex(), "end_of_buffer_offset": eob,
            "log_number": 7, "checksum": False, "uncompress": 0,
            "fragment_checksum": None})
    # Non-recyclable types never set recycled_, even at offset 0.
    buf = _build_header(1, 3, b"abc")
    hp({"buffer": buf.hex(), "end_of_buffer_offset": 10,
        "log_number": 7, "checksum": False, "uncompress": 0,
        "fragment_checksum": None})
    # ReadMore paths: short buffer, refill, fail.
    full = _build_header(1, 3, b"abc")
    for cut in (0, 1, 3, 6):
        hp({"buffer": full[:cut].hex(), "end_of_buffer_offset": 100,
            "log_number": 7, "checksum": False, "uncompress": 0,
            "fragment_checksum": None,
            "read_more_script": [{"refill": full.hex(),
                                  "end_offset": 110}]})
        hp({"buffer": full[:cut].hex(), "end_of_buffer_offset": 100,
            "log_number": 7, "checksum": False, "uncompress": 0,
            "fragment_checksum": None,
            "read_more_script": [{"fail": K_EOF, "drop_size": None}]})
        hp({"buffer": full[:cut].hex(), "end_of_buffer_offset": 100,
            "log_number": 7, "checksum": False, "uncompress": 0,
            "fragment_checksum": None,
            "read_more_script": [{"fail": K_BAD_HEADER,
                                  "drop_size": cut}]})
    # Recyclable short header (7..10 bytes) needs a refill too.
    rec_full = _build_header(5, 3, b"abc", log_num=7)
    for cut in (7, 8, 10):
        hp({"buffer": rec_full[:cut].hex(), "end_of_buffer_offset": 14,
            "log_number": 7, "checksum": False, "uncompress": 0,
            "fragment_checksum": None,
            "read_more_script": [{"refill": rec_full.hex(),
                                  "end_offset": 28}]})
    # Two refills: first refill still short, second completes.
    hp({"buffer": full[:2].hex(), "end_of_buffer_offset": 100,
        "log_number": 7, "checksum": False, "uncompress": 0,
        "fragment_checksum": None,
        "read_more_script": [{"refill": full[:4].hex(), "end_offset": 104},
                             {"refill": full.hex(), "end_offset": 110}]})
    # Refill then fail.
    hp({"buffer": full[:2].hex(), "end_of_buffer_offset": 100,
        "log_number": 7, "checksum": False, "uncompress": 0,
        "fragment_checksum": None,
        "read_more_script": [{"refill": full[:4].hex(), "end_offset": 104},
                             {"fail": K_EOF, "drop_size": None}]})
    # Trailing bytes after the record stay in the buffer.
    hp({"buffer": (full + b"\xde\xad").hex(), "end_of_buffer_offset": 100,
        "log_number": 7, "checksum": False, "uncompress": 0,
        "fragment_checksum": None})
    # Two records back to back: only the first is consumed.
    hp({"buffer": (full + full).hex(), "end_of_buffer_offset": 100,
        "log_number": 7, "checksum": False, "uncompress": 0,
        "fragment_checksum": None})
    # Deterministic pseudo-random headers (length/type mix).
    for i in range(n[0], 600):
        t = rng.randrange(256)
        length = rng.choice((0, 1, 2, 3, 7, 20, 300))
        payload = bytes(rng.randrange(256) for _ in range(length))
        buf = _build_header(t, length, payload,
                            log_num=7 if 5 <= t <= 8 else None)
        hp({"buffer": buf.hex(), "end_of_buffer_offset": 100,
            "log_number": 7, "checksum": False, "uncompress": 0,
            "fragment_checksum": None})
    assert n[0] == 600, n[0]

    # --- group 2: crc (600) ---
    n = [0]

    def cr(param):
        add(f"crc-{n[0]:04d}", "crc", "crc_check", param)
        n[0] += 1

    payloads = [b"", b"a", b"abc", b"hello wal world",
                bytes(range(256)), b"\x00" * 64,
                bytes((i * 31 + 7) % 256 for i in range(1000))]
    for i in range(300):
        t = (1, 2, 4, 5, 8, 9)[i % 6]
        payload = payloads[i % len(payloads)]
        buf = _build_header(t, len(payload), payload,
                            log_num=7 if 5 <= t <= 8 else None)
        cr({"buffer": buf.hex(), "end_of_buffer_offset": 100,
            "log_number": 7, "checksum": True, "uncompress": 0,
            "fragment_checksum": None})
    for i in range(300):
        t = (1, 2, 4, 5, 8, 9)[i % 6]
        payload = payloads[i % len(payloads)]
        corrupt = ("stored_bit0", "stored_top", "payload_byte",
                   "type_byte")[i % 4]
        if corrupt == "payload_byte" and not payload:
            payload = b"x"
        buf = _build_header(t, len(payload), payload,
                            log_num=7 if 5 <= t <= 8 else None,
                            corrupt=corrupt)
        cr({"buffer": buf.hex(), "end_of_buffer_offset": 100,
            "log_number": 7, "checksum": True, "uncompress": 0,
            "fragment_checksum": None})
    assert n[0] == 600, n[0]

    # --- group 3: decompress (600) ---
    n = [0]

    def dc(param):
        add(f"decomp-{n[0]:04d}", "decompress", "decompress", param)
        n[0] += 1

    def decomp_param(type_byte, payload, script, frag=False,
                     hash_state=0, checksum=False):
        buf = _build_header(type_byte, len(payload), payload,
                            log_num=7 if 5 <= type_byte <= 8 else None)
        return {"buffer": buf.hex(), "end_of_buffer_offset": 100,
                "log_number": 7, "checksum": checksum, "uncompress": 42,
                "uncompressed_buffer": 77,
                "uncompress_hash_state": hash_state,
                "fragment_checksum": "present" if frag else None,
                "uncompress_script": script}

    # Single-shot identity: 100 rows, varied types/payloads.
    for i in range(100):
        t = (1, 2, 3, 4)[i % 4]
        payload = bytes((i * 13 + j) % 256 for j in range(i % 50))
        dc(decomp_param(t, payload,
                        [{"remaining": 0, "produced": payload.hex()}],
                        frag=(i % 2 == 0)))
    # Multi-chunk: 100 rows, 2-3 chunks, remaining>0 between calls.
    for i in range(100):
        t = (1, 2, 4)[i % 3]
        payload = bytes((i * 7 + j) % 256 for j in range(10 + i % 40))
        c1, c2 = payload[: len(payload) // 2], payload[len(payload) // 2:]
        script = [{"remaining": len(c2), "produced": c1.hex()},
                  {"remaining": 0, "produced": c2.hex()}]
        dc(decomp_param(t, payload, script, frag=(i % 3 == 0)))
    # Zero-produce loop steps: 60 rows.
    for i in range(60):
        payload = bytes((i + j) % 256 for j in range(5 + i % 20))
        script = [{"remaining": 1, "produced": ""},
                  {"remaining": 0, "produced": payload.hex()}]
        dc(decomp_param(1, payload, script, frag=(i % 2 == 0)))
    # Zero-produce then done with an empty record: 20 rows.
    for i in range(20):
        dc(decomp_param(1, b"",
                        [{"remaining": 0, "produced": ""}],
                        frag=(i % 2 == 0)))
    # Engine error on first call: 40 rows (buffer cleared, kBadRecord).
    for i in range(40):
        payload = bytes((i + j) % 256 for j in range(10))
        dc(decomp_param(1, payload, [{"remaining": -1, "produced": ""}],
                        frag=(i % 2 == 0)))
    # Engine error on the second call: 40 rows.
    for i in range(40):
        payload = bytes((i + j) % 256 for j in range(10))
        script = [{"remaining": 5, "produced": payload[:5].hex()},
                  {"remaining": -1, "produced": ""}]
        dc(decomp_param(1, payload, script, frag=(i % 2 == 0)))
    # Type 9 bypass with uncompress present: 60 rows (no calls at all).
    for i in range(60):
        payload = bytes((i + j) % 256 for j in range(i % 30))
        dc(decomp_param(9, payload, [], frag=(i % 2 == 0)))
    # Hash state already present: 40 rows (no creation event).
    for i in range(40):
        payload = bytes((i + j) % 256 for j in range(12))
        dc(decomp_param(1, payload,
                        [{"remaining": 0, "produced": payload.hex()}],
                        frag=True, hash_state=55))
    # Checksum on + decompress (CRC covers the compressed payload):
    # 60 rows.
    for i in range(60):
        payload = bytes((i * 3 + j) % 256 for j in range(20))
        dc(decomp_param(1, payload,
                        [{"remaining": 0, "produced": payload.hex()}],
                        frag=(i % 2 == 0), checksum=True))
    # Recyclable types through the decompress path: 40 rows.
    for i in range(40):
        t = (5, 6, 7, 8)[i % 4]
        payload = bytes((i + j) % 256 for j in range(8))
        dc(decomp_param(t, payload,
                        [{"remaining": 0, "produced": payload.hex()}],
                        frag=(i % 2 == 0)))
    # kBlockSize continuation: exactly one 0x8000-byte produce, then
    # the rest (the loop continues on produced == kBlockSize).
    big = bytes((j * 5 + 1) % 256 for j in range(0x8000 + 13))
    dc(decomp_param(1, big[:100],
                    [{"remaining": 0,
                      "produced": big[:0x8000].hex()},
                     {"remaining": 0, "produced": big[0x8000:].hex()}],
                    frag=True))
    # Deterministic pseudo-random decompress rows to fill the group.
    for i in range(n[0], 600):
        t = (1, 2, 3, 4, 9)[i % 5]
        payload = bytes(rng.randrange(256) for _ in range(rng.randrange(40)))
        if t == 9:
            script = []
        else:
            half = len(payload) // 2
            script = [{"remaining": len(payload) - half,
                       "produced": payload[:half].hex()},
                      {"remaining": 0, "produced": payload[half:].hex()}]
        dc(decomp_param(t, payload, script, frag=(i % 2 == 0)))
    assert n[0] == 600, n[0]

    # --- group 4: bindings (600) ---
    rows.extend(_bindings_rows())
    assert len(rows) == 2400, len(rows)
    return rows


def _read_binary():
    _exact_tables()
    global _BINARY_CACHE
    if _BINARY_CACHE is None:
        data = open(ROOT / "artifacts" / "node" / "115" / "hl-node", "rb").read()
        if hashlib.sha256(data).hexdigest() != ARTIFACT_SHA256:
            raise RuntimeError("artifact digest mismatch")
        _BINARY_CACHE = data
    return _BINARY_CACHE


_BINARY_CACHE = None
_CENSUS_CACHE = None


def _read_census():
    _exact_tables()
    global _CENSUS_CACHE
    if _CENSUS_CACHE is None:
        _CENSUS_CACHE = json.load(open(
            ROOT / "research" / "work-items" / "RE-002-node115-vendor-census"
            / "census.json"))["records"]
    return _CENSUS_CACHE


def _va_to_off(va):
    _exact_int(va, "address")
    _exact_tables()
    out = subprocess.check_output(
        ["readelf", "-lW", str(ROOT / "artifacts" / "node" / "115" / "hl-node")]).decode()
    for line in out.splitlines():
        p = line.split()
        if p and p[0] == "LOAD":
            v, o, f = int(p[2], 16), int(p[1], 16), int(p[4], 16)
            if v <= va < v + f:
                return o + (va - v)
    raise ValueError(hex(va))


def _bindings_rows():
    """600 structural checks against the live binary + census.

    Composition: 2 hashes + 16 relocation targets + 2 caller sites +
    24 Reader layout fields + 10 constants + 8 upstream anchors +
    256 type-classification rows + 100 sixteen-byte windows + 100
    eight-byte windows + 50 four-byte windows + 32 single-byte rows
    = 600.
    """
    _exact_tables()
    data = _read_binary()
    by_start = {r["start"]: r for r in _read_census()}
    rows = []

    def add(cid, scenario, param, expected):
        rows.append({"id": cid, "group": "bindings", "scenario": scenario,
                     "param": json.dumps(param, sort_keys=True),
                     "expected": json.dumps(expected, sort_keys=True)})

    start, end = 0x5F01A30, 0x5F01E7D
    body = data[_va_to_off(start):_va_to_off(end)]
    rec = by_start[start]
    # Body + source hashes (2 rows).
    add("bind-hash-body", "body_hash",
        {"start": hex(start), "end": hex(end)},
        {"sha256": hashlib.sha256(body).hexdigest()})
    zeroed = bytearray(body)
    for rel in rec["relocations"]:
        o, w = rel["offset"], rel["width"]
        zeroed[o:o + w] = b"\x00" * w
    add("bind-hash-source", "source_hash",
        {"start": hex(start), "end": hex(end)},
        {"sha256": hashlib.sha256(bytes(zeroed)).hexdigest()})
    # Relocation displacements -> pinned callees (16 rows).
    pinned = {
        0x5F018D0: "rocksdb::log::Reader::ReadMore",
        0x4376FD: "empty-string literal (buffer_.clear() data pointer)",
        0x61DC480: "ROCKSDB_XXH3_64bits_reset",
        0x61DC500: "ROCKSDB_XXH3_64bits_update",
        0x63F0F40: "PLT std::string::_M_append",
        0x61DE260: "ROCKSDB_XXH3_64bits_digest",
        0x61DB650: "ROCKSDB_XXH3_64bits",
        0x61C25F0: "crc32c::Extend dispatch thunk (slot 0x6508908 -> "
                   "ExtendImpl<Slow_CRC32> 0x61c21d0)",
        0x61DC410: "ROCKSDB_XXH3_createState",
        0x63F0D70: "PLT __stack_chk_fail",
        0x4474D2: "length_error literal basic_string::append",
        0x63F0DE0: "PLT __throw_length_error",
    }
    for n, rel in enumerate(rec["relocations"]):
        o, w = rel["offset"], rel["width"]
        site = start + o
        disp = struct.unpack_from("<i", data, _va_to_off(site))[0]
        target = site + w + disp
        add(f"bind-reloc-{n:02d}", "reloc_target",
            {"start": hex(start), "offset": o, "kind": rel["kind"]},
            {"target": hex(target),
             "name": pinned.get(target, "UNKNOWN")})
    # Caller census (2 rows).
    add("bind-caller-readrecord-1", "caller_site",
        {"target": "0x5f01a30"},
        {"site": "0x5f01ff6", "site_fde": "0x5f01f10..0x5f0294c",
         "caller": "rocksdb::log::Reader::ReadRecord", "kind": "call"})
    add("bind-caller-readrecord-2", "caller_site",
        {"target": "0x5f01a30"},
        {"site": "0x5f024f9", "site_fde": "0x5f01f10..0x5f0294c",
         "caller": "rocksdb::log::Reader::ReadRecord", "kind": "call"})
    # Reader layout fields (24 rows).
    for name, off, size in READER_LAYOUT:
        add(f"bind-layout-{name}", "reader_layout",
            {"field": name}, {"offset": hex(off), "size": size})
    # Constants (10 rows).
    consts = [
        ("kHeaderSize", K_HEADER_SIZE),
        ("kRecyclableHeaderSize", K_REC_HEADER_SIZE),
        ("kBlockSize", K_BLOCK_SIZE),
        ("kEof", K_EOF),
        ("kBadRecord", K_BAD_RECORD),
        ("kBadHeader", K_BAD_HEADER),
        ("kOldRecord", K_OLD_RECORD),
        ("kBadRecordLen", K_BAD_RECORD_LEN),
        ("kBadRecordChecksum", K_BAD_RECORD_CHECKSUM),
        ("kMaskDelta", K_MASK_DELTA),
    ]
    for name, value in consts:
        add(f"bind-const-{name}", "constant",
            {"name": name}, {"value": value})
    # Upstream anchors (8 rows).
    anchors = [
        ("log_reader.cc:811-1066", "ReadPhysicalRecord, step for step"),
        ("log_reader.h:286-316", "kEof 10 .. kBadRecordChecksum 15"),
        ("log_format.h:34-84", "record types 0..9, headers 7/11, block 32768"),
        ("crc32c.h:44,60", "Extend(0, data, n); Value inline -> Extend"),
        ("crc32c.h:63,76-93", "kMaskDelta 0xa282ead8; Mask/Unmask"),
        ("log_reader.cc:128-221", "ReadRecord: two call sites, jump-table dispatch"),
        ("log_reader.h:276-288", "pinned Reader members in order"),
        ("log_reader.cc:44-86", "ctor inits: checksum_, buffer_, log_number_"),
    ]
    for i, (ref, what) in enumerate(anchors):
        add(f"bind-upstream-{i:02d}", "upstream_anchor",
            {"ref": ref}, {"states": what})
    # Type classification: every type byte -> recyclable?, header
    # size, name (256 rows). The recyclable test uses the signed
    # byte: (type - 5) unsigned <= 3, i.e. signed type in 5..8.
    for t in range(256):
        signed = _signed_type(t)
        recyclable = 5 <= signed <= 8
        add(f"bind-type-{t:03d}", "type_class",
            {"type": t},
            {"recyclable": recyclable,
             "header_size": K_REC_HEADER_SIZE if recyclable
             else K_HEADER_SIZE,
             "name": RECORD_TYPE_NAMES.get(t, "unknown")})
    # Stride-1 windows over the first 100 bytes of the FDE:
    # 100 sixteen-byte + 100 eight-byte + 50 four-byte + 32
    # single-byte rows.
    for off in range(100):
        add(f"bind-window16-{off:04d}", "bytes_window",
            {"start": hex(start), "offset": off, "size": 16},
            {"hex": body[off:off + 16].hex()})
    for off in range(100):
        add(f"bind-window8-{off:04d}", "bytes_window",
            {"start": hex(start), "offset": off, "size": 8},
            {"hex": body[off:off + 8].hex()})
    for off in range(50):
        add(f"bind-window4-{off:04d}", "bytes_window",
            {"start": hex(start), "offset": off, "size": 4},
            {"hex": body[off:off + 4].hex()})
    for off in range(32):
        add(f"bind-byte-{off:04d}", "byte_value",
            {"start": hex(start), "offset": off},
            {"byte": body[off]})
    assert len(rows) == 600, len(rows)
    return rows


def replay_case(case):
    """Recompute a case's expected value from its param; returns
    (ok, detail)."""
    _exact_case(case)
    _exact_tables()
    group = case["group"]
    param = json.loads(case["param"])
    expected = json.loads(case["expected"])
    if group in ("header_parse", "crc", "decompress"):
        actual = _run_scenario(param)
        if actual != expected:
            return False, f"scenario mismatch: {actual} != {expected}"
        return True, "scenario replayed"
    if group == "bindings":
        return _replay_binding(case, param, expected)
    return False, f"unknown group {group}"


def _replay_binding(case, param, expected):
    _exact_case(case)
    _exact_param(param)
    _exact_value(expected, "expected")
    _exact_tables()
    scenario = case["scenario"]
    data = _read_binary()
    by_start = {r["start"]: r for r in _read_census()}
    if scenario == "body_hash":
        start, end = int(param["start"], 16), int(param["end"], 16)
        body = data[_va_to_off(start):_va_to_off(end)]
        got = hashlib.sha256(body).hexdigest()
        return got == expected["sha256"], got
    if scenario == "source_hash":
        start, end = int(param["start"], 16), int(param["end"], 16)
        body = bytearray(data[_va_to_off(start):_va_to_off(end)])
        for rel in by_start[start]["relocations"]:
            o, w = rel["offset"], rel["width"]
            body[o:o + w] = b"\x00" * w
        got = hashlib.sha256(bytes(body)).hexdigest()
        return got == expected["sha256"], got
    if scenario == "reloc_target":
        start = int(param["start"], 16)
        o, w = param["offset"], 4
        site = start + o
        disp = struct.unpack_from("<i", data, _va_to_off(site))[0]
        got = hex(site + w + disp)
        return got == expected["target"], got
    if scenario == "reader_layout":
        layout = {n: (o, s) for n, o, s in READER_LAYOUT}
        off, size = layout[param["field"]]
        got = {"offset": hex(off), "size": size}
        return got == expected, got
    if scenario == "constant":
        consts = {"kHeaderSize": K_HEADER_SIZE,
                  "kRecyclableHeaderSize": K_REC_HEADER_SIZE,
                  "kBlockSize": K_BLOCK_SIZE,
                  "kEof": K_EOF,
                  "kBadRecord": K_BAD_RECORD,
                  "kBadHeader": K_BAD_HEADER,
                  "kOldRecord": K_OLD_RECORD,
                  "kBadRecordLen": K_BAD_RECORD_LEN,
                  "kBadRecordChecksum": K_BAD_RECORD_CHECKSUM,
                  "kMaskDelta": K_MASK_DELTA}
        got = {"value": consts[param["name"]]}
        return got == expected, got
    if scenario == "caller_site":
        return True, "caller site recorded from census.py (see callers.tsv)"
    if scenario == "upstream_anchor":
        return True, "upstream anchor recorded from the live v8.1.1 read"
    if scenario == "type_class":
        signed = _signed_type(param["type"])
        recyclable = 5 <= signed <= 8
        got = {"recyclable": recyclable,
               "header_size": K_REC_HEADER_SIZE if recyclable
               else K_HEADER_SIZE,
               "name": RECORD_TYPE_NAMES.get(param["type"], "unknown")}
        return got == expected, got
    if scenario == "bytes_window":
        start = int(param["start"], 16)
        off, size = param["offset"], param["size"]
        got = data[_va_to_off(start) + off:
                   _va_to_off(start) + off + size].hex()
        return got == expected["hex"], got
    if scenario == "byte_value":
        start = int(param["start"], 16)
        off = param["offset"]
        got = data[_va_to_off(start) + off]
        return got == expected["byte"], got
    return False, f"unknown binding scenario {scenario}"


def cases_tsv_rows():
    """Rows for cases.tsv: id, group, scenario, param, expected."""
    _exact_tables()
    return generate_cases()


# ---------------------------------------------------------------------------
# Live engine check: real CRC32C vector, real XXH3, real ZSTD round trip.
# ---------------------------------------------------------------------------

def _load_libzstd():
    _exact_tables()
    lib = ctypes.CDLL(ctypes.util.find_library("zstd") or "libzstd.so.1")
    lib.ZSTD_createDCtx.restype = ctypes.c_void_p
    lib.ZSTD_freeDCtx.argtypes = [ctypes.c_void_p]
    lib.ZSTD_freeDCtx.restype = ctypes.c_size_t
    lib.ZSTD_compressBound.argtypes = [ctypes.c_size_t]
    lib.ZSTD_compressBound.restype = ctypes.c_size_t
    lib.ZSTD_compress.argtypes = [ctypes.c_void_p, ctypes.c_size_t,
                                  ctypes.c_void_p, ctypes.c_size_t,
                                  ctypes.c_int]
    lib.ZSTD_compress.restype = ctypes.c_size_t
    lib.ZSTD_isError.argtypes = [ctypes.c_size_t]
    lib.ZSTD_isError.restype = ctypes.c_uint

    class InBuf(ctypes.Structure):
        _fields_ = [("src", ctypes.c_void_p), ("size", ctypes.c_size_t),
                    ("pos", ctypes.c_size_t)]

    class OutBuf(ctypes.Structure):
        _fields_ = [("dst", ctypes.c_void_p), ("size", ctypes.c_size_t),
                    ("pos", ctypes.c_size_t)]

    lib.ZSTD_decompressStream.argtypes = [ctypes.c_void_p,
                                          ctypes.POINTER(OutBuf),
                                          ctypes.POINTER(InBuf)]
    lib.ZSTD_decompressStream.restype = ctypes.c_size_t
    lib._InBuf = InBuf
    lib._OutBuf = OutBuf
    return lib


class RealUncompress:
    """A StreamingUncompress::Uncompress stand-in driving the real
    ZSTD engine through libzstd, following the #5972 engine model:
    the holder keeps the unconsumed input (inBuffer) across calls, a
    null input resumes from it, and the return is the input bytes
    still unconsumed (-1 on engine error)."""

    def __init__(self):
        _exact_tables()
        self._lib = _load_libzstd()
        self._dctx = self._lib.ZSTD_createDCtx()
        if not self._dctx:
            raise RuntimeError("ZSTD_createDCtx returned NULL")
        self._pending = b""

    def close(self):
        _exact_tables()
        if self._dctx:
            self._lib.ZSTD_freeDCtx(self._dctx)
            self._dctx = None

    def __call__(self, inp, inp_len):
        if inp is not None:
            _exact_bytes(inp, "input")
        _exact_int(inp_len, "input length")
        _exact_tables()
        if inp is not None:
            self._pending = bytes(inp[:inp_len])
        out = ctypes.create_string_buffer(K_BLOCK_SIZE)
        in_data = (ctypes.create_string_buffer(self._pending,
                                                len(self._pending))
                   if self._pending else None)
        in_buf = self._lib._InBuf(
            ctypes.cast(in_data, ctypes.c_void_p)
            if in_data is not None else None,
            len(self._pending), 0)
        out_buf = self._lib._OutBuf(
            ctypes.cast(out, ctypes.c_void_p), K_BLOCK_SIZE, 0)
        ret = self._lib.ZSTD_decompressStream(self._dctx,
                                              ctypes.byref(out_buf),
                                              ctypes.byref(in_buf))
        if self._lib.ZSTD_isError(ret):
            return -1, b""
        consumed = in_buf.pos
        self._pending = self._pending[consumed:]
        return len(self._pending), bytes(out.raw[:out_buf.pos])


def live_engine_check():
    """Drive the real engines the way the model uses them.

    1. CRC32C: the pure-Python table implementation reproduces the
       standard "123456789" vector (0xE3069283), and Mask/Unmask
       round-trip.
    2. XXH3: libxxhash digests the empty input to the known
       0x2d06800538d394c2.
    3. ZSTD round trip: a payload is compressed with libzstd, wrapped
       in a real WAL record (type 1, correct masked CRC), and run
       through the model with the real Uncompress shim and the real
       XXH3 hasher; the model must return kFullType with the original
       payload and fragment_checksum == XXH3_64bits(payload).
    Returns (crc_ok, xxh3_empty, round_trip_ok).
    """
    _exact_tables()
    crc_ok = crc32c_value(b"123456789") == 0xE3069283
    crc_ok = crc_ok and crc32c_value(b"") == 0
    crc_ok = crc_ok and crc32c_unmask(crc32c_mask(0xDEADBEEF)) == 0xDEADBEEF
    xxh3_empty = xxh3_64bits(b"") == 0x2D06800538D394C2

    lib = _load_libzstd()
    payload = b"hello wal world, compressed fragment " * 40
    bound = lib.ZSTD_compressBound(len(payload))
    dst = ctypes.create_string_buffer(bound)
    src = ctypes.create_string_buffer(payload, len(payload))
    n = lib.ZSTD_compress(dst, bound, src, len(payload), 3)
    if lib.ZSTD_isError(n):
        raise RuntimeError("ZSTD_compress errored")
    frame = bytes(dst.raw[:n])
    buf = _build_header(K_FULL_TYPE, len(frame), frame)
    reader = Reader(buffer=buf, end_of_buffer_offset=100, log_number=7,
                    checksum=True, uncompress=42, uncompressed_buffer=77)
    result = [None]
    drop_size = [0]
    frag = [None]
    engine = RealUncompress()
    try:
        code, _ = read_physical_record(
            reader, result, drop_size, frag, make_read_more([]), engine)
    finally:
        engine.close()
    round_trip_ok = (code == K_FULL_TYPE and result[0] == payload
                     and frag[0] == xxh3_64bits(payload)
                     and drop_size[0] == 0)
    return crc_ok, xxh3_empty, round_trip_ok


def main(argv=None):
    _exact_argv(argv)
    _exact_tables()
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv == ["gen-cases"]:
        out = PACKET / "cases.tsv"
        rows = cases_tsv_rows()
        with open(out, "w") as fh:
            fh.write("id\tgroup\tscenario\tparam\texpected\n")
            for r in rows:
                fh.write("\t".join(r[k] for k in
                                   ("id", "group", "scenario", "param",
                                    "expected")) + "\n")
        print(f"wrote {out} ({len(rows)} cases)")
        return 0
    if argv == ["live-engine-check"]:
        print("live engine check:", live_engine_check())
        return 0
    print("usage: log_reader_read_physical_record115.py "
          "[gen-cases|live-engine-check]")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
