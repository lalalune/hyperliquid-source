"""Model of the node #115 XXH3 one-shot short branches with a caller secret
and with a seed: ROCKSDB_XXH3_64bits_withSecret (0x61db940) and
ROCKSDB_XXH3_64bits_withSeed (0x61dc0c0).

Both entry points are the public XXH3_64bits one-shot with the seed folded
into the secret instead of a custom-secret array: withSecret runs the
len_0to16 branches with (caller secret, seed 0); withSeed runs them with
(the default 192-byte secret, seed). Only lengths 0..16 are modelled here,
the same scope as the default-secret short branches reconstructed for the
type-4 arm of ComputeBuiltinChecksumWithLastByte (0x616bd60); the
17..128, 129..240 and >240 branches delegate to the len_17to128 /
len_129to240 / hashLong helpers and are out of scope for this packet.

What the disassembly pins, per branch (seed is the withSeed argument;
withSecret always uses seed 0):

- len 0: XXH64_avalanche(seed ^ (secret[56:64] ^ secret[64:72])).
  withSeed folds the two default-secret words into the immediate
  0x8726f9105dc21ddc (verified: kSecret words 7 and 8 xor to it).
- len 1..3: combined = data[len-1] | data[0]<<16 | len<<8 | data[len>>1]<<24;
  bitflip = (read32(secret) ^ read32(secret+4)) + seed;
  XXH64_avalanche(combined ^ bitflip). withSeed folds the word xor into
  the immediate 0x87275a9b (verified against kSecret word 0).
- len 4..8: seed ^= swap32(seed as u32) << 32 (the public len_4to8 seed
  transform, confirmed against the published xxh3.h source after an
  early draft misread the packing); input64 = read32(data+len-4) +
  (read32(data) << 32); bitflip = (read64(secret+8) ^ read64(secret+16))
  - seed; rrmxmx(input64 ^ bitflip, len). withSeed folds the secret-word
  xor into the immediate 0xc73ab174c5ecd5a2 (verified: kSecret words 1
  and 2 xor to it).
- len 9..16: bitflip1 = (secret[24] ^ secret[32]) + seed;
  bitflip2 = (secret[40] ^ secret[48]) - seed; lo = read64(data) ^
  bitflip1; hi = read64(data+len-8) ^ bitflip2;
  XXH3_avalanche(len + bswap64(lo) + hi + mul128_fold64(lo, hi)).
  withSeed folds the word xors into the immediates 0x6782737bea4239b9
  (+ seed) and 0xaf56bc3b0996523a (- seed), both verified against the
  default secret words. The withSecret body reads the same four secret
  offsets (0x18/0x20 and 0x28/0x30) from its caller-supplied secret.

The 4th argument of withSecret (secretSize) is not read on the len<=16
path; it is only carried into the >240 hashLong path. No minimum-size
check is visible on the short path.

Grounding: the generator authenticates work/hl-node-115.bin against the
provenance digest, hashes both function bodies (file offset VA-0x1000
for .text) against the vendor-census targets, and byte-compares the
192-byte default secret at file offset 0x97ec80 (.rodata, file offset
== VA) against the published xxHash kSecret. The 2,400 deterministic
cases compare this transliteration against an independent reference
written from the published xxh3.h formulas; the published anchors
XXH3_64bits(b"", 0) = 0x2d06800538d394c2 and XXH3_64bits(b"a", 0) =
0xe6c632b61e964e1f are checked for both entry points with the default
secret / seed 0.
"""

import argparse
import hashlib
import json
import random
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BINARY = ROOT / "artifacts" / "node" / "115" / "hl-node"
ARTIFACT_DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

M64 = (1 << 64) - 1
M32 = (1 << 32) - 1
PRIME64_1 = 0x9E3779B185EBCA87
PRIME64_2 = 0xC2B2AE3D27D4EB4F
PRIME64_3 = 0x165667B19E3779F9
PRIME_MX1 = 0x165667919E3779F9
PRIME_MX2 = 0x9FB21C651E98DF25

# Published xxHash default secret (192 bytes, xxh3.h kSecret). The binary
# slice at file offset 0x97ec80 is byte-compared against this constant.
KSECRET = bytes.fromhex(
    "b8fe6c3923a44bbe7c01812cf721ad1c"
    "ded46de9839097db7240a4a4b7b3671f"
    "cb79e64eccc0e578825ad07dccff7221"
    "b8084674f743248ee03590e6813a264c"
    "3c2852bb91c300cb88d0658b1b532ea3"
    "71644897a20df94e3819ef46a9deacd8"
    "a8fa763fe39c343ff9dcbbc7c70b4f1d"
    "8a51e04bcdb45931c89f7ec9d9787364"
    "eac5ac8334d3ebc3c581a0fffa1363eb"
    "170ddd51b7f0da49d316552629d4689e"
    "2b16be587d47a1fc8ff8b8d17ad031ce"
    "45cb3a8f95160428afd7fbcabb4b407e"
)

FUNCTIONS = [
    ("withSecret", 0x61DB940, 0x61DC0BC,
     "af7eebcfc41edea9d250273df385394d8ab58bb4a3bca1d9acae4e3e545ada58"),
    ("withSeed", 0x61DC0C0, 0x61DC401,
     "781a95efaa091e8581fa6cc2cda7770a5b3aa356678e40a07f33ec7922fd088f"),
]
KSECRET_VA = 0x97EC80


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
    _exact_str(ARTIFACT_DIGEST, "artifact digest")
    _exact_path(BINARY, "binary")
    _exact_list(FUNCTIONS, "functions")
    _exact_pinned(FUNCTIONS, "functions")
    _exact_bytes(KSECRET, "ksecret")
    _exact_int(KSECRET_VA, "ksecret va", 1 << 512, -(1 << 512))
    _exact_int(M32, "m32", 1 << 512, -(1 << 512))
    _exact_int(M64, "m64", 1 << 512, -(1 << 512))
    _exact_int(PRIME64_1, "prime64 1", 1 << 512, -(1 << 512))
    _exact_int(PRIME64_2, "prime64 2", 1 << 512, -(1 << 512))
    _exact_int(PRIME64_3, "prime64 3", 1 << 512, -(1 << 512))
    _exact_int(PRIME_MX1, "prime mx1", 1 << 512, -(1 << 512))
    _exact_int(PRIME_MX2, "prime mx2", 1 << 512, -(1 << 512))
    _exact_path(ROOT, "root")

def _u64(buf, off):
    _exact_image_data(buf, "buf")
    _exact_int(off, "off", 1 << 512, -(1 << 512))
    return struct.unpack_from("<Q", buf, off)[0]


def _u32(buf, off):
    _exact_image_data(buf, "buf")
    _exact_int(off, "off", 1 << 512, -(1 << 512))
    return struct.unpack_from("<I", buf, off)[0]


def _rotl64(x, r):
    _exact_int(x, "x", 1 << 512, -(1 << 512))
    _exact_int(r, "r", 1 << 512, -(1 << 512))
    return ((x << r) | (x >> (64 - r))) & M64


def _bswap64(x):
    _exact_int(x, "x", 1 << 512, -(1 << 512))
    return struct.unpack("<Q", struct.pack(">Q", x))[0]


def _swap32(x):
    _exact_int(x, "x", 1 << 512, -(1 << 512))
    return struct.unpack("<I", struct.pack(">I", x & M32))[0]


def _mul128_fold64(a, b):
    _exact_int(a, "a", 1 << 512, -(1 << 512))
    _exact_int(b, "b", 1 << 512, -(1 << 512))
    p = a * b
    return (p & M64) ^ (p >> 64)


def _xxh64_avalanche(h):
    _exact_int(h, "h", 1 << 512, -(1 << 512))
    h &= M64
    h ^= h >> 33
    h = (h * PRIME64_2) & M64
    h ^= h >> 29
    h = (h * PRIME64_3) & M64
    h ^= h >> 32
    return h


def _xxh3_avalanche(h):
    _exact_int(h, "h", 1 << 512, -(1 << 512))
    h &= M64
    h ^= h >> 37
    h = (h * PRIME_MX1) & M64
    h ^= h >> 32
    return h


def _rrmxmx(h, length):
    _exact_int(h, "h", 1 << 512, -(1 << 512))
    _exact_int(length, "length", 1 << 512, -(1 << 512))
    h &= M64
    h ^= _rotl64(h, 49) ^ _rotl64(h, 24)
    h = (h * PRIME_MX2) & M64
    h ^= ((h >> 35) + length) & M64
    h = (h * PRIME_MX2) & M64
    h ^= h >> 28
    return h


# --- Transliteration: follows the disassembly op order. ---

def xxh3_with_secret(data, secret):
    """ROCKSDB_XXH3_64bits_withSecret(data, len, secret) for len <= 16."""
    _exact_image_data(data, "data")
    _exact_image_data(secret, "secret")
    _exact_tables()
    n = len(data)
    if n > 16:
        raise ValueError("len > 16 out of scope (delegates to len_17to128+ helpers)")
    if n == 0:
        return _xxh64_avalanche(_u64(secret, 56) ^ _u64(secret, 64))
    if n <= 3:
        combined = (data[n - 1] | (data[0] << 16) | (n << 8)
                    | (data[n >> 1] << 24))
        bitflip = _u32(secret, 0) ^ _u32(secret, 4)
        return _xxh64_avalanche(combined ^ bitflip)
    if n <= 8:
        input1 = _u32(data, 0)
        input2 = _u32(data, n - 4)
        input64 = (input2 + (input1 << 32)) & M64
        bitflip = _u64(secret, 8) ^ _u64(secret, 16)
        return _rrmxmx(input64 ^ bitflip, n)
    lo = _u64(data, 0) ^ (_u64(secret, 24) ^ _u64(secret, 32))
    hi = _u64(data, n - 8) ^ (_u64(secret, 40) ^ _u64(secret, 48))
    acc = (n + _bswap64(lo) + hi + _mul128_fold64(lo, hi)) & M64
    return _xxh3_avalanche(acc)


def xxh3_with_seed(data, seed):
    """ROCKSDB_XXH3_64bits_withSeed(data, len, seed) for len <= 16."""
    _exact_image_data(data, "data")
    _exact_int(seed, "seed", 1 << 512, -(1 << 512))
    _exact_tables()
    n = len(data)
    seed &= M64
    if n > 16:
        raise ValueError("len > 16 out of scope (delegates to len_17to128+ helpers)")
    if n == 0:
        return _xxh64_avalanche(seed ^ (_u64(KSECRET, 56) ^ _u64(KSECRET, 64)))
    if n <= 3:
        combined = (data[n - 1] | (data[0] << 16) | (n << 8)
                    | (data[n >> 1] << 24))
        bitflip = ((_u32(KSECRET, 0) ^ _u32(KSECRET, 4)) + seed) & M64
        return _xxh64_avalanche(combined ^ bitflip)
    if n <= 8:
        seed_t = (seed ^ (_swap32(seed) << 32)) & M64
        input1 = _u32(data, 0)
        input2 = _u32(data, n - 4)
        input64 = (input2 + (input1 << 32)) & M64
        bitflip = ((_u64(KSECRET, 8) ^ _u64(KSECRET, 16)) - seed_t) & M64
        return _rrmxmx(input64 ^ bitflip, n)
    bitflip1 = ((_u64(KSECRET, 24) ^ _u64(KSECRET, 32)) + seed) & M64
    bitflip2 = ((_u64(KSECRET, 40) ^ _u64(KSECRET, 48)) - seed) & M64
    lo = _u64(data, 0) ^ bitflip1
    hi = _u64(data, n - 8) ^ bitflip2
    acc = (n + _bswap64(lo) + hi + _mul128_fold64(lo, hi)) & M64
    return _xxh3_avalanche(acc)


# --- Independent reference: written from the published xxh3.h formulas. ---

def _ref_len_0to16(data, secret, seed):
    _exact_image_data(data, "data")
    _exact_image_data(secret, "secret")
    _exact_int(seed, "seed", 1 << 512, -(1 << 512))
    n = len(data)
    seed &= M64
    if n == 0:
        return _xxh64_avalanche(seed ^ (_u64(secret, 56) ^ _u64(secret, 64)))
    if n <= 3:
        combined = (data[n - 1] | (data[0] << 16) | (n << 8)
                    | (data[n >> 1] << 24))
        bitflip = ((_u32(secret, 0) ^ _u32(secret, 4)) + seed) & M64
        return _xxh64_avalanche(combined ^ bitflip)
    if n <= 8:
        seed2 = (seed ^ (_swap32(seed) << 32)) & M64
        input64 = (_u32(data, n - 4) + (_u32(data, 0) << 32)) & M64
        bitflip = ((_u64(secret, 8) ^ _u64(secret, 16)) - seed2) & M64
        return _rrmxmx(input64 ^ bitflip, n)
    bitflip1 = ((_u64(secret, 24) ^ _u64(secret, 32)) + seed) & M64
    bitflip2 = ((_u64(secret, 40) ^ _u64(secret, 48)) - seed) & M64
    lo = _u64(data, 0) ^ bitflip1
    hi = _u64(data, n - 8) ^ bitflip2
    acc = (n + _bswap64(lo) + hi + _mul128_fold64(lo, hi)) & M64
    return _xxh3_avalanche(acc)


def ref_with_secret(data, secret):
    _exact_image_data(data, "data")
    _exact_image_data(secret, "secret")
    return _ref_len_0to16(data, secret, 0)


def ref_with_seed(data, seed):
    _exact_image_data(data, "data")
    _exact_int(seed, "seed", 1 << 512, -(1 << 512))
    return _ref_len_0to16(data, KSECRET, seed)


# --- Binary grounding. ---

def _read_binary():
    blob = BINARY.read_bytes()
    if hashlib.sha256(blob).hexdigest() != ARTIFACT_DIGEST:
        raise ValueError("binary digest mismatch: %s" % BINARY)
    return blob


def verify_binary(blob):
    """Hash both bodies and byte-compare the default secret table."""
    _exact_image_data(blob, "blob")
    for name, start, end, target in FUNCTIONS:
        body = blob[start - 0x1000:end - 0x1000]
        got = hashlib.sha256(body).hexdigest()
        if got != target:
            raise ValueError("%s body hash mismatch: %s" % (name, got))
    secret = blob[KSECRET_VA:KSECRET_VA + 192]
    if secret != KSECRET:
        raise ValueError("default secret table mismatch at 0x%x" % KSECRET_VA)
    # Folded immediates in the withSeed body must equal the kSecret words.
    _, s0, e0, _ = FUNCTIONS[1]
    body = blob[s0 - 0x1000:e0 - 0x1000]
    for const in (0x6782737BEA4239B9, 0xAF56BC3B0996523A,
                  0xC73AB174C5ECD5A2, 0x8726F9105DC21DDC):
        if struct.pack("<Q", const) not in body:
            raise ValueError("folded immediate %016x not in withSeed body" % const)
    if struct.pack("<I", 0x87275A9B) not in body:
        raise ValueError("folded immediate 87275a9b not in withSeed body")
    return True


# --- Deterministic cases. ---

def generate_cases():
    _exact_tables()
    rng = random.Random(0x11561DB9)
    secrets = [KSECRET]
    for _ in range(7):
        secrets.append(bytes(rng.randrange(256) for _ in range(192)))
    seeds = [0, 1, 2, PRIME64_1, 0xFFFFFFFFFFFFFFFF, 0x123456789ABCDEF0]
    for _ in range(6):
        seeds.append(rng.getrandbits(64))
    cases = []
    for i in range(2400):
        length = i % 17
        if i < 34:
            if length == 0:
                data = b""
            elif i % 4 == 0:
                data = bytes(length)
            elif i % 4 == 1:
                data = b"\xff" * length
            elif i % 4 == 2:
                data = bytes((j * 7 + 3) & 0xFF for j in range(length))
            else:
                data = bytes(rng.randrange(256) for _ in range(length))
        else:
            data = bytes(rng.randrange(256) for _ in range(length))
        if i % 2 == 0:
            secret = secrets[(i // 2) % len(secrets)]
            cases.append({"function": "withSecret", "length": length,
                          "input_hex": data.hex(),
                          "secret_id": "kSecret" if secret is KSECRET else "rand%d" % ((i // 2) % len(secrets)),
                          "secret_hex": secret.hex(),
                          "expected_hex": "%016x" % xxh3_with_secret(data, secret)})
        else:
            seed = seeds[(i // 2) % len(seeds)]
            cases.append({"function": "withSeed", "length": length,
                          "input_hex": data.hex(),
                          "seed_hex": "%016x" % seed,
                          "expected_hex": "%016x" % xxh3_with_seed(data, seed)})
    return cases


def verify():
    blob = _read_binary()
    verify_binary(blob)
    cases = generate_cases()
    mismatches = 0
    for case in cases:
        data = bytes.fromhex(case["input_hex"])
        if case["function"] == "withSecret":
            got = xxh3_with_secret(data, bytes.fromhex(case["secret_hex"]))
            ref = ref_with_secret(data, bytes.fromhex(case["secret_hex"]))
        else:
            seed = int(case["seed_hex"], 16)
            got = xxh3_with_seed(data, seed)
            ref = ref_with_seed(data, seed)
        if got != ref or ("%016x" % got) != case["expected_hex"]:
            mismatches += 1
    checks = {
        "withSecret(b'', kSecret)": "%016x" % xxh3_with_secret(b"", KSECRET),
        "withSecret(b'a', kSecret)": "%016x" % xxh3_with_secret(b"a", KSECRET),
        "withSeed(b'', 0)": "%016x" % xxh3_with_seed(b"", 0),
        "withSeed(b'a', 0)": "%016x" % xxh3_with_seed(b"a", 0),
        "withSeed(b'abc', 0)": "%016x" % xxh3_with_seed(b"abc", 0),
        "withSeed(b'123456789', 0)": "%016x" % xxh3_with_seed(b"123456789", 0),
    }
    published = {"withSecret(b'', kSecret)": "2d06800538d394c2",
                 "withSecret(b'a', kSecret)": "e6c632b61e964e1f",
                 "withSeed(b'', 0)": "2d06800538d394c2",
                 "withSeed(b'a', 0)": "e6c632b61e964e1f"}
    for key, want in published.items():
        if checks[key] != want:
            raise ValueError("published anchor mismatch: %s = %s" % (key, checks[key]))
    print("%d cases agree (%d mismatches)" % (len(cases), mismatches))
    for key, value in checks.items():
        print("  %s = 0x%s" % (key, value))
    return mismatches


def main():
    _exact_tables()
    parser = argparse.ArgumentParser()
    parser.add_argument("--verify", action="store_true")
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    if args.verify:
        raise SystemExit(1 if verify() else 0)
    if args.out is not None:
        blob = _read_binary()
        verify_binary(blob)
        cases = generate_cases()
        mismatches = 0
        for case in cases:
            data = bytes.fromhex(case["input_hex"])
            if case["function"] == "withSecret":
                ref = ref_with_secret(data, bytes.fromhex(case["secret_hex"]))
            else:
                ref = ref_with_seed(data, int(case["seed_hex"], 16))
            if ("%016x" % ref) != case["expected_hex"]:
                mismatches += 1
        result = {
            "artifact": "node115",
            "artifact_sha256": ARTIFACT_DIGEST,
            "functions": [
                {"name": name, "start": "0x%x" % s, "end": "0x%x" % e,
                 "body_sha256": t, "scope": "length 0..16 only"}
                for name, s, e, t in FUNCTIONS
            ],
            "cases": cases,
            "total_cases": len(cases),
            "mismatches": mismatches,
            "check_values": {
                "withSecret(b'', kSecret)": "%016x" % xxh3_with_secret(b"", KSECRET),
                "withSecret(b'a', kSecret)": "%016x" % xxh3_with_secret(b"a", KSECRET),
                "withSeed(b'', 0)": "%016x" % xxh3_with_seed(b"", 0),
                "withSeed(b'a', 0)": "%016x" % xxh3_with_seed(b"a", 0),
                "withSeed(b'abc', 0)": "%016x" % xxh3_with_seed(b"abc", 0),
                "withSeed(b'123456789', 0)": "%016x" % xxh3_with_seed(b"123456789", 0),
            },
        }
        args.out.mkdir(parents=True, exist_ok=True)
        (args.out / "result.json").write_text(json.dumps(result, indent=1) + "\n")
        print("wrote %s (%d cases, %d mismatches)"
              % (args.out / "result.json", len(cases), mismatches))
        raise SystemExit(1 if mismatches else 0)
    parser.print_help()
    raise SystemExit(2)


if __name__ == "__main__":
    main()
