"""Python model of RE-001 remaining per-thread LCG-seed consumers (node #115).

Models the behaviour pinned by research/work-items/
RE-001-other-picker-seed-consumers-115/ from the digest-verified work
binary (SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

Open PR #3613 (RE-001-statistics-shard-record-115) established the
17-site census of the per-thread LCG seed (0x61c4080): 3 sites in the
StatisticsImpl record slots, and 14 elsewhere. Seven of those 14
were pinned by later packets (the tombstone factory 0x5f0a9c0 in the
merged RE-001-range-tombstone-cache-115 packet, the shard refresh
0x605e170 in the merged RE-001-shard-refresh-605e170-115 packet, the
hash-index insert 0x605f340 in the merged
RE-001-chain-histogram-snapshot-115 / RE-001-hashlinklist-insert-115
packets, the slot claim 0x61c1e10 in the merged
RE-001-zstd-decompress-cache-115 packet). This model covers the
remaining 10 sites in 9 host routines: what each host does with the
advanced seed value.

The seed word itself is a model input (its initial value is the
_Hash_bytes of pthread_self, pinned in #3613). Every derivation below
advances the word once with the same mersenne fold the binary uses
in all ten sites, then derives one bounded random value from it:

* oneshot builders 0x5f6b000 / 0x5f999d0: the 1-in-1024 sample flag
  (seed & 0x3ff) == 0x133, stored at LevelIterator record +0x90.
* flag wait 0x5fca940: the 1-in-256 skip flag (seed & 0xff) == 0.
* SkipListRep slot 0 (0x6063150): a geometric height draw by
  rejection sampling against this+0x14, capped at min(count, 32).
* randomised descent 0x6066b80: once per level, index = seed % n.
* SkipListRep slot 14 (0x6066f20): per iteration, index =
  seed % remaining_nodes; a hit needs index < remaining_count.
* ZSTD gate 0x60e5610: run the CCtx setup only when seed % N == 0.
* bitmap-node ctor 0x60f4a00: node+0x20 = seed % count, plus a
  log2-derived byte at node+0x10.
* sample-flag ctor 0x616f960: the 1-in-1024 flag at this+0x1e0.
"""

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

LCG_MULTIPLIER = 0x41A7
MERSENNE_MODULUS = 0x7FFFFFFF
SAMPLE_MAGIC_1024 = 0x133
SAMPLE_MASK_1024 = 0x3FF
SAMPLE_MASK_256 = 0xFF

# The Rust source-path pointer stored at LevelIterator record +0xb8
# and +0x100 (see records.json literals): the byte at the pointer is
# 0x00 and the path string begins one byte later, at 0x4376fe.
ONESHOT_PATH_POINTER = 0x4376FD
ONESHOT_PATH_STRING = ("/home/ubuntu/hl/code_Mainnet/z_vendor/"
                       "futures-channel/src/oneshot.rs")

# LevelIterator record (0x118 bytes, vtable 0x64cce30) layout fields
# pinned by the 0x5f6b000 / 0x5f999d0 builders.
LEVELITER_VTABLE = 0x64CCE30
LEVELITER_RECORD_SIZE = 0x118
LEVELITER_SAMPLE_FLAG_OFFSET = 0x90
LEVELITER_PREDICATE_OFFSET = 0x92
LEVELITER_STATS_RECORD_OFFSET = 0x88
LEVELITER_PATH_OFFSETS = (0xB8, 0x100)
# Fixed record fields (corrected after slopbot's limited review on
# PR #4156): +0x70 is movabs $0xffffffffffffff (0x00ffffffffffffff,
# 56-bit, NOT -1) in both builders; +0xc8 is u16 0x100 in both;
# +0x93 differs per builder -- the builder stores the 6th argument's
# low byte (r9b), the lookup stores u16 0x100 (low byte 0x00);
# +0x94 is byte 1 in the builder and the high byte of that u16 in
# the lookup.
LEVELITER_PLUS_0X70 = 0x00FFFFFFFFFFFFFF
LEVELITER_PLUS_0XC8 = 0x100

# The constant descriptor at 0x459a38 used by the bitmap-node ctor:
# low u32 4, high u32 32 (the divisor for the bitmap word count).
NODE_DESCRIPTOR = (4, 32)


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



def _exact_tables():
    _exact_str(DIGEST, "digest")
    _exact_int(LCG_MULTIPLIER, "lcg multiplier", 1 << 64, -(1 << 63))
    _exact_tuple(LEVELITER_PATH_OFFSETS, "leveliter path offsets")
    _exact_pinned(LEVELITER_PATH_OFFSETS, "leveliter path offsets")
    _exact_int(LEVELITER_PLUS_0X70, "leveliter plus 0x70", 1 << 64, -(1 << 63))
    _exact_int(LEVELITER_PLUS_0XC8, "leveliter plus 0xc8", 1 << 64, -(1 << 63))
    _exact_int(LEVELITER_PREDICATE_OFFSET, "leveliter predicate offset", 1 << 64, -(1 << 63))
    _exact_int(LEVELITER_RECORD_SIZE, "leveliter record size", 1 << 64, -(1 << 63))
    _exact_int(LEVELITER_SAMPLE_FLAG_OFFSET, "leveliter sample flag offset", 1 << 64, -(1 << 63))
    _exact_int(LEVELITER_STATS_RECORD_OFFSET, "leveliter stats record offset", 1 << 64, -(1 << 63))
    _exact_int(LEVELITER_VTABLE, "leveliter vtable", 1 << 64, -(1 << 63))
    _exact_int(MERSENNE_MODULUS, "mersenne modulus", 1 << 64, -(1 << 63))
    _exact_tuple(NODE_DESCRIPTOR, "node descriptor")
    _exact_pinned(NODE_DESCRIPTOR, "node descriptor")
    _exact_int(ONESHOT_PATH_POINTER, "oneshot path pointer", 1 << 64, -(1 << 63))
    _exact_str(ONESHOT_PATH_STRING, "oneshot path string")
    _exact_int(SAMPLE_MAGIC_1024, "sample magic 1024", 1 << 64, -(1 << 63))
    _exact_int(SAMPLE_MASK_1024, "sample mask 1024", 1 << 64, -(1 << 63))
    _exact_int(SAMPLE_MASK_256, "sample mask 256", 1 << 64, -(1 << 63))
    _exact_int(_MASK64, " mask64", 1 << 64, -(1 << 63))
    _exact_int(_MURMUR_M, " murmur m", 1 << 64, -(1 << 63))
    _exact_int(_MURMUR_R, " murmur r", 1 << 64, -(1 << 63))

def _exact(value, name, mask=(1 << 64) - 1):
    _exact_str(name, "name")
    _exact_int(mask, "mask", 1 << 128, -(1 << 128))
    # A native field read exactly: bool/float spellings never
    # alias, wide values wrap to the field width.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask


def _count(value, name):
    _exact_str(name, "name")
    # A divisor/count the native code divides or indexes by:
    # exact and positive, never a zero-division or a negative
    # Python modulo.
    if type(value) is not int or value <= 0:
        raise ValueError("%s must be an exact positive count" % name)
    return value


def _bytes(value, name):
    _exact_str(name, "name")
    if type(value) not in (bytes, bytearray, memoryview):
        raise ValueError("value must be exact bytes-like")
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if isinstance(value, memoryview):
        try:
            return value.cast("B").tobytes()
        except (TypeError, ValueError):
            raise ValueError("%s must be a contiguous byte buffer" % name)
    raise ValueError("%s must be a bytes-like buffer" % name)


# ---------------------------------------------------------------------------
# The shared advance: seed = seed * 0x41a7 mod 0x7fffffff (mersenne fold)
# ---------------------------------------------------------------------------

def mersenne_step(seed):
    """Advance the per-thread seed exactly as the binary does.

    Every host inlines the same sequence: t = seed * 0x41a7 (64-bit);
    low = t & 0x7fffffff; high = t >> 31; s = low + high (32-bit add);
    if the add sets the sign flag (s >= 2**31), s -= 0x7fffffff.
    The result is always in [0, 0x7fffffff]. Note the edge: when
    low + high == 0x7fffffff exactly, the sign flag is clear and the
    step keeps 0x7fffffff (the mathematical mod would give 0); that
    input is a single 31-bit value and never arises from the seed
    getter's range in practice, but the model follows the instructions.
    """
    _exact_int(seed, "seed", 1 << 128, -(1 << 128))
    t = (_exact(seed, "seed", 0xFFFFFFFF) * LCG_MULTIPLIER) \
        & ((1 << 64) - 1)
    low = t & MERSENNE_MODULUS
    high = t >> 31
    s = (low + high) & 0xFFFFFFFF
    if s & 0x80000000:
        s = (s - MERSENNE_MODULUS) & 0xFFFFFFFF
    return s


def seed_init(pthread_self_bytes):
    """The seed getter's first-use rule (0x61c4080, pinned in #3613).

    Kept here only as the input contract: the first use computes
    _Hash_bytes(&pthread_self, 8, 0xc70f6907) & 0x7fffffff, or 1 when
    that is 0. The derivations below take the current seed word as
    their input; this helper documents where it comes from.
    """
    _exact_tables()
    pthread_self_bytes = _bytes(pthread_self_bytes, "pthread_self bytes")
    if len(pthread_self_bytes) != 8:
        raise ValueError("pthread_self is one qword (8 bytes)")
    return _hash_bytes(pthread_self_bytes, 0xC70F6907) & MERSENNE_MODULUS or 1


_MURMUR_M = 0xC6A4A7935BD1E995
_MURMUR_R = 47
_MASK64 = (1 << 64) - 1


def _hash_bytes(data, seed):
    """libstdc++ _Hash_bytes (MurmurHash64A); reused from #3613."""
    _exact_int(seed, "seed", 1 << 128, -(1 << 128))
    data = _bytes(data, "hash data")
    seed = _exact(seed, "hash seed")
    h = (seed ^ ((len(data) * _MURMUR_M) & _MASK64)) & _MASK64
    nblocks = len(data) // 8
    for i in range(nblocks):
        k = int.from_bytes(data[i * 8:(i + 1) * 8], "little")
        k = (k * _MURMUR_M) & _MASK64
        k ^= (k >> _MURMUR_R) & _MASK64
        k = (k * _MURMUR_M) & _MASK64
        h ^= k
        h = (h * _MURMUR_M) & _MASK64
    tail = data[nblocks * 8:]
    if tail:
        # _Hash_bytes folds the tail little-endian into the low bytes.
        h ^= int.from_bytes(tail, "little")
        h = (h * _MURMUR_M) & _MASK64
    h ^= (h >> _MURMUR_R) & _MASK64
    h = (h * _MURMUR_M) & _MASK64
    h ^= (h >> _MURMUR_R) & _MASK64
    return h


# ---------------------------------------------------------------------------
# 0x6063150: SkipListRep slot 0, geometric height draw
# ---------------------------------------------------------------------------

def height_draw(seed, bound, count):
    """Draw a skiplist height the way 0x6063150 does.

    Returns (height, new_seed, advances). Tries start at 1; each try
    advances the seed once and stops at the first seed >= bound (a
    seed < bound takes the `jb` at 0x60631c2 and redraws). The
    height is the try number, capped at min(count, 32): when
    tries + 1 == count the draw exhausts with height = count; when
    tries + 1 == 32 it caps at 32. When count <= 1 the seed is not
    advanced and the height is 1 (the thread-seed getter at 0x6063165
    is still called first). The byte offset of the height slot
    in the node is (height - 1) * 8.
    """
    _exact_int(seed, "seed", 1 << 128, -(1 << 128))
    _exact_int(count, "count", 1 << 128, -(1 << 128))
    _exact_tables()
    seed = _exact(seed, "seed", 0xFFFFFFFF)
    if type(count) is not int:
        raise ValueError("count must be an exact integer")
    if count <= 1:
        # bound is unread on the no-advance arm.
        return (1, seed, 0)
    bound = _exact(bound, "bound", 0xFFFFFFFF)
    tries = 1
    cur = seed
    while True:
        cur = mersenne_step(cur)
        if cur >= bound:
            return (tries, cur, tries)
        if tries + 1 == count:
            return (count, cur, tries)
        if tries + 1 == 32:
            return (32, cur, tries)
        tries += 1


def height_byte_offset(height):
    """Byte offset of the height slot: (height - 1) * 8."""
    _exact_int(height, "height", 1 << 128, -(1 << 128))
    _exact_tables()
    if type(height) is not int or not 1 <= height <= 32:
        raise ValueError("height must be an exact count 1..32")
    return (height - 1) * 8


# ---------------------------------------------------------------------------
# 0x6066b80: randomised skiplist descent, one advance per level
# ---------------------------------------------------------------------------

def descent_pick(seed, n):
    """One level of the randomised descent: advance once, index = seed % n.

    Returns (new_seed, index). n is the number of 8-byte entries in
    the current level's array, computed by the host as
    (array_end - array_base) / 8.
    """
    _exact_int(seed, "seed", 1 << 128, -(1 << 128))
    _exact_int(n, "n", 1 << 128, -(1 << 128))
    _exact_tables()
    n = _count(n, "level entry count")
    cur = mersenne_step(seed)
    return (cur, cur % n)


# ---------------------------------------------------------------------------
# 1-in-1024 / 1-in-256 sample flags
# ---------------------------------------------------------------------------

def sample_flag_1024(seed):
    """(new_seed, flag) with flag = ((step(seed) & 0x3ff) == 0x133).

    Used by 0x5f6b000 (record+0x90, and the index-0 list-bump gate),
    0x5f999d0 (record+0x90) and 0x616f960 (this+0x1e0).
    """
    _exact_int(seed, "seed", 1 << 128, -(1 << 128))
    _exact_tables()
    cur = mersenne_step(seed)
    return (cur, (cur & SAMPLE_MASK_1024) == SAMPLE_MAGIC_1024)


def sample_flag_256(seed):
    """(new_seed, skip) with skip = ((step(seed) & 0xff) == 0).

    Used by the flag wait 0x5fca940: skip selects the slow timed-wait
    adjustment path.
    """
    _exact_int(seed, "seed", 1 << 128, -(1 << 128))
    _exact_tables()
    cur = mersenne_step(seed)
    return (cur, (cur & SAMPLE_MASK_256) == 0)


# ---------------------------------------------------------------------------
# 0x6066f20: SkipListRep slot 14, random-index sampler
# ---------------------------------------------------------------------------

def sampler_step(seed, remaining_nodes, remaining_count):
    """One sampler iteration: advance once, index = seed % remaining_nodes.

    Returns (new_seed, index, hit) where hit is index < remaining_count.
    On a hit the host hash-looks the sampled node up and decrements
    remaining_count; it loops while remaining_count != 0.
    """
    _exact_int(seed, "seed", 1 << 128, -(1 << 128))
    _exact_int(remaining_nodes, "remaining_nodes", 1 << 128, -(1 << 128))
    _exact_int(remaining_count, "remaining_count", 1 << 128, -(1 << 128))
    _exact_tables()
    remaining_nodes = _count(remaining_nodes, "remaining nodes")
    if type(remaining_count) is not int or remaining_count < 0:
        raise ValueError("remaining count must be an exact count")
    cur = mersenne_step(seed)
    index = cur % remaining_nodes
    return (cur, index, index < remaining_count)


# ---------------------------------------------------------------------------
# 0x60e5610: ZSTD CCtx-create gate
# ---------------------------------------------------------------------------

def zstd_gate(seed, divisor):
    """(new_seed, run) with run = (step(seed) % divisor) == 0.

    The heavy ZSTD CCtx setup runs only when the gate is true; the
    divisor is *(arg2+0x20). A divisor of 1 always runs.
    """
    _exact_int(seed, "seed", 1 << 128, -(1 << 128))
    _exact_int(divisor, "divisor", 1 << 128, -(1 << 128))
    _exact_tables()
    divisor = _count(divisor, "divisor")
    cur = mersenne_step(seed)
    return (cur, cur % divisor == 0)


# ---------------------------------------------------------------------------
# 0x60f4a00: bitmap-node ctor
# ---------------------------------------------------------------------------

def log2_byte(count):
    """The node+0x10 byte: 0 when count < 2, else floor(log2(count >> 1)) + 1."""
    _exact_int(count, "count", 1 << 128, -(1 << 128))
    _exact_tables()
    count = _exact(count, "count")
    if count < 2:
        return 0
    return (count >> 1).bit_length()


def bitmap_start(seed, count):
    """(new_seed, start_index, log2_byte) for the bitmap node.

    start_index = step(seed) % count lands at node+0x20, where count
    is the rdx argument; the log2 byte lands at node+0x10 and is
    derived from the same count. The bitmap word count is a separate
    computation over *(this+0x30) -- see bitmap_word_count.
    """
    _exact_int(seed, "seed", 1 << 128, -(1 << 128))
    _exact_int(count, "count", 1 << 128, -(1 << 128))
    _exact_tables()
    count = _count(count, "bitmap count")
    cur = mersenne_step(seed)
    return (cur, cur % count, log2_byte(count))


def bitmap_word_count(table_count):
    """Number of u32 bitmap words for the node.

    ((table_count - 1) >> log2_byte) // 32 + 1, where table_count is
    *(this+0x30) (not the rdx argument used for the seed modulus) and
    32 is the descriptor's high u32 at 0x459a38.
    """
    _exact_int(table_count, "table_count", 1 << 128, -(1 << 128))
    _exact_tables()
    table_count = _count(table_count, "table count")
    shift = log2_byte(table_count)
    return ((table_count - 1) >> shift) // NODE_DESCRIPTOR[1] + 1


# ---------------------------------------------------------------------------
# LevelIterator record (0x5f6b000 / 0x5f999d0 builders)
# ---------------------------------------------------------------------------

def level_record(shard_index, predicate, sample_flag, stats_record,
                 entry_ptr, arg2, arg3, cleanable_ptr, next_ptr):
    """Build the 0x118-byte LevelIterator record as a field map.

    Only the fields the seed hosts pin are modelled: the vtable, the
    per-shard statistics record pointer at +0x88, the sample flag at
    +0x90, the predicate result at +0x92, the entry pointer at +0x98,
    the shard index at +0xa0, and the oneshot path pointer at +0xb8
    and +0x100. The remaining fields are zero except +0x91 = 3,
    +0x70 = 0x00ffffffffffffff, +0xc8 = u16 0x100, +0x94 = 1 and
    +0x80 = &this+0x1118 (recorded symbolically here); +0x93 is
    per-builder, see level_record_flag_byte.
    """
    _exact_tables()
    # Pointer/shard fields are qwords; the +0x90/+0x92 flags are
    # bytes (bool is their 0/1 spelling).
    def flag(value, name):
        if type(value) is bool:
            return value
        return _exact(value, name, 0xFF) != 0
    return {
        "vtable": LEVELITER_VTABLE,
        "size": LEVELITER_RECORD_SIZE,
        "cleanable": _exact(cleanable_ptr, "cleanable pointer"),
        "stats_record": _exact(stats_record, "stats record pointer"),
        "sample_flag": flag(sample_flag, "sample flag"),
        "predicate": flag(predicate, "predicate"),
        "entry_ptr": _exact(entry_ptr, "entry pointer"),
        "shard_index": _exact(shard_index, "shard index"),
        "path_pointer": ONESHOT_PATH_POINTER,
        "arg2": _exact(arg2, "arg2"),
        "arg3": _exact(arg3, "arg3"),
        "next_ptr": _exact(next_ptr, "next pointer"),
    }


def level_record_flag_byte(builder, sixth_arg_byte=None):
    """The LevelIterator record byte at +0x93, which differs per builder.

    The builder 0x5f6b000 stores the 6th argument's low byte (r9b,
    via r12b); the lookup 0x5f999d0 stores u16 0x100 at +0x93, so
    the byte is 0x00 and +0x94 is 0x01 as its high byte. `builder`
    is "builder" or "lookup".
    """
    _exact_str(builder, "builder")
    _exact_tables()
    if builder == "builder":
        if sixth_arg_byte is None:
            raise ValueError("builder needs the 6th argument byte")
        return _exact(sixth_arg_byte, "sixth argument byte", 0xFF)
    if builder == "lookup":
        # The sixth argument is unread on the lookup arm.
        return 0x00
    raise ValueError("unknown builder %r" % (builder,))
