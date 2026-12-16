"""Model of the TableCache range-tombstone consultation pinned by
RE-001-tablecache-tombstone-consumers-115 (node #115).

Two consumers consult the fragmented range tombstones through the
same shared update:

* ``TableCache::UpdateRangeTombstoneSeqnums`` (0x5f3d4f0): loops over
  a level range and, for every level whose bit is CLEAR in the
  combined mask, asks the fragmented iterator for the max covering
  tombstone seqnum and raises the cached max.
* ``TableCache::Get`` (0x5f40070): before the table lookup, gates on
  the cached max slot, the +0x35 skip flag and the slot-0x18
  canonical, then performs the same raise-and-refresh once.

The callee ``MaxCoveringTombstoneSeqnum`` (0x5f32900) is #3900's
ground and is modelled here by contract: seek the covering
tombstone, return 0 when invalid / at the range end / when the
fragment start key is greater than the key, else the seqnum at the
positioned pointer. The key-array entry identity (fragment start
key vs end key vs timestamp key) is open in #3900 and stays open
here: the model carries the Slice, it does not name it.
"""

NULL_STUB = "null_stub_0x5eba930"

MASK64 = (1 << 64) - 1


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
    _exact_int(MASK64, "mask64", 1 << 512, -(1 << 512))
    _exact_str(NULL_STUB, "null stub")

def _qword(value, label):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(label, "label")
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % label)
    return value & MASK64

# The slot-0x18 canonical (the null-returning stub). A table reader
# whose slot 0x18 is this stub has no range tombstones to consult:
# CuckooTableReader (vtable 0x64d5e90) and PlainTableReader (vtable
# 0x64d6750) both install it. BlockBasedTable overrides the slot.


class Fragment:
    """One range-tombstone fragment: [start_key, end_key) with seqnums
    sorted DESCENDING and one 16-byte Slice entry per seqnum in the
    parallel key array."""

    def __init__(self, start_key, end_key, seqnums, key_entries):
        if type(start_key) is bool or type(start_key) is float or (isinstance(start_key, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(start_key) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("start_key must be exact")
        if type(end_key) is bool or type(end_key) is float or (isinstance(end_key, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(end_key) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("end_key must be exact")
        if type(seqnums) not in (list, tuple):
            raise ValueError("seqnums must be an exact list or tuple")
        if type(key_entries) not in (list, tuple):
            raise ValueError("key_entries must be an exact list or tuple")
        self.start_key = start_key
        self.end_key = end_key
        self.seqnums = list(seqnums)  # descending
        self.key_entries = list(key_entries)  # one Slice per seqnum

    def __repr__(self):
        return "Fragment(%r, %r, %r)" % (
            self.start_key, self.end_key, self.seqnums)


class FragmentedTombstoneIterator:
    """Minimal iterator over a fragment list, modelling the
    MaxCoveringTombstoneSeqnum contract from #3900. The read seq
    (+0x70) is fixed at construction; each call re-seeks."""

    def __init__(self, fragments, read_seq):
        if type(fragments) not in (list, tuple):
            raise ValueError("fragments must be an exact list or tuple")
        if isinstance(read_seq, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, float, bool)) and type(read_seq) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, float, bool):
            raise ValueError("read_seq must be exact")
        self.fragments = list(fragments)
        self.read_seq = read_seq
        self.seq_index = None  # index into the covering fragment's seqnums
        self.fragment = None

    def max_covering_seqnum(self, user_key):
        """Return (max_seqnum, seq_index, fragment) for user_key.

        0 when no fragment covers the key, when every seqnum in the
        covering fragment is above the read seq, or when the fragment
        start key is greater than the key.
        """
        if type(user_key) is bool or type(user_key) is float or (isinstance(user_key, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(user_key) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("user_key must be exact")
        self.fragment = None
        self.seq_index = None
        for frag in self.fragments:
            if frag.start_key <= user_key < frag.end_key:
                self.fragment = frag
                break
        if self.fragment is None:
            return (0, None, None)
        if self.fragment.start_key > user_key:
            return (0, None, None)
        read_seq = _qword(self.read_seq, "read_seq")
        for i, raw_seq in enumerate(self.fragment.seqnums):
            seq = _qword(raw_seq, "seqnum")
            if seq <= read_seq:
                self.seq_index = i
                return (seq, i, self.fragment)
        return (0, None, self.fragment)

    def covering_key_entry(self):
        """The key-array Slice at the positioned seqnum's index:
        (seq_ptr - seq_base) >> 3 gives the index, the 16-byte Slice
        at key_base + index * 16 is the entry. Returns None when the
        iterator is not positioned."""
        if self.fragment is None or self.seq_index is None:
            return None
        return self.fragment.key_entries[self.seq_index]


class CachedTombstoneState:
    """The per-record cached tombstone state both consumers update:
    a pointer cell holding the cached max covering seqnum (+0x1b0),
    the cached covering-key string (+0x190, None when the slot is
    null) and the has-covering-key flag byte (+0x198)."""

    def __init__(self, max_seqnum=0, covering_key=None):
        _exact_int(max_seqnum, "max_seqnum", 1 << 512, -(1 << 512))
        if type(covering_key) is bool or type(covering_key) is float or (isinstance(covering_key, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(covering_key) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("covering_key must be exact")
        self.max_seqnum = _qword(max_seqnum, "max_seqnum")
        self.covering_key = covering_key  # None models a null string slot
        self.has_covering_key = False

    def raise_max(self, new_max, covering_entry):
        """Raise the cached max iff new_max is strictly greater; on a
        raise, refresh the covering-key string when the slot is
        non-null and set the flag byte. Returns True on a raise."""
        _exact_int(new_max, "new_max", 1 << 512, -(1 << 512))
        if type(covering_entry) is bool or type(covering_entry) is float or (isinstance(covering_entry, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(covering_entry) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("covering_entry must be exact")
        new_max = _qword(new_max, "new_max")
        self.max_seqnum = _qword(self.max_seqnum, "max_seqnum")
        if new_max <= self.max_seqnum:
            return False
        self.max_seqnum = new_max
        if self.covering_key is not None and covering_entry is not None:
            self.covering_key = covering_entry
        self.has_covering_key = True
        return True


def build_iterator(slot_0x18, receiver, options):
    """The slot-0x18 iterator build both consumers use. When the
    slot is the null canonical, no iterator exists (the stub returns
    null); otherwise the slot's implementation builds one."""
    if type(slot_0x18) is not str and not callable(slot_0x18):
        raise ValueError("slot_0x18 must be the exact null stub or a callable")
    if type(receiver) is bool or type(receiver) is float or (isinstance(receiver, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(receiver) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("receiver must be exact")
    if type(options) is bool or type(options) is float or (isinstance(options, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(options) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("options must be exact")
    if slot_0x18 == NULL_STUB:
        return None
    return slot_0x18(receiver, options)


def update_range_tombstone_seqnums(levels, skip_mask, slot_0x18,
                                   receiver, options):
    """TableCache::UpdateRangeTombstoneSeqnums (0x5f3d4f0).

    levels: list of (level_index, CachedTombstoneState, level_key)
    in [start, end) order. skip_mask: integer whose set bits mark
    levels to SKIP (mask1 | mask2 | base+0xf08 in the binary). The
    iterator is built once via slot 0x18, re-seeks once per level
    with that level's key Slice, and is released via slot 0x8 at
    the end. Returns (levels_updated, iterator_built).
    """
    if type(levels) not in (list, tuple):
        raise ValueError("levels must be an exact list or tuple")
    _exact_int(skip_mask, "skip_mask", 1 << 512, -(1 << 512))
    if type(slot_0x18) is not str and not callable(slot_0x18):
        raise ValueError("slot_0x18 must be the exact null stub or a callable")
    if type(receiver) is bool or type(receiver) is float or (isinstance(receiver, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(receiver) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("receiver must be exact")
    if type(options) is bool or type(options) is float or (isinstance(options, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(options) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("options must be exact")
    if slot_0x18 == NULL_STUB:
        return (0, False)
    iterator = slot_0x18(receiver, options)
    if iterator is None:
        return (0, False)
    skip_mask = _qword(skip_mask, "skip_mask")
    updated = 0
    for level_index, state, level_key in levels:
        if type(level_index) is not int or level_index < 0:
            raise ValueError("level_index must be an exact unsigned integer")
        if (skip_mask >> level_index) & 1:
            continue
        max_seq, _, _ = iterator.max_covering_seqnum(level_key)
        if state.raise_max(max_seq, iterator.covering_key_entry()):
            updated += 1
    # Slot 0x8 (deleting dtor) releases the iterator.
    return (updated, True)


def table_cache_get_tombstone_gate(state, user_key, skip_tombstones,
                                   slot_0x18, receiver, options):
    """The TableCache::Get tombstone consultation (0x5f40070,
    0x5f40176..0x5f405c2).

    Gate order, exactly as the binary applies it:
      1. cached max slot null (state is None) -> proceed, no consult
      2. +0x35 skip flag set -> proceed, no consult
      3. slot 0x18 is the null canonical -> proceed, no consult
      4. iterator build returns null -> proceed, no consult
      5. else consult, raise-and-refresh, release via slot 0x8,
         then proceed to the table Get.
    Returns (consulted, raised) where consulted says whether the
    iterator was built and MaxCoveringTombstoneSeqnum ran.
    """
    if type(state) is bool or type(state) is float or (isinstance(state, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(state) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("state must be exact")
    if type(user_key) is bool or type(user_key) is float or (isinstance(user_key, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(user_key) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("user_key must be exact")
    if isinstance(skip_tombstones, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, float, bool)) and type(skip_tombstones) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, float, bool):
        raise ValueError("skip_tombstones must be exact")
    if type(slot_0x18) is not str and not callable(slot_0x18):
        raise ValueError("slot_0x18 must be the exact null stub or a callable")
    if type(receiver) is bool or type(receiver) is float or (isinstance(receiver, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(receiver) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("receiver must be exact")
    if type(options) is bool or type(options) is float or (isinstance(options, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(options) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("options must be exact")
    if state is None:
        return (False, False)
    if not isinstance(skip_tombstones, int):
        raise ValueError("skip flag must be an exact integer")
    if skip_tombstones & 0xFF:
        return (False, False)
    if slot_0x18 == NULL_STUB:
        return (False, False)
    iterator = slot_0x18(receiver, options)
    if iterator is None:
        return (False, False)
    max_seq, _, _ = iterator.max_covering_seqnum(user_key)
    raised = state.raise_max(max_seq, iterator.covering_key_entry())
    return (True, raised)


def covering_key_index(seq_ptr_offset, seq_base_offset):
    """The fragment-index arithmetic both consumers use to find the
    key-array entry for the returned seqnum:
    (seq_ptr - seq_base) >> 3 gives the seqnum index; the entry is
    the 16-byte Slice at key_base + index * 16."""
    _exact_int(seq_ptr_offset, "seq_ptr_offset", 1 << 512, -(1 << 512))
    _exact_int(seq_base_offset, "seq_base_offset", 1 << 512, -(1 << 512))
    _exact_tables()
    seq_ptr_offset = _qword(seq_ptr_offset, "seq_ptr_offset")
    seq_base_offset = _qword(seq_base_offset, "seq_base_offset")
    if seq_ptr_offset < seq_base_offset:
        raise ValueError("seq pointer is below the seqnum base")
    return (seq_ptr_offset - seq_base_offset) >> 3
