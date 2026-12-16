"""Model of node #115's CTR/ROT13 provider factories 0x5ff6a00 / 0x5ff6d60
and the CTREncryptionProvider holder init 0x5ff6880.

Bound to work/hl-node-115.bin
(sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

The two factories are registry entries built by 0x5ff88c0: "1://test"
-> 0x5ff6a00 and "CTR" -> 0x5ff6d60. Both build the same two objects:

  * a 0x38-byte _Sp_counted_ptr_inplace<ROT13BlockCipher> (vtable
    0x64d0160): use_count 1 / weak_count 1 from the (1, 1) qword at
    0x459b20, with the ROT13BlockCipher in place at +0x10 (vtable
    0x64cfea0, block_size 32 at +0x30);
  * a 0x30-byte CTREncryptionProvider (vtable 0x64cffb0) holding an
    aliasing shared_ptr<BlockCipher> at +0x20/+0x28: ptr points at the
    in-place cipher, control is the in-place control block itself.

The factory registers the group "ROT13BlockCipherOptions" with the static
map 0x65052c0 (one entry, "block_size", type 22, verification 1, flags
0x400, offset 0) and the provider init 0x5ff6880 registers the group
"Cipher" with the static map 0x6505280 (one entry, "cipher", same pack
and flags). The "CTR" factory 0x5ff6d60 builds the ROT13 provider only
when the spec ends with "://test" (ends_with via 0x61d1390); otherwise
it builds an empty Cipher holder whose cipher is null.

Replacing the provider in the out slot destroys the old one: vtable
slot 1 of the old provider is compared against the CTREncryptionProvider
deleting destructor 0x5ff30b0 (held in GOT slot 0x64ed998). If it differs,
the derived deleting destructor runs instead; if it is the base one, the
destruction is inlined: vtable reset to 0x64cffb0, cipher shared_ptr
released, vtable reset to 0x64d3430 (rocksdb::Configurable), the
option-groups vector destroyed element by element, then the object
freed (sized delete, 0x30 bytes).
"""

DEFAULT_BLOCK_SIZE = 32
TEST_SUFFIX = "://test"

ROT13_GROUP_NAME = "ROT13BlockCipherOptions"
ROT13_GROUP_MAP = 0x65052C0
CIPHER_GROUP_NAME = "Cipher"
CIPHER_GROUP_MAP = 0x6505280

WRAPPER_SIZE = 0x38
PROVIDER_SIZE = 0x30
VTABLE_INPLACE = 0x64D0160
VTABLE_CTR = 0x64CFFB0
VTABLE_CONFIG = 0x64D3430
VTABLE_ROT13 = 0x64CFEA0
DTOR_CTR = 0x5FF30B0

MAP_ENTRIES = {
    0x65052C0: {
        "block_size": {"type": 22, "verification": 1, "flags": 0x400,
                       "offset": 0},
    },
    0x6505280: {
        "cipher": {"type": 22, "verification": 1, "flags": 0x400,
                   "offset": 0},
    },
}

REGISTRY = {
    "1://test": {"factory": 0x5FF6A00, "paired": 0x5FEFA80},
    "CTR": {"factory": 0x5FF6D60, "paired": 0x5FEFA50},
    "ROT13": {"factory": 0x5FF7120, "paired": 0x5FEFAB0},
}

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
    _exact_int(CIPHER_GROUP_MAP, "cipher group map", 1 << 512, -(1 << 512))
    _exact_str(CIPHER_GROUP_NAME, "cipher group name")
    _exact_int(DEFAULT_BLOCK_SIZE, "default block size", 1 << 512, -(1 << 512))
    _exact_int(DTOR_CTR, "dtor ctr", 1 << 512, -(1 << 512))
    _exact_dict(MAP_ENTRIES, "map entries")
    _exact_pinned(MAP_ENTRIES, "map entries")
    _exact_int(PROVIDER_SIZE, "provider size", 1 << 512, -(1 << 512))
    _exact_dict(REGISTRY, "registry")
    _exact_pinned(REGISTRY, "registry")
    _exact_int(ROT13_GROUP_MAP, "rot13 group map", 1 << 512, -(1 << 512))
    _exact_str(ROT13_GROUP_NAME, "rot13 group name")
    _exact_str(TEST_SUFFIX, "test suffix")
    _exact_int(VTABLE_CONFIG, "vtable config", 1 << 512, -(1 << 512))
    _exact_int(VTABLE_CTR, "vtable ctr", 1 << 512, -(1 << 512))
    _exact_int(VTABLE_INPLACE, "vtable inplace", 1 << 512, -(1 << 512))
    _exact_int(VTABLE_ROT13, "vtable rot13", 1 << 512, -(1 << 512))
    _exact_int(WRAPPER_SIZE, "wrapper size", 1 << 512, -(1 << 512))

def _exact(value, name, mask=0xFFFFFFFFFFFFFFFF):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    _exact_int(mask, "mask", 1 << 512, -(1 << 512))
    # A native field read exactly: bool/float spellings never alias,
    # wide values wrap to the field width.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask


class SharedPtr:
    """A shared_ptr: (ptr, control). The control carries use/weak counts."""

    def __init__(self, ptr, control):
        if type(ptr) is bool or type(ptr) is float or (isinstance(ptr, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(ptr) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("ptr must be exact")
        if type(control) is bool or type(control) is float or (isinstance(control, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(control) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("control must be exact")
        self.ptr = ptr
        self.control = control

    def is_null(self):
        return self.ptr is None and self.control is None

    def copy(self):
        if self.control is not None:
            # Both counts are dwords in the same control block:
            # validate both before bumping either.
            use = _exact(self.control.use_count, "use count", 0xFFFFFFFF)
            weak = _exact(self.control.weak_count, "weak count",
                          0xFFFFFFFF)
            self.control.weak_count = weak
            self.control.use_count = (use + 1) & 0xFFFFFFFF
        return SharedPtr(self.ptr, self.control)

    def release(self):
        """Release one reference; returns True when the control dies."""
        if self.control is None:
            return False
        use = _exact(self.control.use_count, "use count", 0xFFFFFFFF)
        weak = _exact(self.control.weak_count, "weak count", 0xFFFFFFFF)
        self.control.weak_count = weak
        self.control.use_count = (use - 1) & 0xFFFFFFFF
        if self.control.use_count == 0:
            self.control.destroy()
            return True
        return False


class InplaceRot13Control:
    """The 0x38-byte _Sp_counted_ptr_inplace<ROT13BlockCipher>."""

    def __init__(self, block_size=DEFAULT_BLOCK_SIZE):
        _exact_int(block_size, "block_size", 1 << 512, -(1 << 512))
        self.vtable = VTABLE_INPLACE
        self.size = WRAPPER_SIZE
        self.use_count = 1
        self.weak_count = 1
        self.cipher = {
            "vtable": VTABLE_ROT13,
            "block_size": _exact(block_size, "block size"),
        }
        self.destroyed = False

    def destroy(self):
        self.destroyed = True
        self.cipher = None


class CTREncryptionProvider:
    """The 0x30-byte object built by 0x5ff6880."""

    def __init__(self, cipher_ptr):
        if type(cipher_ptr) is bool or type(cipher_ptr) is float or (isinstance(cipher_ptr, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(cipher_ptr) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("cipher_ptr must be exact")
        self.vtable = VTABLE_CTR
        self.size = PROVIDER_SIZE
        # Configurable group-vector triple, empty: begin/end/capacity.
        self.groups = []
        # The Cipher option group, registered by 0x5ff6880.
        self.groups.append({
            "name": CIPHER_GROUP_NAME,
            "base_offset": 0x20,
            "map": CIPHER_GROUP_MAP,
            "entries": dict(MAP_ENTRIES[CIPHER_GROUP_MAP]),
        })
        self.cipher = cipher_ptr
        # Deleting destructor (vtable slot 1); the base one is 0x5ff30b0.
        self.deleting_dtor = DTOR_CTR
        self.destroyed = False
        self.destroy_trace = []


def build_rot13_wrapper(block_size=DEFAULT_BLOCK_SIZE):
    """Mirror the wrapper construction shared by both factories."""
    _exact_int(block_size, "block_size", 1 << 512, -(1 << 512))
    wrapper = InplaceRot13Control(block_size)
    # The factory registers ROT13BlockCipherOptions on the in-place cipher.
    group = {
        "name": ROT13_GROUP_NAME,
        "base_offset": 0x30,
        "map": ROT13_GROUP_MAP,
        "entries": dict(MAP_ENTRIES[ROT13_GROUP_MAP]),
    }
    return wrapper, group


def init_provider(cipher_ptr):
    """Mirror 0x5ff6880: build the 0x30-byte provider around a shared_ptr."""
    if type(cipher_ptr) is bool or type(cipher_ptr) is float or (isinstance(cipher_ptr, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(cipher_ptr) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("cipher_ptr must be exact")
    return CTREncryptionProvider(cipher_ptr)


def destroy_provider(provider):
    """Mirror the old-provider destruction in 0x5ff6a00 / 0x5ff6d60.

    Returns the ordered list of steps taken. A derived deleting
    destructor (anything other than 0x5ff30b0) is called instead of the
    inline steps.
    """
    if type(provider) is bool or type(provider) is float or (isinstance(provider, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(provider) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("provider must be exact")
    trace = []
    if provider is None:
        return trace
    # The deleting-dtor slot is a qword: a float spelling of
    # 0x5ff30b0 must not alias the base destructor.
    # Read into a local: deciding must not rewrite the slot.
    deleting_dtor = _exact(provider.deleting_dtor,
                           "deleting destructor")
    if deleting_dtor != DTOR_CTR:
        trace.append(("call_derived_dtor", deleting_dtor))
        provider.destroyed = True
        provider.destroy_trace = trace
        return trace
    trace.append(("vtable_reset", VTABLE_CTR))
    if provider.cipher is not None:
        provider.cipher.release()
        trace.append(("release_cipher_shared_ptr", True))
    trace.append(("vtable_reset", VTABLE_CONFIG))
    for group in provider.groups:
        trace.append(("destroy_group", group["name"]))
    provider.groups = []
    trace.append(("free_object", PROVIDER_SIZE))
    provider.destroyed = True
    provider.destroy_trace = trace
    return trace


def _replace(out_slot, provider):
    """Mirror the out-slot swap: store the new provider, destroy the old."""
    _exact_list(out_slot, "out_slot")
    if type(provider) is bool or type(provider) is float or (isinstance(provider, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(provider) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("provider must be exact")
    old = out_slot[0]
    out_slot[0] = provider
    if old is not None:
        destroy_provider(old)
    return provider


def create_provider_1_test(out_slot):
    """Mirror factory 0x5ff6a00 (registry name "1://test").

    Unconditionally builds the ROT13 provider: the in-place wrapper,
    the ROT13BlockCipherOptions registration, the aliasing shared_ptr
    handoff to 0x5ff6880, and the out-slot swap. The factory's own
    wrapper reference is released after the handoff.
    """
    _exact_list(out_slot, "out_slot")
    wrapper, group = build_rot13_wrapper()
    mine = SharedPtr(wrapper.cipher, wrapper)
    provider = init_provider(mine.copy())
    mine.release()
    provider.rot13_group = group
    provider.wrapper = wrapper
    return _replace(out_slot, provider)


def ends_with_test(spec):
    """Mirror the 0x5ff6d60 gate: ends_with(spec, "://test")."""
    _exact_str(spec, "spec")
    if not isinstance(spec, str):
        raise ValueError("spec must be exact text")
    return spec.endswith(TEST_SUFFIX)


def create_provider_ctr(spec, out_slot):
    """Mirror factory 0x5ff6d60 (registry name "CTR").

    Spec ending with "://test" -> the ROT13 provider, exactly as
    0x5ff6a00 builds it. Any other spec -> an empty Cipher holder whose
    cipher shared_ptr is null; the provider is still stored and the old
    provider destroyed the same way.
    """
    _exact_str(spec, "spec")
    _exact_list(out_slot, "out_slot")
    _exact_tables()
    if ends_with_test(spec):
        return create_provider_1_test(out_slot)
    provider = init_provider(SharedPtr(None, None))
    return _replace(out_slot, provider)
