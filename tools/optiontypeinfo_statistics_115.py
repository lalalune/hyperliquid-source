"""Python model of node #115 OptionTypeInfo::AsCustomSharedPtr<Statistics>.

Pinned by RE-001 work item RE-001-optiontypeinfo-statistics-115
against work/hl-node-115.bin (SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

The behaviour: the builder 0x6071520 fills a 0xb8-byte OptionTypeInfo
record for a custom shared_ptr Statistics option (type 22) and
installs the two create hooks at +0x18/+0x20 (the std::function
manager 0x606fa80 and the invoker 0x60780a0, both resolved through
GOT RELATIVE slots). The manager answers the std::function manager
ops; the invoker either takes the "id" fast path (release the
destination shared_ptr and return an empty Status) or forwards to
the create-by-name host 0x6077820, which is pinned by open PR #3386
and is modelled here only through its published contract.

Unknowns kept separate from pinned facts (see the packet README):
the semantic names of the invoker's id-string / name-string args
beyond their observed roles, and the OptionVerificationType /
OptionTypeFlags enum spellings for the raw values 3 / 1 used by the
single installing call site.
"""

TYPE_CUSTOM_SHARED_PTR = 22
RECORD_SIZE = 0xB8

MANAGER = 0x606FA80
INVOKER = 0x60780A0
CREATE_HOST = 0x6077820

# Address of the lambda typeinfo object; its vtable is
# __cxxabiv1::__class_type_info + 0x10 and its name string lives at
# 0x975620 (see the packet relocations.txt).
TYPEINFO_OBJECT = 0x64D2D38
TYPEINFO_NAME = 0x975620

# Packed use/weak-count value meaning use == 1 and weak == 1.
PACKED_LAST = 0x100000001

def _exact(value, name, mask=0xFFFFFFFF):
    _exact_str(name, "name")
    _exact_int(mask, "mask", 1 << 128, -(1 << 128))
    # A native field read exactly: bool/float spellings never alias,
    # wide values wrap to the field width.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask


def _bytes_like(value, name):
    _exact_str(name, "name")
    if type(value) not in (bytes, bytearray, memoryview):
        raise ValueError("value must be exact bytes-like")
    # A native byte buffer: str/list spellings never alias, and a
    # multi-byte-format memoryview is measured in underlying bytes.
    try:
        return memoryview(value).tobytes()
    except (TypeError, ValueError):
        raise ValueError("%s must be a bytes-like buffer" % name)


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
    _exact_int(CREATE_HOST, "create host", 1 << 64, -(1 << 63))
    _exact_int(INVOKER, "invoker", 1 << 64, -(1 << 63))
    _exact_int(MANAGER, "manager", 1 << 64, -(1 << 63))
    _exact_int(PACKED_LAST, "packed last", 1 << 64, -(1 << 63))
    _exact_int(RECORD_SIZE, "record size", 1 << 64, -(1 << 63))
    _exact_int(TYPEINFO_NAME, "typeinfo name", 1 << 64, -(1 << 63))
    _exact_int(TYPEINFO_OBJECT, "typeinfo object", 1 << 64, -(1 << 63))
    _exact_int(TYPE_CUSTOM_SHARED_PTR, "type custom shared ptr", 1 << 64, -(1 << 63))

def build_record(offset, verification, flags):
    """The 0xb8-byte record 0x6071520 writes to out.

    Field map (offsets are bytes from the record start):
      +0x00  offset        (esi)
      +0x08  zero (16 bytes)
      +0x18  manager       0x606fa80 (GOT 0x64eda58)
      +0x20  invoker       0x60780a0 (GOT 0x64eda60)
      +0x28  zero (up to +0xa8)
      +0xa8  type          22 (custom shared_ptr kind)
      +0xac  verification  (edx)
      +0xb0  flags         (ecx)
    The builder first fills an identical stack temporary at rsp+0x10
    and then writes the record field-wise; the only manager call it
    emits (out+0x8, temp+0x8, op 2) is a proven no-op, see
    builder_manager_call().
    """
    _exact_int(offset, "offset", 1 << 128, -(1 << 128))
    _exact_int(verification, "verification", 1 << 128, -(1 << 128))
    _exact_int(flags, "flags", 1 << 128, -(1 << 128))
    _exact_tables()
    record = {"+0x00": _exact(offset, "offset")}
    for off in range(0x08, 0x18, 8):
        record["+%#04x" % off] = 0
    record["+0x18"] = MANAGER
    record["+0x20"] = INVOKER
    for off in range(0x28, 0xA8, 8):
        record["+%#04x" % off] = 0
    record["+0xa8"] = TYPE_CUSTOM_SHARED_PTR
    record["+0xac"] = _exact(verification, "verification")
    record["+0xb0"] = _exact(flags, "flags")
    return record


def builder_manager_call():
    """The manager call inside the builder (site 0x607161e).

    The builder calls the manager with op 2 (clone_functor) on a
    zeroed functor storage. The manager's op-2 branch returns 0
    without touching memory (the lambda captures nothing), so the
    call has no observable effect on the record. Returns the
    manager's return code (0) and the (empty) list of writes.
    """
    _exact_tables()
    return 0, []


def manager(op, functor_ptr=None):
    """The std::function manager 0x606fa80.

    op 0 (get_type_info):  *(out) = 0x64d2d38, the lambda typeinfo.
    op 1 (get_functor_ptr): *(out) = functor_ptr.
    op 2 (clone_functor) / op 3 (destroy_functor) / anything else:
    no-op, returns 0 (the lambda is empty: nothing to copy or free).
    Returns (written_value_or_None, return_code).
    """
    _exact_int(op, "op", 1 << 128, -(1 << 128))
    if op & 0xFFFFFFFF == 1 and functor_ptr is not None:
        _exact_int(functor_ptr, "functor_ptr", 1 << 128, -(1 << 128))
    _exact_tables()
    # The manager op is a dword: bool/float spellings of 0/1 must
    # not select a storing arm.
    op = _exact(op, "manager op")
    if op == 0:
        return TYPEINFO_OBJECT, 0
    if op == 1:
        # The stored functor pointer is a qword; unread on other ops.
        return _exact(functor_ptr, "functor pointer",
                      0xFFFFFFFFFFFFFFFF), 0
    return None, 0


class Status:
    """A 16-byte RocksDB Status: code dword at +0x00, subcode word
    at +0x04, state pointer qword at +0x08."""

    def __init__(self, code=0, subcode=0, state=None):
        self.code = _exact(code, "status code")
        self.subcode = _exact(subcode, "status subcode", 0xFFFF)
        self.state = state

    @classmethod
    def empty(cls):
        return cls(0, 0, None)

    def is_empty(self):
        return (_exact(self.code, "status code") == 0
                and _exact(self.subcode, "status subcode", 0xFFFF) == 0
                and self.state is None)

    def __repr__(self):
        return "Status(code=%d, subcode=%d, state=%r)" % (
            _exact(self.code, "status code"),
            _exact(self.subcode, "status subcode", 0xFFFF), self.state)


class CountedBase:
    """A shared_ptr control block: vtable slots 0x10 (dispose) and
    0x18 (destroy), packed use/weak counts at +0x08."""

    def __init__(self, use=1, weak=1, dispose=None, destroy=None):
        # Construction is a field write: counts exact-read here.
        self.use = _exact(use, "use count")
        self.weak = _exact(weak, "weak count")
        self.dispose = dispose or (lambda cb: None)
        self.destroy = destroy or (lambda cb: None)
        self.disposed = False
        self.destroyed = False

    def packed(self):
        return ((_exact(self.weak, "weak count") << 32)
                | _exact(self.use, "use count"))

    def release(self, selector_zero, dispose_fn):
        """The counted release 0x60780a0 inlines (same rule as the
        0x5d35070 helper it calls when the old use-count is 1).

        packed == 0x100000001: zero the counts, call dispose (vtable
        slot 0x10) then destroy (vtable slot 0x18). Otherwise decrement
        the use count (lock xadd when the 0x64ed290 selector byte is
        0, plain decrement otherwise); when the old use-count was 1,
        call dispose_fn (0x5d35070). Returns True when the object was
        disposed, else False.
        """
        # The selector is the byte at 0x64ed290: exact-read it
        # before deciding (1.0/"x" never select an arm).
        selector_zero = _exact(selector_zero, "selector byte", 0xFF)
        if self.packed() == PACKED_LAST:
            self.use = 0
            self.weak = 0
            self.dispose(self)
            self.disposed = True
            self.destroy(self)
            self.destroyed = True
            return True
        old_use = _exact(self.use, "use count")
        # selector_zero only chooses the atomic vs plain decrement;
        # the resulting count is the same either way.
        self.use = (old_use - 1) & 0xFFFFFFFF
        if old_use == 1:
            dispose_fn(self)
            self.disposed = True
            return True
        return False


class SharedPtr:
    """A 16-byte shared_ptr slot: object pointer + control block."""

    def __init__(self, obj=None, control=None):
        self.obj = obj
        self.control = control

    def is_null(self):
        return self.obj is None and self.control is None


def invoker(out, config_options, id_string, name_string, dest, create_host,
            selector_zero=1, dispose_fn=None):
    """The std::function _M_invoke 0x60780a0.

    out: Status to fill (returned). config_options: passed through
    to the create host as its 2nd arg. id_string (rcx): a string
    whose length must be 2 and whose first two bytes are "id" for the
    fast path. name_string (r8): the factory name handed to the
    create host. dest (r9): pointer to the destination shared_ptr
    slot. create_host: callable modelling 0x6077820 (pinned by open
    PR #3386; see create_host_contract()).

    Fast path (id_string == b"id" and name_string == b""): release
    the shared_ptr at *dest (zero the slot, release its control
    block), write an empty Status to out, return out. Otherwise
    forward to the create host as (out, config_options, name_string,
    *dest) and return out.
    """
    _exact_list(dest, "dest")
    if len(dest) != 1:
        raise ValueError("dest must hold one slot")
    _exact_int(selector_zero, "selector_zero", 1 << 128, -(1 << 128))
    if dispose_fn is not None and not callable(dispose_fn):
        raise ValueError("dispose_fn must be callable or None")
    _exact_tables()
    id_string = _bytes_like(id_string, "id string")
    name_string = _bytes_like(name_string, "name string")
    if (len(id_string) == 2 and id_string[:2] == b"id"
            and len(name_string) == 0):
        slot = dest[0]
        if slot is not None and slot.control is not None:
            control = slot.control
            slot.obj = None
            slot.control = None
            control.release(selector_zero,
                            dispose_fn or (lambda cb: None))
        out.code, out.subcode, out.state = 0, 0, None
        return out
    create_host(out, config_options, name_string, dest[0])
    return out


def create_host_contract(out, config_options, name_string, slot):
    """Contract-only model of the create-by-name host 0x6077820.

    The host's internals are pinned by open PR #3386, not here.
    Its published dispatch (from that PR's README): an empty name or
    "BasicStatistics" constructs a fresh StatisticsImpl via ctor
    0x6071a00; a name matching the registrar-built global is released
    with an empty Status; any other name goes through the registry
    lookup 0x609e510 with translator 0x6076b20 and Status builder
    0x61cf670 (open PR #3440). This stub reproduces only the branch
    whose outcome is fixed by that contract and marks the rest as a
    parse-path outcome the caller must resolve. slot is the
    destination shared_ptr slot, installed in place.
    """
    if type(out) in (str, bytes, int, float, bool, list, tuple, dict, set):
        raise ValueError("out must be a Status slot")
    if type(slot) in (str, bytes, int, float, bool, list, tuple, dict, set):
        raise ValueError("slot must be a shared_ptr slot")
    _exact_tables()
    name_string = _bytes_like(name_string, "name string")
    if name_string in (b"", b"BasicStatistics"):
        slot.obj = "StatisticsImpl"
        slot.control = CountedBase()
        out.code, out.subcode, out.state = 0, 0, None
        return "default"
    return "parse_path"
