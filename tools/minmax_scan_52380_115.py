"""Python model of node #115 routine 0x5d52380 (RE-001).

Faithful step-for-step model of the routine's observable behaviour:
the circular-list min/max scan, the (min, max) emit, the record
zeroing, the computed-but-unconsumed quotient, the chain walk, and
the tail build choice. Lock/unlock, emit, builders and assign are
call-shape only in the binary, so the model reports them as events
rather than executing their internals.
"""
MAGIC = 0x28F5C28F5C28F5C3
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
    _exact_int(MAGIC, "magic", 1 << 512, -(1 << 512))
    _exact_int(MASK64, "mask64", 1 << 512, -(1 << 512))

def _exact(value, name):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value


class OutOfRange(Exception):
    """The routine's out_of_range throw."""


def scan_list(nodes, root):
    """Circular-list scan.

    nodes: id -> {"next": id, "a": int, "b": int, "flag": int}.
    root: the sentinel id; nodes[root]["next"] is the first node.
    Returns (mn, mx) over qualifying nodes, or None when no node
    qualifies (empty list, all flagged, or all zero values).
    """
    _exact_dict(nodes, "nodes")
    if type(root) is bool or type(root) is float or (isinstance(root, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(root) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("root must be exact")
    _exact_tables()
    start = nodes[root]["next"]
    if start == root:
        return None
    mn = None
    mx = None
    cur = start
    while True:
        node = nodes[cur]
        # Flag is the single byte at +0x3d; the pair at
        # +0x658/+0x660 are qwords (unsigned minimum).
        if _exact(node["flag"], "flag") & 0xFF == 0:
            a = _exact(node["a"], "a") & MASK64
            b = _exact(node["b"], "b") & MASK64
            v = a if a < b else b
            if v != 0:
                mn = v if mn is None or v < mn else mn
                mx = v if mx is None or v > mx else mx
        cur = node["next"]
        if cur == root:
            break
    if mn is None:
        return None
    return (mn, mx)


def quotient(min_value):
    """The routine's multiply-shift quotient from mn.

    rbx = mn + 99 (mod 2^64); rdx = rbx >> 2; rdx:rax = MAGIC * rdx;
    result = (rdx:rax >> 64) >> 2. Ordinary values give
    floor((mn + 99) / 100); the wrap corner gives 0.
    """
    if type(min_value) is bool or type(min_value) is float or (isinstance(min_value, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(min_value) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("min_value must be exact")
    _exact_tables()
    rbx = ((_exact(min_value, "min value") & MASK64) + 0x63) & MASK64
    rdx = rbx >> 2
    return ((MAGIC * rdx) >> 64) >> 2


def _check(node, nodes, sentinel):
    if type(node) is bool or type(node) is float or (isinstance(node, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(node) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("node must be exact")
    if node != sentinel:
        _exact_dict(nodes, "nodes")
    if type(sentinel) is bool or type(sentinel) is float or (isinstance(sentinel, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(sentinel) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("sentinel must be exact")
    if node == sentinel:
        raise OutOfRange("walk backed up to the sentinel")
    if _exact(nodes[node]["kind"], "kind") & 0xFF > 3:
        raise OutOfRange("end node kind above 3")
    return ("found", node)


def walk_chain(nodes, head, sentinel):
    """The routine's chain walk, step for step.

    nodes: id -> {"kind": int, "nxt": id | None, "down": id | None}.
    head: the [H+0x1790] node id, or None for a null head.
    sentinel: the H+0x1788 id (never a node).
    Returns ("found", node_id); raises OutOfRange on the throw paths.
    """
    if head is not None:
        _exact_dict(nodes, "nodes")
    if type(head) is bool or type(head) is float or (isinstance(head, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(head) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("head must be exact")
    if type(sentinel) is bool or type(sentinel) is float or (isinstance(sentinel, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(sentinel) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("sentinel must be exact")
    _exact_tables()
    if head is None:
        raise OutOfRange("null walk head")
    rcx = head
    rdx = sentinel
    while True:
        # Outer loop head (0x5d524a8).
        kind = _exact(nodes[rcx]["kind"], "kind") & 0xFF
        rsi = nodes[rcx]["nxt"]
        rax = nodes[rcx]["down"]
        if kind > 2:
            # Step via +0x10 (0x5d524d0).
            if rsi is None:
                return _check(rcx, nodes, sentinel)
            rdx = rcx
            rcx = rsi
            continue
        if rax is None:
            return _check(rdx, nodes, sentinel)
        rcx = rax
        # Inner loop (0x5d524b6).
        while True:
            kind = _exact(nodes[rcx]["kind"], "kind") & 0xFF
            rsi = nodes[rcx]["nxt"]
            rax = nodes[rcx]["down"]
            if kind <= 2:
                if rax is None:
                    return _check(rdx, nodes, sentinel)
                rcx = rax
                continue
            # Kind > 2: step via +0x10 (0x5d524d0).
            if rsi is None:
                return _check(rcx, nodes, sentinel)
            rdx = rcx
            rcx = rsi
            break


def run(scan_nodes, scan_root, walk_nodes, walk_head, sentinel):
    """Run the whole routine over abstract holders.

    Returns a dict with the emit pair, the zeroed record fields, the
    quotient (None on the empty path), the walk outcome, and which
    temp builder the tail uses.
    """
    _exact_dict(scan_nodes, "scan_nodes")
    if type(scan_root) is bool or type(scan_root) is float or (isinstance(scan_root, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(scan_root) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("scan_root must be exact")
    if type(walk_nodes) is bool or type(walk_nodes) is float or (isinstance(walk_nodes, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(walk_nodes) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("walk_nodes must be exact")
    if type(walk_head) is bool or type(walk_head) is float or (isinstance(walk_head, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(walk_head) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("walk_head must be exact")
    if type(sentinel) is bool or type(sentinel) is float or (isinstance(sentinel, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(sentinel) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("sentinel must be exact")
    _exact_tables()
    scanned = scan_list(scan_nodes, scan_root)
    out = {"dword0": 0, "word4": 0, "qword8": 0}
    if scanned is None:
        return {"emit": (0, 0), "out": out, "quotient": None,
                "walk": "skipped", "temp_builder": "default"}
    mn, mx = scanned
    q = quotient(mn)
    rbx = (mn + 0x63) & MASK64
    if rbx <= 0x63:
        return {"emit": (mn, mx), "out": out, "quotient": q,
                "walk": "skipped-wrap", "temp_builder": "default"}
    found = walk_chain(walk_nodes, walk_head, sentinel)
    return {"emit": (mn, mx), "out": out, "quotient": q,
            "walk": found, "temp_builder": "found"}
