"""Python model of the node #115 0x60-byte tree family.

Routines (node #115 work binary, digest
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301):
  * string construct 0x5d4a6a0: build a string at dst from [begin, end).
  * tree teardown 0x5d4cfd0: free a tree of 0x60-byte nodes.
  * tree copy 0x5d4d050: deep-copy such a tree.

Node layout (0x60 bytes):
  +0x00 dword tag (copied verbatim by copy, never read by teardown)
  +0x04..+0x07 untouched by both routines
  +0x08 link value (copy stores the incoming link / previous copy)
  +0x0c..+0x0f untouched by both routines
  +0x10 next sibling (teardown walks it, copy chains through it)
  +0x18 child-list head (teardown recurses into it, copy recurses)
  +0x20 string A: ptr +0x20, size +0x28, capacity-or-inline +0x30
  +0x40 string B: ptr +0x40, size +0x48, capacity-or-inline +0x50

A string is inline when its stored pointer equals the address of
its own capacity/inline slot (+0x30 for A, +0x50 for B); the
binary compares exactly that. A heap string is freed with
operator delete(ptr, capacity + 1).

Model guards (not binary behaviour): the binary dereferences a
null copy source and recurses forever on a cyclic tree; the
model raises ValueError for a null source, a missing field, an
inverted string range, or a revisited node, so tests stay finite.
"""

SSO_LIMIT = 15
NODE_SIZE = 0x60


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
    _exact_int(NODE_SIZE, "node size", 1 << 64, -(1 << 63))
    _exact_int(SSO_LIMIT, "sso limit", 1 << 64, -(1 << 63))

def _exact_dword(value, name):
    _exact_str(name, "name")
    _exact_tables()
    # The +0x00 tag is a dword: bool/float spellings never alias.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & 0xFFFFFFFF


def _bytes_like(value, name):
    _exact_str(name, "name")
    if type(value) not in (bytes, bytearray, memoryview):
        raise ValueError("%s must be an exact byte buffer" % name)
    _exact_tables()
    # A raw byte string: list spellings refuse, multi-byte-format
    # memoryviews are measured in underlying bytes, not elements.
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise ValueError("%s must be a byte buffer" % name)
    return bytes(value)


class Node:
    """One 0x60-byte tree node: tag, link, next, child, strings."""

    def __init__(self, name, tag=0, link=None, next_node=None,
                 child=None, s20=b"", s40=b""):
        self.name = name
        self.tag = _exact_dword(tag, "tag")
        self.link = link
        self.next = next_node
        self.child = child
        self.s20 = _bytes_like(s20, "string A")
        self.s40 = _bytes_like(s40, "string B")

    def __repr__(self):
        return "Node(%r)" % self.name


def construct_string(data):
    """Model of 0x5d4a6a0 for a byte string given as bytes.

    Returns (buffer, size, inline, capacity): buffer is the byte
    content plus the binary's trailing NUL is NOT part of the
    returned content; size is the length; inline is True when
    length <= 15 (the binary's short path, writing into the
    caller's preset inline buffer); capacity is None for inline
    strings and the requested length for heap strings. The
    binary's _M_create may reserve more than the requested
    length; the model normalizes heap capacity to the requested
    length, which does not change any observable byte, size, or
    NUL-terminator behaviour.
    """
    _exact_tables()
    data = _bytes_like(data, "string input")
    size = len(data)
    if size <= SSO_LIMIT:
        return (data, size, True, None)
    return (data, size, False, size)


def _require(node, field):
    if node is not None and type(node).__name__ != "Node":
        raise ValueError("node must be an exact Node")
    _exact_str(field, "field")
    _exact_tables()
    value = getattr(node, field, None)
    if node is None:
        raise ValueError("null node")
    return value


def teardown(head):
    """Model of 0x5d4cfd0. Returns the ordered freed-block list.

    Each entry is ("node", name, 0x60) or ("string", owner, which,
    capacity + 1) for a heap string. A null head frees nothing.
    Order per node: the whole child subtree first (child head's
    own chain in order), then string B, then string A, then the
    node itself, then the next sibling. Note the binary disposes
    string B (+0x40) before string A (+0x20) inside one node.
    Inline strings (length <= 15 in the model, matching the
    binary's pointer-equality rule) free nothing.
    """
    if head is not None:
        if type(head).__name__ != "Node":
            raise ValueError("head must be an exact Node")
        _exact_str(head.name, "node name")
        _exact_bytes(head.s20, "string A")
        _exact_bytes(head.s40, "string B")
    _exact_tables()
    freed = []
    seen = set()

    def walk(node):
        if node is None:
            return
        if id(node) in seen:
            raise ValueError("cycle in tree: %r revisited" % node.name)
        seen.add(id(node))
        walk(node.child)
        for which, data in (("B", node.s40), ("A", node.s20)):
            _buffer, _size, inline, capacity = construct_string(data)
            if not inline:
                freed.append(("string", node.name, which, capacity + 1))
        freed.append(("node", node.name, NODE_SIZE))
        walk(node.next)

    walk(head)
    return freed


def copy_tree(head, link):
    """Model of 0x5d4d050. Returns (head copy, allocation order).

    The head copy's link is the incoming link value; every
    sibling copy's link is the previous copy. Strings are
    rebuilt by construct_string, so a copy's string is inline
    exactly when its length is <= 15, whatever the source form
    was. Allocation order: head, then the head's child subtree
    (depth-first, siblings in order), then each sibling in
    order, each with its own child subtree. Fresh copies leave
    +0x10/+0x18 zeroed until the loop links them, matching the
    binary's explicit zero stores.
    """
    if type(head).__name__ != "Node":
        raise ValueError("head must be an exact Node")
    _exact_str(head.name, "node name")
    _exact_bytes(head.s20, "string A")
    _exact_bytes(head.s40, "string B")
    if type(link) not in (str, type(None)) and type(link).__name__ != "Node":
        raise ValueError("link must be exact text, a Node or None")
    _exact_tables()
    if head is None:
        raise ValueError("null copy source")
    order = []
    seen = set()

    def build(source, link_value):
        if source is None:
            return None
        if id(source) in seen:
            raise ValueError("cycle in tree: %r revisited" % source.name)
        seen.add(id(source))
        result = Node(source.name + "'", tag=source.tag, link=link_value)
        order.append(result.name)
        result.s20 = construct_string(source.s20)[0]
        result.s40 = construct_string(source.s40)[0]
        if source.child is not None:
            result.child = build(source.child, result)
        previous = result
        sibling = source.next
        while sibling is not None:
            if id(sibling) in seen:
                raise ValueError(
                    "cycle in tree: %r revisited" % sibling.name)
            seen.add(id(sibling))
            made = Node(sibling.name + "'", tag=sibling.tag,
                        link=previous)
            order.append(made.name)
            made.s20 = construct_string(sibling.s20)[0]
            made.s40 = construct_string(sibling.s40)[0]
            previous.next = made
            if sibling.child is not None:
                made.child = build(sibling.child, made)
            previous = made
            sibling = sibling.next
        return result

    return build(head, link), order
