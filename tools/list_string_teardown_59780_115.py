#!/usr/bin/env python3
"""Model of node #115 routine 0x5d59780 (FDE 0x5d59780..0x5d59825).

List teardown with a per-node string dispose, then a buffer clear:

1. Drain the linked list whose head is at holder+0x10. Each node is
   0x38 bytes: the next pointer at +0x00 is loaded before the node
   is disposed, and the string at +0x08 (pointer) / +0x18 (capacity)
   follows the short-form rule: a pointer equal to node+0x18 frees
   nothing, otherwise the sized delete frees (pointer, capacity + 1).
   The node itself is then freed with size 0x38. Nodes are freed
   head to tail; a null head skips the loop entirely.
2. Clear the buffer: memset(holder+0x00, 0, count * 8) where count is
   the qword at holder+0x08, then zero holder+0x10 (the drained list
   head) and holder+0x18.
3. Buffer exit: when the buffer begin equals holder+0x30 the routine
   returns plainly; otherwise it tail-jumps to the sized-delete PLT
   freeing (begin, count * 8). The begin (+0x00) and count (+0x08)
   slots are not cleared, the holder itself is never freed, and no
   canary check is performed. No call other than the sized-delete
   PLT and the memset PLT occurs.

Preconditions (matching the binary's assumptions): the list is
well-formed and terminates, and the buffer range is valid for
count * 8 bytes when the begin is not holder+0x30.
"""

NODE_SIZE = 0x38
MASK64 = (1 << 64) - 1


def _qword(name, value):
    """Read a native qword field: exact integers only (bool refused),
    masked to 64 bits, so wide/negative inputs wrap as the register does."""
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & MASK64


def dispose_string(field):
    """field is ("short",) or ("heap", capacity). Returns the op."""
    if type(field) is not tuple or not field \
            or type(field[0]) is not str:
        raise ValueError("string field is not a pair")
    if field[0] == "short":
        if len(field) != 1:
            raise ValueError("string field is not a pair")
        return "skip_string"
    if field[0] != "heap" or len(field) != 2:
        raise ValueError("unknown string field kind")
    capacity = _qword("capacity", field[1])
    return ("free_string", (capacity + 1) & MASK64)


def _field(holder, name):
    # The holder is the documented plain dict: a dict subclass
    # spells nodes/count/buffer through __getitem__ (answering
    # different values on the post-clear reloads), and a missing
    # field crashed with KeyError instead of refusing. Each
    # field is required only where the routine reads it.
    if type(holder) is not dict or not any(
            type(key) is str and key == name for key in holder):
        raise ValueError(
            "holder must be an exact dict with %s" % name)
    return holder[name]


def _buffer_kind(holder):
    kind = _field(holder, "buffer")
    if type(kind) is not str or kind not in ("heap", "inline"):
        raise ValueError("unknown buffer kind")
    return kind


def _byte_count(holder):
    raw = _field(holder, "count")
    count = _qword("count", raw)
    # count is a qword element count and the routine memsets /
    # sized-deletes count * 8 bytes: a count above MASK64 // 8
    # (or a negative/wider spelling _qword would mask into one)
    # wraps the byte size -- count == 2**61 memsets and frees
    # 0 bytes for a buffer that cannot exist. Refuse counts
    # whose byte size is not representable; every feasible
    # buffer keeps its exact memset/free size.
    if raw != count or count > MASK64 // 8:
        raise ValueError("count byte size overflows a qword")
    return count * 8


def list_string_teardown(holder):
    """holder: {"nodes": [string field per node, head to tail],
    "buffer": "heap" | "inline", "count": int}.
    Returns the ordered op list."""
    # The holder is the exact documented map, as in the sibling
    # list_teardown model: an extra or non-str key is a field
    # nobody modelled, not a spelling to silently ignore. The
    # buffer kind and count are also validated before the node
    # walk, so a malformed holder with a long chain refuses
    # instead of materialising every per-node op first; both
    # are still reloaded after the clear below.
    if type(holder) is not dict or set(holder) != {
            "nodes", "buffer", "count"} or any(
            type(key) is not str for key in holder):
        raise ValueError("holder is not an exact map")
    _buffer_kind(holder)
    _byte_count(holder)
    ops = []
    nodes = _field(holder, "nodes")
    if type(nodes) is not list:
        raise ValueError("nodes is not a list")
    seen_heap = set()
    for index, field in enumerate(nodes):
        # Each list entry is a distinct node with its own string
        # field: the same heap field object spelled twice is one
        # string (and node) freed twice, a double-free the drain
        # never performs. Distinct equal heap fields, and reused
        # short fields (which free no string), stay valid.
        if type(field) is tuple and len(field) == 2 and \
                type(field[0]) is str and field[0] == "heap":
            if id(field) in seen_heap:
                raise ValueError("heap string field aliases another node")
            seen_heap.add(id(field))
        op = dispose_string(field)
        if isinstance(op, tuple):
            ops.append((index, op[0], op[1]))
        else:
            ops.append((index, op))
        ops.append((index, "free_node", NODE_SIZE))
    size = _byte_count(holder)
    _buffer_kind(holder)
    ops.append(("memset_buffer", size))
    # 0x5d597ee and 0x5d597f3 reload both fields, even on an inline exit.
    begin = _buffer_kind(holder)
    release_size = _byte_count(holder)
    ops.append(("zero_slots", (0x10, 0x18)))
    if begin == "inline":
        ops.append("return_inline_buffer")
    else:
        ops.append(("free_buffer", release_size))
    return ops
