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
        raise ValueError("string field is not a pair: %r" % (field,))
    if field[0] == "short":
        if len(field) != 1:
            raise ValueError("string field is not a pair: %r" % (field,))
        return "skip_string"
    if field[0] != "heap" or len(field) != 2:
        raise ValueError("unknown string field kind %r" % (field[0],))
    capacity = _qword("capacity", field[1])
    return ("free_string", (capacity + 1) & MASK64)


def _buffer_kind(holder):
    kind = holder["buffer"]
    if type(kind) is not str or kind not in ("heap", "inline"):
        raise ValueError("unknown buffer kind")
    return kind


def _byte_count(holder):
    count = _qword("count", holder["count"])
    return (count * 8) & MASK64


def list_string_teardown(holder):
    """holder: {"nodes": [string field per node, head to tail],
    "buffer": "heap" | "inline", "count": int}.
    Returns the ordered op list."""
    if not isinstance(holder, dict):
        raise ValueError("holder must be a dict")
    ops = []
    nodes = holder["nodes"]
    try:
        stored_nodes = dict.__getitem__(holder, "nodes")
    except KeyError:
        raise ValueError("holder nodes is not a stored field")
    if nodes is not stored_nodes:
        raise ValueError("holder nodes does not read its stored field")
    if type(nodes) is not list:
        raise ValueError("nodes is not a list: %r" % (nodes,))
    for index, field in enumerate(nodes):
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
