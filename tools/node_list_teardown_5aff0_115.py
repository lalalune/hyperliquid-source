"""Model of node #115 routine 0x5d5aff0: teardown of a holder that
owns a linked list of 0x10-byte plain nodes plus a qword buffer.

Holder layout as the routine uses it: buffer begin at +0x00,
buffer slot count at +0x08, list head at +0x10. The routine
never reads holder bytes at +0x18 except to zero them, and never
touches +0x20..+0x30 except to compare the buffer begin against
the holder+0x30 address, so those fields carry no claimed role
beyond what is stated here.

List phase: the head at +0x10 is followed through each node's
+0x00 next pointer, and every node is freed with a sized delete
of exactly 0x10 bytes; a null head skips the phase, and no node
payload is read. Buffer phase (always runs, even when the list
phase skipped): the buffer is zeroed with memset(begin, 0,
count * 8), the fields at +0x10 and +0x18 are zeroed, and then,
unless the begin pointer equals the holder+0x30 address (the
holder's own inline storage, which is not freed), the buffer is
freed with a tail-jump sized delete of count * 8 bytes. The
holder itself is never freed. The routine pushes rbp and rbx,
reserves 8 bytes of stack, and performs no canary check.

Representation: a holder is a dict with "nodes" (list, in walk
order; each entry is a placeholder because no payload is read),
"begin" (int address or None), "count" (int slot count) and
"inline" (bool: True when begin equals the holder+0x30 address).
``destroy`` returns the ordered event list: ("free", 16) per
node, ("zero", count * 8) for the memset, and ("free_span",
count * 8) for the buffer free when the buffer is not inline.
A null begin paired with a nonzero byte span (count * 8 in qword
arithmetic) raises ValueError, mirroring that the routine would
zero through a null base. A nonzero count whose span wraps to
zero writes nothing there and tears down normally.
"""

NODE_SIZE = 0x10
MASK64 = (1 << 64) - 1


def destroy(holder, events=None):
    """Return the ordered teardown events for ``holder``."""
    if events is None:
        events = []
    elif type(events) is not list:
        raise ValueError("events must be a plain list")
    if type(holder) is not dict or set(holder) != {
            "nodes", "begin", "count", "inline"} or any(
            type(key) is not str for key in holder):
        raise ValueError("holder is not an exact map")
    count = holder["count"]
    if type(count) is not int:
        raise ValueError("count is not a qword")
    # MASK64 is the native qword width: a rebound or deleted
    # module constant is not that width -- MASK64=0 masked the
    # slot count to 0 so the buffer span collapsed, and a
    # deleted constant crashed raw.
    if type(globals().get("MASK64")) is not int or \
            globals().get("MASK64") != (1 << 64) - 1:
        raise ValueError("teardown mask constant is not the qword mask")
    count &= MASK64
    begin = holder["begin"]
    if begin is not None and type(begin) is not int:
        raise ValueError("begin is not a qword pointer")
    if type(holder["inline"]) is not bool:
        raise ValueError("inline must be a bool")
    begin_null = begin is None or begin & MASK64 == 0
    if begin_null and holder["inline"]:
        raise ValueError("inline buffer with a null begin")
    # 0x5d5b033 (lea 0x0(,%rax,8),%rdx) and 0x5d5b061 (shl $0x3,%rsi)
    # scale the count in qword arithmetic; the count itself is never
    # tested, so only a nonzero span zeroes through a null base.
    span = (count * 8) & MASK64
    if begin_null and span != 0:
        raise ValueError("null buffer begin with nonzero span")
    if type(holder["nodes"]) is not list:
        raise ValueError("nodes is not a list")
    if events is holder["nodes"]:
        # The walk appends one free event per node to `events`
        # while iterating `nodes`: the same list in both roles
        # grows as fast as it is walked and the teardown never
        # terminates, freeing nodes nobody modelled. Refuse the
        # alias before the first event lands.
        raise ValueError("events must not alias the node list")
    if holder["nodes"]:
        # NODE_SIZE is the sized-delete size the binary passes:
        # rebound, the model freed a size no node has; deleted,
        # it crashed raw. Checked only on the arm that frees.
        if type(globals().get("NODE_SIZE")) is not int or \
                globals().get("NODE_SIZE") != 0x10:
            raise ValueError("node size constant is not 0x10")
    for _node in holder["nodes"]:
        events.append(("free", NODE_SIZE))
    events.append(("zero", span))
    if not holder["inline"]:
        events.append(("free_span", span))
    return events
