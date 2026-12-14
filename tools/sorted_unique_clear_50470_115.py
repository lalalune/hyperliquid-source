"""Model of node #115 sorted-unique clear, 0x5d50470..0x5d506a8 (RE-001).

The routine clears one container (rdi = object, never returns normally:
it tail-jumps to 0x61bd0e0 with the object pointer). Object layout:
+0x00 head function pointer, +0x08/+0x10 its arguments, +0x18 chain
head, +0x20 flag byte, +0x28 pair-array begin, +0x30 pair-array end,
+0x38 pair-array capacity end. Each array element is 16 bytes: +0x00
argument qword, +0x08 disposer function pointer.

Order pinned from the disassembly: flag zero takes the free-only path
(no dispose, no virtual phase, head and chain untouched); flag nonzero
is cleared first, then the pair array is sorted ascending by unsigned
(first, second), adjacent duplicates are removed leaving one copy of
each distinct pair, each kept pair is disposed in sorted order by
calling its disposer with its argument, the array end is reset to
begin, then the virtual phase: the head (+0x00) is called with
(+0x08, +0x10) only when non-null, and only after a non-null head
call is the +0x18 chain walked (each node called with its
+0x08/+0x10, then deleted with size 0x20). A null head jumps
straight to zeroing +0x00 and +0x18: the chain is NOT walked, its
nodes are neither called nor deleted (abandoned under the zeroed
pointer). Afterwards +0x00 and +0x18 are zeroed, the buffer is
freed with size (+0x38 minus +0x28) when non-null, and the routine
tail-jumps. Duplicate copies beyond the new end are never disposed.
The sort-phase callees (0x5d4a3f0, 0x5d497e0) and the tail callee
(0x61bd0e0) are opaque here; the model implements the pinned
observable behavior (sorted unique order, once-each disposal).

An object is a dict with keys 'flag' (bool), 'pairs' (list of
(first, second) tuples, first/second unsigned ints; each element's
own +0x08 disposer is implicit),
'capacity_bytes' (int, the +0x38 minus +0x28 delete size),
'buffer_present' (bool, whether +0x28 is non-null), 'head'
(disposer id or None), 'head_args' (two-tuple), 'chain' (list of
{'func': id, 'args': two-tuple} dicts). The tracker is a dict with
'disposed' (list of (first, second) per disposed pair, in disposal
order), 'head_calls'
(list of (func, arg0, arg1)), 'chain_calls' (same shape) and
'chain_deleted' (list of delete sizes). The model never clears the
buffer pointer after freeing, mirroring the routine: a second clear
of a flag-cleared object frees the buffer again. Null object raises
NullObjectError: a model-only guard, not a binary claim (the binary
dereferences the pointer with no check).
"""


class NullObjectError(ValueError):
    pass


def _qword(value, name="pair field"):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & ((1 << 64) - 1)


def _exact_shape(value, kind, name):
    if type(value) is not kind:
        raise ValueError("%s must be an exact %s" % (name, kind.__name__))
    return value


def _field(mapping, name):
    _exact_shape(mapping, dict, "mapping")
    for key in mapping:
        if key == name and type(key) is not str:
            raise ValueError("%s key must be an exact string" % name)
    return mapping[name]


def _pair(value, name):
    if type(value) not in (list, tuple) or len(value) != 2:
        raise ValueError("%s must be an exact two-element pair" % name)
    return value[0], value[1]


def clear_container(obj, tracker):
    if obj is None:
        raise NullObjectError("null object")
    _exact_shape(obj, dict, "object")
    # Flag is the byte at +0x20; pair elements are qwords.
    flag = _field(obj, "flag")
    if type(flag) is int:
        flag &= 0xFF
    elif type(flag) is not bool:
        raise ValueError("flag must be a bool or exact integer byte")
    buffer_present = _field(obj, "buffer_present")
    if type(buffer_present) is not bool:
        raise ValueError("buffer_present must be an exact bool")
    freed = _qword(_field(obj, "capacity_bytes"), "capacity_bytes") \
        if buffer_present else None
    if flag:
        raw_pairs = _exact_shape(_field(obj, "pairs"), list, "pairs")
        pairs = sorted((_qword(_pair(p, "pair")[0]),
                         _qword(_pair(p, "pair")[1]))
                        for p in raw_pairs)
        _exact_shape(tracker, dict, "tracker")
        disposed = _exact_shape(_field(tracker, "disposed"), list,
                                "tracker disposed")
        head = _field(obj, "head")
        head_call = None
        chain_calls = []
        if head is not None:
            head_calls = _exact_shape(_field(tracker, "head_calls"),
                                      list, "tracker head_calls")
            chain = _exact_shape(_field(obj, "chain"), list, "chain")
            tracker_chain = _exact_shape(_field(tracker, "chain_calls"),
                                         list, "tracker chain_calls")
            tracker_deleted = _exact_shape(
                _field(tracker, "chain_deleted"), list,
                "tracker chain_deleted")
            a, b = _pair(_field(obj, "head_args"), "head_args")
            head_call = (head_calls, (head, a, b))
            for node in chain:
                _exact_shape(node, dict, "chain node")
                func = _field(node, "func")
                a, b = _pair(_field(node, "args"), "chain args")
                chain_calls.append((func, a, b))
        obj["flag"] = False
        kept = []
        for pair in pairs:
            if kept and kept[-1][0] == pair[0] and kept[-1][1] == pair[1]:
                continue
            kept.append(pair)
        for first, second in kept:
            disposed.append((first, second))
        obj["pairs"] = []  # array end reset to begin
        if head_call is not None:
            head_call[0].append(head_call[1])
            # The chain walk runs only after a non-null head call.
            for call in chain_calls:
                tracker_chain.append(call)
                tracker_deleted.append(32)  # 0x20 per node
        obj["head"] = None
        obj["chain"] = []
    return {"freed_bytes": freed, "tail": True}
