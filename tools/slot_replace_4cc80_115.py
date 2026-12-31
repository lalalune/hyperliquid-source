"""Python model of the node #115 slot replace routine (0x5d4cc80).

The routine replaces the node held in one slot. It takes an
output Status buffer (called owner here) in rdi, a key object in rsi, two
values in rdx and rcx, and a slot pointer in r8 (the address
of a pointer variable, not the node itself). The key object's
flag byte at +0x4c9 selects which of two node shapes is built
and which insert callee runs; the slot's old node, when
present, is released through its vtable slot +0x8, and the new
node supplies the output status through its vtable slot +0x38.
The insert callees, the release, and the notify call
are opaque here: only their argument lists and order are
pinned. The stack canary check before the return is not
modelled: it cannot change the observable semantics on the
non-fault path.
"""
from decimal import Decimal
from fractions import Fraction
from types import MappingProxyType

NODE_SIZE = 0x70
FLAG_OFFSET = 0x4C9
VTABLE_FLAG_ZERO = 0x64D2C38
VTABLE_FLAG_NONZERO = 0x64D2CA0
INSERT_CALLEE_FLAG_ZERO = 0x606C680
INSERT_CALLEE_FLAG_NONZERO = 0x606EF50
REPORT_CALLEE = 0x61CF670
OPERATOR_NEW = 0x63F0DD0
# The null-slot report block, as four qwords on the stack:
# two Slice values (message pointer, length, detail pointer, length).
REPORT_BLOCK = (0x960EE0, 0x20, 0x4376FD, 0)
REPORT_MESSAGE = b"stats_iterator not preallocated."
# InvalidArgument at 0x5d4ce43. Code 4 with subcode and severity zero.
# esi = 4, edx = 0, rcx = &block, r8 = &block + 0x10, r9 = 0.
REPORT_REGS = MappingProxyType({"esi": 4, "edx": 0, "r9": 0})

FIELD_ADDR = "field_addr"
_MASK64 = (1 << 64) - 1


def _exact_qword(value, name):
    """Read a native qword field/operand at exact integer width.

    Integer spellings wrap mod 2**64 and a bool must not alias
    1; opaque non-integer value tokens pass through unchanged.
    """
    if type(value) is int:
        return value & _MASK64
    # A bool/int-subclass or float/complex/Decimal/Fraction
    # spelling is not an opaque token: 0.0 and Decimal(0)
    # hash/compare as qword 0 (1.0 as qword 1) yet were stored
    # verbatim at +0x10/+0x18. Refuse them before allocating.
    if isinstance(value, (int, float, complex, Decimal, Fraction)):
        raise ValueError("%s must be an exact integer" % name)
    return value


def _is_null_pointer(value, name):
    """True for a null pointer spelling: None or a qword zero."""
    if value is None:
        return True
    if type(value) is int:
        return value & _MASK64 == 0
    # Same inexact spellings as _exact_qword: 0.0/Decimal(0)
    # compare as the null qword yet read as a live old node and
    # were released through the vtable. Refuse, do not release.
    if isinstance(value, (int, float, complex, Decimal, Fraction)):
        raise ValueError("%s pointer must be an exact integer" % name)
    return False


def _field(obj, name, what):
    # A modelled field deleted after construction is a malformed
    # spelling like any other: refuse with ValueError instead of
    # crashing raw with AttributeError. The field must be spelled
    # by an exact str key in an exact instance dict: a str-subclass
    # key, or a dict subclass installed as __dict__ lying through
    # __contains__/__getitem__, must not spell the +0x4c9 flag byte
    # that selects the node shape and insert callee.
    fields = obj.__dict__
    if type(fields) is not dict or not any(
            type(key) is str and key == name for key in fields):
        raise ValueError("%s is missing field %r" % (what, name))
    return fields[name]


class Key:
    """A key object carrying only its +0x4c9 flag byte."""

    def __init__(self, flag_byte):
        self.flag_byte = flag_byte


class Node:
    """A freshly allocated node: its fields as written by the routine."""

    def __init__(self):
        self.fields = {}


class RecordingHooks:
    """Stand-in callees that record every call in order."""

    def __init__(self):
        self.events = []

    def alloc(self, size):
        self.events.append(("alloc", size))
        return Node()

    def insert_a(self, node, a, b):
        self.events.append(("insert_a", node, a, b))

    def insert_b(self, node, a, b):
        self.events.append(("insert_b", node, a, b))

    def release(self, node):
        self.events.append(("release", node))

    def notify(self, owner, node):
        self.events.append(("notify", owner, node))

    def report(self, block, regs):
        self.events.append(("report", block, regs))


def slot_replace(owner, key, a, b, slot, hooks):
    """Replace the node in slot, following 0x5d4cc80.

    slot is None (a null slot pointer) or a one-element list
    holding the current node or None. Returns the owner.
    """
    if _is_null_pointer(slot, "slot"):
        # Status writes through the output pointer and allocates its
        # message. This hook records the inputs only. No node is built.
        hooks.report(REPORT_BLOCK, REPORT_REGS)
        return owner
    if _is_null_pointer(key, "key"):
        # The binary reads the flag byte unconditionally once
        # the slot pointer is non-null; there is no null check.
        raise ValueError("key object must be non-null: the routine "
                         "reads its +0x4c9 flag byte unconditionally")
    # The key is the modelled rsi object: a duck-typed or
    # subclass key can spell the +0x4c9 flag byte through a
    # property that answers differently at the validation
    # read and the arm read, selecting a node shape/insert
    # callee the stored byte never chose. (The null-slot
    # report above never reads the key, so it stays unread
    # there.)
    if type(key) is not Key:
        raise ValueError("key must be an exact Key")
    # Validate the flag byte and the two qword values before
    # allocating, so a malformed operand leaves no node behind:
    # the flag is one byte and a/b are stored as qwords at
    # +0x10/+0x18 (wide spellings wrap, bools do not alias 1).
    if type(slot) is not list or len(slot) != 1:
        raise ValueError("slot must be a one-element list holding "
                         "the current node or None")
    # The old node slot is read before allocating too, so a
    # bool old node refuses with no node left behind.
    _is_null_pointer(slot[0], "old node")
    flag_byte = _field(key, "flag_byte", "key")
    if type(flag_byte) is not int:
        raise ValueError("flag byte must be an exact integer")
    a = _exact_qword(a, "value a")
    b = _exact_qword(b, "value b")
    node = hooks.alloc(NODE_SIZE)
    # The allocator hands back the modelled node: any other
    # object crashed raw on the field writes below (or spelled
    # them through a foreign fields mapping), after the alloc
    # already ran. Refuse a non-Node / non-dict-fields result
    # before any field store or insert callee.
    if type(node) is not Node or type(getattr(node, "fields", None)) is not dict:
        raise ValueError("alloc must return an exact Node with dict fields")
    flag_zero = (flag_byte & 0xFF) == 0
    node.fields[0x00] = VTABLE_FLAG_NONZERO
    if flag_zero:
        node.fields[0x00] = VTABLE_FLAG_ZERO
    else:
        # Only the flag-nonzero path zeroes +0x08; the
        # flag-zero path leaves it untouched by this routine.
        node.fields[0x08] = 0
    node.fields[0x10] = a
    node.fields[0x18] = b
    node.fields[0x28] = 0
    node.fields[0x30] = 0
    node.fields[0x38] = (FIELD_ADDR, 0x28)
    node.fields[0x40] = (FIELD_ADDR, 0x28)
    node.fields[0x48] = 0
    node.fields[0x50] = 0
    node.fields[0x54] = 0
    node.fields[0x58] = 0
    node.fields[0x60] = 1
    node.fields[0x68] = key
    if flag_zero:
        hooks.insert_a(node, a, b)
    else:
        hooks.insert_b(node, a, b)
    old = slot[0]
    old_is_null = _is_null_pointer(old, "old node")
    slot[0] = node
    if not old_is_null:
        hooks.release(old)
    hooks.notify(owner, node)
    return owner
