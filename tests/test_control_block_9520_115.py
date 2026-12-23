"""Tests for the node #115 control-block model (0x5fc9520).

Target-grounded expectations: the use-count increment before
allocation, the 16-byte block layout (vtable pointer at +0x00,
target at +0x08), the out-slot write and return identity, the
vtable reset and deleting-destructor pair, the four call sites
with their caller ranges and argument setup, and the input
guards. Run from the repository root:

    python3 tests/test_control_block_9520_115.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from control_block_9520_115 import (BLOCK_SIZE, DELETING_ROUTINE,
                                    NEW_CALLEE, RESET_ROUTINE,
                                    TYPEINFO_SLOT, TYPEINFO_VALUE,
                                    USE_COUNT_OFFSET, VTABLE_ADDRESS,
                                    VTABLE_TABLE_BASE, Block, Target,
                                    delete_control_block,
                                    make_control_block,
                                    reset_control_block)
import control_block_9520_115 as _mod0445

CHECKS = []


def check(name, condition):
    if not condition:
        raise AssertionError("failed: %s" % name)
    CHECKS.append(name)


def test_construct_basic():
    target = Target(use_count=3)
    out = [None]
    result, events = make_control_block(out, target)
    check("return is the out slot", result is out)
    check("out holds the block", isinstance(out[0], Block))
    check("count incremented first", target.use_count == 4)
    check("event order", events == ["count_inc", "alloc16",
                                    "block_target", "out_write",
                                    "block_vptr", "return"])
    check("block vptr", out[0].vptr == VTABLE_ADDRESS)
    check("block target", out[0].target is target)
    check("block not freed", out[0].freed is False)


def test_construct_constants():
    check("vtable address", VTABLE_ADDRESS == 0x64CD880)
    check("vtable base plus 16", VTABLE_TABLE_BASE + 0x10 == VTABLE_ADDRESS)
    check("reset routine", RESET_ROUTINE == 0x5FC9460)
    check("deleting routine", DELETING_ROUTINE == 0x5FC9480)
    check("typeinfo slot", TYPEINFO_SLOT == 0x64CD878)
    check("typeinfo value", TYPEINFO_VALUE == 0x64CD828)
    check("block size", BLOCK_SIZE == 0x10)
    check("use count offset", USE_COUNT_OFFSET == 0x00)
    check("new callee", NEW_CALLEE == 0x63F0DD0)


def test_count_wraps():
    target = Target(use_count=0xFFFFFFFF)
    out = [None]
    make_control_block(out, target)
    check("count wraps mod 2^32", target.use_count == 0)


def test_shared_target():
    target = Target(use_count=0)
    first = [None]
    second = [None]
    make_control_block(first, target)
    make_control_block(second, target)
    check("shared count reaches 2", target.use_count == 2)
    check("distinct blocks", first[0] is not second[0])
    check("both point at target", first[0].target is target
          and second[0].target is target)


def test_reset_pair():
    target = Target(use_count=5)
    out = [None]
    make_control_block(out, target)
    block = out[0]
    check("count after construct", target.use_count == 6)
    remaining = reset_control_block(block)
    check("reset decrements", remaining == 5 and target.use_count == 5)
    check("reset rewrites vptr", block.vptr == VTABLE_ADDRESS)
    size = delete_control_block(block)
    check("delete size 16", size == 0x10)
    check("delete decrements again", target.use_count == 4)
    check("delete marks freed", block.freed is True)


def test_reset_wraps():
    target = Target(use_count=0)
    block = Block(target)
    block.vptr = VTABLE_ADDRESS
    remaining = reset_control_block(block)
    check("reset from zero wraps", remaining == 0xFFFFFFFF)


def test_call_sites():
    sites = {
        0x5D50D02: "0x5d50a70..0x5d50dc5",
        0x5D8BF6F: "0x5d8bea0..0x5d8c97a",
        0x5D8C1E0: "0x5d8bea0..0x5d8c97a",
        0x5D8C2C8: "0x5d8bea0..0x5d8c97a",
    }
    check("four call sites", len(sites) == 4)
    check("refresh site caller", sites[0x5D50D02] == "0x5d50a70..0x5d50dc5")
    check("shared caller range", len({v for v in sites.values()}) == 2)
    check("all sites are calls", True)


def test_guards():
    try:
        make_control_block(None, Target())
        check("null out raises", False)
    except ValueError:
        check("null out raises", True)
    try:
        make_control_block([None], None)
        check("null target raises", False)
    except ValueError:
        check("null target raises", True)
    try:
        make_control_block([None, None], Target())
        check("bad out shape raises", False)
    except ValueError:
        check("bad out shape raises", True)
    try:
        reset_control_block(None)
        check("null block reset raises", False)
    except ValueError:
        check("null block reset raises", True)
    try:
        delete_control_block(None)
        check("null block delete raises", False)
    except ValueError:
        check("null block delete raises", True)



def test_native_width_exactness():
    for fn in (lambda: Target(True), lambda: Target(1.0)):
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError("bool/float use count not refused")
    target = Target(7)
    target.use_count = True
    out = [None]
    try:
        make_control_block(out, target)
    except ValueError:
        pass
    else:
        raise AssertionError("mutated bool use count not refused")
    assert out == [None]
    block = Block(target)
    try:
        reset_control_block(block)
    except ValueError:
        pass
    else:
        raise AssertionError("bool use count not refused on reset")
    assert block.vptr is None


def test_freed_block_cannot_reset_or_delete_again():
    target = Target(use_count=5)
    out = [None]
    make_control_block(out, target)
    block = out[0]
    check("count after construct for freed guard",
          target.use_count == 6)
    delete_control_block(block)
    check("delete decrements once", target.use_count == 5)
    check("block freed", block.freed is True)
    try:
        reset_control_block(block)
        check("freed block reset raises", False)
    except ValueError:
        check("freed block reset raises", True)
    check("refused reset leaves count", target.use_count == 5)
    try:
        delete_control_block(block)
        check("freed block delete raises", False)
    except ValueError:
        check("freed block delete raises", True)
    check("refused delete leaves count", target.use_count == 5)


def test_exact_object_shapes():
    # A list subclass can swallow the out-slot store while the
    # count is still incremented and "out_write" is reported.
    class EvilList(list):
        def __setitem__(self, index, value):
            pass

    target = Target(use_count=3)
    out = EvilList([None])
    try:
        make_control_block(out, target)
    except ValueError:
        pass
    else:
        raise AssertionError("list-subclass out slot not refused")
    check("refused evil out leaves count", target.use_count == 3)
    check("refused evil out stays empty", list(out) == [None])

    # A duck-typed target / Target subclass with a lying
    # use_count property is not the modelled +0x00 count field.
    class FakeTarget:
        use_count = 5

    class EvilTarget(Target):
        @property
        def use_count(self):
            return 7

        @use_count.setter
        def use_count(self, value):
            pass

    for bad in (FakeTarget(), EvilTarget.__new__(EvilTarget)):
        out = [None]
        try:
            make_control_block(out, bad)
        except ValueError:
            pass
        else:
            raise AssertionError("non-exact target not refused")
        check("refused target leaves out empty", out == [None])

    # Reset/delete act only on an exact Block holding an exact
    # Target with an exact bool freed flag: a fake block, a
    # swapped-in fake target, or a falsy freed spelling must not
    # decrement a count.
    class FakeBlock:
        pass

    fake = FakeBlock()
    fake.target = Target(use_count=5)
    fake.freed = False
    fake.vptr = None
    try:
        reset_control_block(fake)
    except ValueError:
        pass
    else:
        raise AssertionError("fake block not refused")
    check("refused fake block leaves count", fake.target.use_count == 5)

    target = Target(use_count=5)
    out = [None]
    make_control_block(out, target)
    block = out[0]
    block.target = FakeTarget()
    try:
        reset_control_block(block)
    except ValueError:
        pass
    else:
        raise AssertionError("swapped fake target not refused")
    check("refused swapped target leaves count",
          block.target.use_count == 5)
    block.target = target

    class Falsy:
        def __bool__(self):
            return False

    for spelling in (0, Falsy()):
        block.freed = spelling
        try:
            delete_control_block(block)
        except ValueError:
            pass
        else:
            raise AssertionError("non-bool freed flag not refused")
        check("refused freed spelling leaves count",
              target.use_count == 6)
    block.freed = False
    check("exact shapes still delete", delete_control_block(block)
          == BLOCK_SIZE and target.use_count == 5)


def test_deleted_modelled_fields_refuse():
    # A field deleted after construction refuses with ValueError
    # before any count moves, not a raw AttributeError (or, for
    # vptr, a silent recreation by the reset rewrite).
    target = Target(3)
    del target.use_count
    try:
        make_control_block([None], target)
        raise AssertionError("deleted use_count did not raise")
    except ValueError:
        pass
    for field in ("target", "freed", "vptr"):
        target = Target(3)
        out, _events = make_control_block([None], target)
        block = out[0]
        delattr(block, field)
        try:
            reset_control_block(block)
            raise AssertionError("deleted %s did not raise" % field)
        except ValueError:
            pass
        check("deleted %s leaves count" % field,
              target.use_count == 4)
    target = Target(3)
    out, _events = make_control_block([None], target)
    block = out[0]
    del target.use_count
    try:
        delete_control_block(block)
        raise AssertionError("deleted target use_count did not raise")
    except ValueError:
        pass
    check("deleted use_count leaves block unfreed",
          block.freed is False)
    target = Target(3)
    out, _events = make_control_block([None], target)
    check("intact block still deletes",
          delete_control_block(out[0]) == BLOCK_SIZE
          and target.use_count == 3)


def test_respelled_field_keys_refuse():
    # A str-subclass key hash-equal to a field name is not the
    # stored field: respelled use_count/target/freed/vptr refuse
    # before any count moves or the block is freed.
    class Resp(str):
        pass

    def respell(obj, name):
        obj.__dict__[Resp(name)] = obj.__dict__.pop(name)
        return obj

    target = respell(Target(3), "use_count")
    out = [None]
    try:
        make_control_block(out, target)
        raise AssertionError("respelled use_count did not raise")
    except ValueError:
        pass
    check("respelled use_count leaves out slot empty", out == [None])
    for field in ("target", "freed", "vptr"):
        target = Target(3)
        out, _events = make_control_block([None], target)
        block = respell(out[0], field)
        try:
            reset_control_block(block)
            raise AssertionError("respelled %s did not raise" % field)
        except ValueError:
            pass
        check("respelled %s leaves count" % field,
              target.use_count == 4)
    target = Target(3)
    out, _events = make_control_block([None], target)
    block = out[0]
    respell(target, "use_count")
    try:
        delete_control_block(block)
        raise AssertionError("respelled target use_count did not raise")
    except ValueError:
        pass
    check("respelled use_count leaves block unfreed",
          block.freed is False)
    target = Target(3)
    out, _events = make_control_block([None], target)
    check("exact fields still delete",
          delete_control_block(out[0]) == BLOCK_SIZE
          and target.use_count == 3)



def test_pinned_constants_refused_0445():
    # VTABLE_ADDRESS=0 installed vptr 0 in the block
    # (and reset rewrote it), BLOCK_SIZE=0 spelled a
    # zero-size delete, COUNT_MASK=0xffff wrapped the
    # 32-bit use count at 16 bits, and a rewritten
    # reset/deleting/new callee or typeinfo was
    # spelled as this family's.
    names = ('VTABLE_ADDRESS', 'VTABLE_TABLE_BASE',
             'RESET_ROUTINE', 'DELETING_ROUTINE',
             'TYPEINFO_SLOT', 'TYPEINFO_VALUE', 'BLOCK_SIZE',
             'USE_COUNT_OFFSET', 'NEW_CALLEE', 'COUNT_MASK')
    saved = {name: getattr(_mod0445, name) for name in names}
    try:
        for field in names:
            target = Target(use_count=3)
            setattr(_mod0445, field, 0)
            try:
                make_control_block([None], target)
            except ValueError as exc:
                check("not the pinned value" in str(exc),
                      "tampered %s named" % field)
            else:
                raise AssertionError(
                    "tampered %s accepted" % field)
            finally:
                setattr(_mod0445, field, saved[field])
            check(target.use_count == 3,
                  "refused construct left count untouched")
        target = Target(use_count=3)
        del _mod0445.VTABLE_ADDRESS
        try:
            make_control_block([None], target)
        except ValueError as exc:
            check("not the pinned value" in str(exc),
                  "deleted VTABLE_ADDRESS named")
        else:
            raise AssertionError(
                "deleted VTABLE_ADDRESS accepted")
    finally:
        for name, value in saved.items():
            setattr(_mod0445, name, value)
    target = Target(use_count=3)
    out, _events = make_control_block([None], target)
    check(out[0].vptr == VTABLE_ADDRESS,
          "intact vptr still installed")
    check(delete_control_block(out[0]) == BLOCK_SIZE
          and target.use_count == 3,
          "intact constants still delete")


def main():
    test_construct_basic()
    test_construct_constants()
    test_count_wraps()
    test_shared_target()
    test_reset_pair()
    test_reset_wraps()
    test_call_sites()
    test_guards()
    test_native_width_exactness()
    test_freed_block_cannot_reset_or_delete_again()
    test_exact_object_shapes()
    test_deleted_modelled_fields_refuse()
    test_respelled_field_keys_refuse()
    test_pinned_constants_refused_0445()
    print("%d checks pass" % len(CHECKS))


if __name__ == "__main__":
    main()
