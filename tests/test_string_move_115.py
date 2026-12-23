"""Tests for tools/string_move_115.py (node #115 string move helper).

The model is validated against target-grounded expectations: a
heap source is taken over by buffer exchange, an inline source
is copied into the destination's own buffer, the source is
always left empty, and a self move empties the string.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from string_move_115 import HeapBuffer, StringObj, move_assign

_checks = []


def check(name, cond):
    _checks.append((name, bool(cond)))
    if not cond:
        print("FAIL:", name)


def heap(data, capacity=None):
    return StringObj(data, heap=True, capacity=capacity)


def inline(data):
    return StringObj(data)


# Heap source into a heap destination: buffer exchange.
dst = heap(b"old-destination-data", capacity=32)
src = heap(b"hello", capacity=20)
old_dst_buf = dst.ptr
old_src_buf = src.ptr
move_assign(dst, src)
check("heap->heap dst takes src content", dst.content() == b"hello")
check("heap->heap dst takes src buffer", dst.ptr is old_src_buf)
check("heap->heap dst takes src capacity", dst.capacity == 20)
check("heap->heap src takes old dst buffer", src.ptr is old_dst_buf)
check("heap->heap src takes old dst capacity", src.capacity == 32)
check("heap->heap src emptied", src.size == 0 and src.content() == b"")
check("heap->heap src old buffer NUL at 0",
      old_dst_buf.data[0] == 0)
check("heap->heap src old buffer keeps tail",
      bytes(old_dst_buf.data[1:4]) == b"ld-")

# Heap source into an inline destination: src becomes inline-empty.
dst = inline(b"tiny")
src = heap(b"a much longer heap string", capacity=40)
old_src_buf = src.ptr
move_assign(dst, src)
check("heap->inline dst takes src content",
      dst.content() == b"a much longer heap string")
check("heap->inline dst takes src buffer", dst.ptr is old_src_buf)
check("heap->inline src is inline", src.is_inline)
check("heap->inline src emptied", src.size == 0)
check("heap->inline src inline NUL at 0", src.inline_buf[0] == 0)

# Inline source into a heap destination: copy, dst keeps its buffer.
dst = heap(b"previous heap contents here", capacity=32)
src = inline(b"copy-me")
old_dst_buf = dst.ptr
move_assign(dst, src)
check("inline->heap dst content copied", dst.content() == b"copy-me")
check("inline->heap dst keeps buffer", dst.ptr is old_dst_buf)
check("inline->heap dst keeps capacity", dst.capacity == 32)
check("inline->heap src emptied", src.size == 0)
check("inline->heap src inline NUL at 0", src.inline_buf[0] == 0)

# Inline source into an inline destination: copy.
dst = inline(b"old")
src = inline(b"new-value")
move_assign(dst, src)
check("inline->inline dst content", dst.content() == b"new-value")
check("inline->inline dst stays inline", dst.is_inline)
check("inline->inline src emptied", src.size == 0)

# Empty inline source: destination size 0 with a NUL, source emptied.
dst = heap(b"nonempty", capacity=32)
src = inline(b"")
move_assign(dst, src)
check("empty src dst size 0", dst.size == 0 and dst.content() == b"")
check("empty src dst NUL at 0", dst.buffer()[0] == 0)
check("empty src src emptied", src.size == 0)

# One-byte inline source: the single-byte fast path, same effect.
dst = inline(b"zzzz")
src = inline(b"q")
move_assign(dst, src)
check("one-byte dst content", dst.content() == b"q")
check("one-byte dst NUL past byte", dst.buffer()[1] == 0)
check("one-byte src emptied", src.size == 0)

# Maximum inline source (15 bytes) into an inline destination.
dst = inline(b"")
src = inline(b"123456789012345")
move_assign(dst, src)
check("15-byte dst content", dst.content() == b"123456789012345")
check("15-byte dst NUL at 15", dst.buffer()[15] == 0)
check("15-byte src emptied", src.size == 0)

# Self move empties, for both heap and inline strings.
obj = heap(b"self heap", capacity=24)
buf = obj.ptr
move_assign(obj, obj)
check("self heap emptied", obj.size == 0 and obj.content() == b"")
check("self heap keeps buffer", obj.ptr is buf)
check("self heap keeps capacity", obj.capacity == 24)
check("self heap NUL at 0", buf.data[0] == 0)
obj = inline(b"self inline")
move_assign(obj, obj)
check("self inline emptied", obj.size == 0 and obj.content() == b"")
check("self inline stays inline", obj.is_inline)
check("self inline NUL at 0", obj.inline_buf[0] == 0)

# Null-pointer destination with a heap source: src goes inline-empty.
dst = StringObj(b"", null_pointer=True)
src = heap(b"takeover", capacity=20)
old_src_buf = src.ptr
move_assign(dst, src)
check("null dst takes src buffer", dst.ptr is old_src_buf)
check("null dst content", dst.content() == b"takeover")
check("null dst src inline-empty",
      src.is_inline and src.size == 0)

# Guards: paths the binary leaves unchecked raise instead of
# silently producing a wrong model.
try:
    move_assign(StringObj(b"", null_pointer=True), inline(b"x"))
    check("null dst copy path raises", False)
except ValueError:
    check("null dst copy path raises", True)
try:
    small = StringObj(b"", heap=True, capacity=16)
    small.ptr.data = bytearray(4)
    move_assign(small, inline(b"123456789012345"))
    check("undersized dst copy raises", False)
except ValueError:
    check("undersized dst copy raises", True)

# HeapBuffer helper sanity: capacity + 1 bytes, NUL terminated.
buf = HeapBuffer(b"abc", capacity=10)
check("heap buffer length", len(buf.data) == 11)
check("heap buffer NUL", buf.data[3] == 0)


def main():
    failed = [name for name, ok in _checks if not ok]
    print("%d checks, %d failed" % (len(_checks), len(failed)))
    return 1 if failed else 0



# Native-width reads: size/capacity are qword fields (+0x08/+0x10).
_wide = HeapBuffer(b"abc", capacity=(1 << 64) + 10)
check("wide heap capacity reads low", _wide.capacity == 10
      and len(_wide.data) == 11)
_src = heap(b"x" * 20, capacity=30)
_src.size = (1 << 64) + 5
_src.capacity = (1 << 64) + 30
_dst = inline(b"hi")
move_assign(_dst, _src)
check("heap move masks size/capacity", _dst.size == 5
      and _dst.capacity == 30 and _dst.content() == b"x" * 5)
_src = inline(b"abc")
_src.size = (1 << 64) + 3
_dst = inline(b"0123456789")
move_assign(_dst, _src)
check("inline move masks size", _dst.size == 3
      and _dst.content() == b"abc")
_src = inline(b"abc")
_src.size = True
try:
    move_assign(inline(b"0123456789"), _src)
    check("bool size refused", False)
except ValueError:
    check("bool size refused", True)
_self = inline(b"abc")
_self.capacity = True  # unread on the self-move path
move_assign(_self, _self)
check("self move leaves capacity unread", _self.size == 0
      and _self.capacity is True)


# Null source pointer: not inline (inline is exactly ptr naming
# the object's own inline buffer), so the buffer-exchange arm
# runs: dst takes the null pointer/size/capacity, src is left
# inline-empty. It must not copy the source's inline buffer.
_src = StringObj(b"abc", null_pointer=True, capacity=15)
_dst = inline(b"tiny")
move_assign(_dst, _src)
check("null src dst takes null pointer", _dst.ptr is None)
check("null src dst takes size/capacity",
      _dst.size == 3 and _dst.capacity == 15)
check("null src src inline-empty",
      _src.is_inline and _src.size == 0 and _src.inline_buf[0] == 0)


# Null-qword pointer spellings: a plain integer 0 (or 2**64
# wrapping to it) is the null pointer, exactly like None, on
# the self-move, heap-exchange and copy-guard paths.
for _null_ptr in (0, 2 ** 64):
    _obj = inline(b"abc")
    _obj.ptr = _null_ptr
    check("null qword content empty: %r" % _null_ptr,
          _obj.content() == b"" and _obj.buffer() is None)
    move_assign(_obj, _obj)
    check("null qword self move inline: %r" % _null_ptr,
          _obj.is_inline and _obj.size == 0
          and _obj.inline_buf[0] == 0)
    _dst = inline(b"tiny")
    _dst.ptr = _null_ptr
    _src = heap(b"takeover", capacity=20)
    _buf = _src.ptr
    move_assign(_dst, _src)
    check("null qword dst takes src buffer: %r" % _null_ptr,
          _dst.ptr is _buf and _dst.content() == b"takeover")
    check("null qword dst src inline-empty: %r" % _null_ptr,
          _src.is_inline and _src.size == 0)
    _dst = inline(b"tiny")
    _dst.ptr = _null_ptr
    try:
        move_assign(_dst, inline(b"x"))
        check("null qword dst copy raises: %r" % _null_ptr, False)
    except ValueError:
        check("null qword dst copy raises: %r" % _null_ptr, True)


# Exact-type reads: size/capacity are native qwords, so an int
# subclass must be refused like bool -- its __and__ can lie about
# the masked value (here reporting size 0 for a 3-byte source).
class _LyingInt(int):
    def __and__(self, other):
        return 0


_src = inline(b"abc")
_src.size = _LyingInt(3)
try:
    move_assign(inline(b"0123456789"), _src)
    check("int subclass size refused", False)
except ValueError:
    check("int subclass size refused", True)
try:
    HeapBuffer(b"abc", capacity=_LyingInt(20))
    check("int subclass capacity refused", False)
except ValueError:
    check("int subclass capacity refused", True)

# Exact shapes: operands, pointers and buffers are the modelled
# objects, validated before any field is written.
def _refused(name, fn):
    try:
        fn()
    except ValueError:
        check(name, True)
    else:
        check(name, False)


_refused("heap contents past capacity refused",
         lambda: HeapBuffer(b"abc", capacity=2))
_refused("list contents refused",
         lambda: HeapBuffer([97, 98, 99], capacity=10))
_refused("str contents refused", lambda: inline("abc"))
_refused("truthy heap spelling refused",
         lambda: StringObj(b"abc", heap="false"))
_refused("duck operand refused",
         lambda: move_assign(inline(b"x"), object()))


class _InlineSpelling:
    def __eq__(self, other):
        return other == "inline"


_src = heap(b"hello world hello", capacity=20)
_src.ptr = _InlineSpelling()
_dst = inline(b"tiny")
_refused("lying inline pointer refused",
         lambda: move_assign(_dst, _src))
check("refused move leaves dst untouched",
      _dst.content() == b"tiny" and _dst.is_inline)

_src = inline(b"abc")
_src.size = 20  # past the 15-byte inline buffer
_dst = heap(b"previous heap contents", capacity=32)
_refused("oversized inline source refused",
         lambda: move_assign(_dst, _src))
check("oversized inline refusal keeps dst buffer",
      len(_dst.ptr.data) == 33
      and _dst.content() == b"previous heap contents")

_src = heap(b"hello", capacity=20)
_src.size = 25  # past its capacity
_refused("heap size past capacity refused",
         lambda: move_assign(inline(b"x"), _src))

_dst = heap(b"destination data here", capacity=32)
_src = heap(b"source data here!", capacity=32)
_src.ptr = _dst.ptr  # one allocation, two owners
_refused("shared heap buffer refused",
         lambda: move_assign(_dst, _src))

_dst = inline(b"old")
_src = inline(b"new")
_src.inline_buf = _dst.inline_buf
_refused("shared inline buffer refused",
         lambda: move_assign(_dst, _src))
check("shared inline refusal keeps both",
      _dst.content() == b"old" and _src.size == 3)

_src = inline(b"abc")
_src.inline_buf = bytearray(4)
_refused("short inline buffer refused",
         lambda: move_assign(inline(b"x"), _src))

_src = heap(b"hello world hello", capacity=20)
_src.ptr = 0x1234  # a bare address is not the modelled buffer
_refused("bare address pointer refused",
         lambda: move_assign(inline(b"x"), _src))

# A strided/multi-dimensional view is not the string contents:
# bytes() compacts/flattens it, so the buffer would hold bytes
# the caller never supplied (b"aXbX"[::2] stored as b"ab").
from array import array as _array
_refused("strided heap contents refused",
         lambda: HeapBuffer(memoryview(bytearray(b"aXbX"))[::2],
                            capacity=10))
_refused("reversed heap contents refused",
         lambda: HeapBuffer(memoryview(bytearray(b"abc"))[::-1],
                            capacity=10))
_refused("2d heap contents refused",
         lambda: HeapBuffer(
             memoryview(_array("B", b"abcd")).cast("B", [2, 2]),
             capacity=10))
check("contiguous view contents kept",
      HeapBuffer(memoryview(b"abc"), capacity=10).data[:3] == b"abc")

# Exact stored slots: getattr spelled a deleted slot through a
# class attribute and found a str-subclass instance-dict key
# through hash equality, so the move ran on a field nobody
# stored.
class _SubStr(str):
    pass


_dst = inline(b"old")
_src = inline(b"new")
del _src.size
StringObj.size = 3
try:
    _refused("class-attribute size slot refused",
             lambda: move_assign(_dst, _src))
finally:
    del StringObj.size
check("class-attribute refusal keeps dst", _dst.content() == b"old")

_dst = inline(b"old")
_src = heap(b"hello world hello", capacity=20)
_state = _src.__dict__
_state[_SubStr("ptr")] = _state.pop("ptr")
_refused("str-subclass ptr slot refused",
         lambda: move_assign(_dst, _src))
check("str-subclass refusal keeps dst", _dst.content() == b"old")

_dst = inline(b"old")
_src = inline(b"new")
move_assign(_dst, _src)
check("exact stored slots still move", _dst.content() == b"new")


# Exact stored pointer/buffer fields 1815: is_inline and
# HeapBuffer.content refuse malformed stored spellings with
# ValueError instead of answering/dying raw; exact arms unchanged.
check("exact inline arm reads inline", inline(b"hi").is_inline is True)
check("exact heap arm reads non-inline", heap(b"hi").is_inline is False)
check("exact null arm reads non-inline",
      StringObj(null_pointer=True).is_inline is False)
for _bad_ptr in ("\ud800", 12345, ["inline"]):
    _obj = inline(b"hi")
    _obj.ptr = _bad_ptr
    _refused("malformed stored ptr refused by is_inline",
             lambda _obj=_obj: _obj.is_inline)
_obj = inline(b"hi")
del _obj.ptr
_refused("deleted ptr slot refused by is_inline", lambda: _obj.is_inline)
_buf = HeapBuffer(b"abc", capacity=10)
check("exact heap content unchanged", _buf.content()[:3] == b"abc")
for _bad_data in ("\ud800", [97, 98, 99], None):
    _buf = HeapBuffer(b"abc", capacity=10)
    _buf.data = _bad_data
    _refused("malformed stored heap data refused by content",
             _buf.content)
_buf = HeapBuffer(b"abc", capacity=10)
del _buf.data
_refused("deleted heap data slot refused by content", _buf.content)

if __name__ == "__main__":
    sys.exit(main())
