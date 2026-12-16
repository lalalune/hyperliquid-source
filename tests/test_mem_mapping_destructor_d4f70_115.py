"""Tests for the node #115 guarded mem-mapping release
model (tools/mem_mapping_destructor_d4f70_115.py, RE-001
work item RE-001-mem-mapping-destructor-d4f70-115).
Each check counts; the run prints "<n> checks pass"
and "ALL TESTS PASSED" on success.

Expectations are target-grounded, read from the
whole-function excerpt in the packet: the null guard
on the pair's pointer word (return at once, the
length word unread, no call, result 0), the single
munmap tail call with the pair's two words on the
non-null path (including a zero length), the munmap
return value passed through, and no memory written
on either path -- the pair itself is left byte-for-
byte intact.
"""

import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from mem_mapping_destructor_d4f70_115 import (  # noqa: E402
    mem_mapping_release,
)

CHECKS = [0]

MEM_SIZE = 0x10000
PAIR = 0x4000


def check(condition, label):
    assert condition, label
    CHECKS[0] += 1


class Env:
    """Recording munmap stub answering a preset result."""

    def __init__(self, result):
        self.result = result
        self.events = []

    def munmap(self, ptr, length):
        self.events.append(("munmap", ptr, length))
        return self.result


def fresh_mem(ptr, length, fill=0xA5):
    mem = bytearray([fill]) * MEM_SIZE
    mem[PAIR:PAIR + 8] = (ptr & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little")
    mem[PAIR + 8:PAIR + 16] = \
        (length & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little")
    return mem


def run(ptr, length, result=0):
    mem = fresh_mem(ptr, length)
    before = bytes(mem)
    env = Env(result)
    ret = mem_mapping_release(mem, PAIR, env)
    return ret, env, bytes(mem) == before


def main():
    # Null pointer: no call, result 0, memory untouched,
    # whatever the length word holds.
    for length in (0, 1, 0x1000, 0xFFFFFFFFFFFFFFFF):
        ret, env, clean = run(0, length)
        check(env.events == [], "null ptr: no munmap call")
        check(ret == 0, "null ptr: result is 0")
        check(clean, "null ptr: memory untouched")

    # Non-null pointer: exactly one munmap with the
    # pair's two words, result passed through, memory
    # untouched (the pair is NOT zeroed by the routine).
    for ptr, length in (
        (0x7F0000001000, 0),
        (0x7F0000001000, 1),
        (0x7F0000001000, 0x1000),
        (0x1000, 0x8000000000000000),
        (0xDEADBEEF0000, 0xFFFFFFFFFFFFFFFF),
        (PAIR, 0x2000),
    ):
        for result in (0, 0xFFFFFFFFFFFFFFFF, 0x1234):
            ret, env, clean = run(ptr, length, result)
            check(env.events == [("munmap", ptr, length)],
                  "one munmap with the pair's words")
            check(ret == result, "munmap result passed through")
            check(clean, "non-null: memory untouched")

    # The pair may sit anywhere; only its first 16
    # bytes are read.
    mem = bytearray([0x5A]) * MEM_SIZE
    alt = 0x8000
    mem[alt:alt + 8] = (0x7F0000002000).to_bytes(8, "little")
    mem[alt + 8:alt + 16] = (0x3000).to_bytes(8, "little")
    env = Env(0)
    ret = mem_mapping_release(mem, alt, env)
    check(env.events == [("munmap", 0x7F0000002000, 0x3000)],
          "pair at an arbitrary address")
    check(ret == 0, "arbitrary address: result 0")

    # -- Native-width exactness: a bool pair address must not
    #    alias address 1, a list is not model memory, and a
    #    multi-byte-format memoryview reads as its bytes. --
    mem = fresh_mem(0x7F0000001000, 0x1000)
    for fn in (lambda: mem_mapping_release(mem, True, Env(0)),
               lambda: mem_mapping_release(list(mem), PAIR, Env(0)),
               lambda: mem_mapping_release(mem, PAIR + 0x10000, Env(0))):
        try:
            fn()
        except ValueError:
            check(True, "non-exact pair/mem refused")
        else:
            check(False, "non-exact pair/mem refused")
    from array import array
    words = array("Q", bytes(mem))
    env = Env(0)
    ret = mem_mapping_release(memoryview(words), PAIR, env)
    check(env.events == [("munmap", 0x7F0000001000, 0x1000)],
          "multi-byte memoryview mem reads as bytes")
    check(ret == 0, "memoryview mem result")

    print("%d checks pass" % CHECKS[0])
    print("ALL TESTS PASSED")
    return 0



class MemMappingDestructorD4f70115ExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'tools', 'mem_mapping_destructor_d4f70_115.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        mem = bytearray(0x10000)
        mem[0x4000:0x4008] = (0x5000).to_bytes(8, 'little')
        mem[0x4008:0x4010] = (0x1000).to_bytes(8, 'little')
        with self.assertRaises(ValueError):
            tool._rd64(bytes(mem), True)
        class Mem(bytearray):
            pass
        with self.assertRaises(ValueError):
            tool.mem_mapping_release(Mem(mem), 0x4000, object())
        with self.assertRaises(ValueError):
            tool.mem_mapping_release(bytes(mem), True, object())
        class Env:
            def munmap(self, ptr, length):
                return (ptr, length)
        self.assertEqual(tool.mem_mapping_release(bytes(mem), 0x4000, Env()),
                         (0x5000, 0x1000))
        tool._exact_tables()


if __name__ == "__main__":
    raise SystemExit(main())
