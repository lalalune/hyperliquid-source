"""RE-008 #3926. Static #115 second timer dispatch and empty-prefix branch."""
from hashlib import sha256
from struct import pack

import node115_consensus_timeout_flow as f

if not __debug__:
    raise RuntimeError("Assertions required")


class Boundary(Exception):
    pass


class Second(f.FlowRun):
    def random_start(self, m):
        m.regs[f.RAX] = 6

    def poll(self, m):
        assert m.regs[f.RDI] == f.TIMER_AT + 0x100
        m.regs[f.RAX] = 0

    def prepare(self, m):
        assert m.regs[f.RDI] == f.STATE_AT
        if 0x2e09af3 in m.seen:
            raise Boundary  # second call, after the selector and event dispatch
        super().prepare(m)


def dispatch(image, count, voted, patches=None):
    run = Second(image, patches)
    case = f.default_case(fresh=True, lookup_match=True, count=count, voted=voted)
    try:
        run.run(case)
    except Boundary:
        assert {0x2cddbd4, 0x2af7ed9, 0x2e09adb} <= run.machine.seen
        state = run.memory.bytes_at(f.STATE_AT, 0xbd8)
        assert state[0xb9c:0xba8] == pack("<III", *case["stamp"])
        assert f.qword(state, 0x8c8) == count and f.qword(state, 0x3d0) == 0
        return tuple(state[i] for i in (0xaa0, 0xac0, 0x8d0, 0x8d1))
    raise AssertionError("missing proposal call")


def watermark(image, flag):
    m = f.Machine(image)
    m.memory.reset(0x40000)
    m.memory.write(f.STATE_AT + 0x8d1, 1, flag)
    m.memory.write(f.STATE_AT + 0xae0, 8, 251)
    m.memory.write(f.STATE_AT + 0xaf0, 8, 250)

    def stop(machine, row):
        raise Boundary

    m.intercepts.update({0x2e145a7: stop, 0x2e14c30: stop})
    # Empty prefix after pending scan exhaustion, no allocated buffer.
    m.memory.write(f.STACK_TOP - 0x108 + 0x10, 8, 0)
    m.memory.write(f.STACK_TOP - 0x108 + 0x40, 8, 0)
    try:
        m.run(0x2e1522c, {f.R12: f.STATE_AT})
    except Boundary:
        mark = m.memory.read(f.STATE_AT + 0xaf0, 8)
        assert mark == (251 if flag == 1 else 250)
        return mark
    raise AssertionError("unknown branch exit")


image = f.load_image()
print("RE-008 #3926 Linux x86-64 #115", f.SHA256)
for va in (f.OUTER, f.SELECTOR, f.EVENT_HANDLER, f.INITIAL_PREPARE, 0x2e08750, 0x2e19920):
    start, end = image.exact_fde(va)
    offset = image.offset(start)
    print("FDE", hex(start), hex(end), hex(offset),
          sha256(image.blob[offset:offset + end - start]).hexdigest())
for table, index, expected in [(0x60433c, 6, 0x2af7ed9), (0x6160e8, 3, 0x2e09adb)]:
    assert f.jump_targets(image, table, index + 1)[index] == expected
    print("table", hex(table), index, "->", hex(expected))
for count in (0, 7, f.MAX_U64):
    for voted in (0, 1):
        flags = dispatch(image, count, voted)
        print(count, voted, "primary leader timed_out secondary", *flags)
        assert flags == (1, 0, voted, 1)
for va, byte in [(0x2cddbd7, 1), (0x2e09ade, 0xd0), (0x2e09ae2, 0)]:
    flags = dispatch(image, 7, 0, {va: byte})
    print("mutant", hex(va), hex(byte), flags)
    assert flags != (1, 0, 0, 1)
stores = [flag for flag in range(256) if watermark(image, flag) == 251]
print("watermark advanced for flags", stores)
assert stores == [1]
