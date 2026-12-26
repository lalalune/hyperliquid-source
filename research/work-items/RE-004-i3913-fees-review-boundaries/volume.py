"""#3913. Replay deep volume trees and the second probe group of a HIP-3 scale table."""
from pathlib import Path
import importlib.util
import struct


def fixture(name):
    path = Path("research/work-items") / ("RE-004-i3913-volume-writer-" + name) / "verify.py"
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


shape = fixture("window-shapes")
scale = fixture("scale-table")
x = shape.x
image = x.load_image(x.BINARY, shape.SHA)
print("node115", shape.SHA)
for start, end in scale.FDES.items():
    assert image.exact_fde(start) == (start, end)
day = shape.DATE
limit = (1 << 64) - 1


def full_tree(heap, address, height, rows):
    """All nodes have eleven keys, so one insertion must grow a new root."""
    mem = heap.mem
    entries = iter(rows)
    def node(level, parent, slot):
        base = heap.take(shape.INTERNAL if level else shape.LEAF, 8)
        mem.write(base + 0xb0, 8, parent)
        mem.write(base + 0xe4, 2, slot)
        mem.write(base + 0xe6, 2, 11)
        for i in range(12):
            if level:
                child = node(level - 1, base, i)
                mem.write(base + 0xe8 + 8*i, 8, child)
            if i < 11:
                date, a, b = next(entries)
                mem.put_bytes(base + 16*i, struct.pack("<QQ", a, b))
                mem.write(base + 0xb8 + 4*i, 4, date)
        return base

    root = node(height, 0, 0)
    assert next(entries, None) is None
    mem.put_bytes(address, struct.pack("<4Q", shape.I64_MIN, root, height, len(rows)))
    assert shape.read_window(mem, address)[1] == tuple(rows)


def tree_case(height, present):
    writer = shape.ShapeWriter(image, "full", shape.SMALL_USER, shape.SMALL_AGG)
    mem = writer.m.memory
    heap = shape.Heap(mem)
    count = 12**(height+1)-1
    rows = [(day-count+i+int(present), i+1, i+2) for i in range(count)]
    if present:
        rows[-1] = (day, limit-1, limit-2)
    for addr in (shape.USER_AT, shape.AGG_AT):
        full_tree(heap, addr, height, rows)
    writer.fixture_blocks = heap.blocks
    reports = []
    def report(m):
        reports.append((m.regs[x.RDI], hex(m.regs[x.RSI])))
    writer.m.slots[mem.statics[0x64e4ea8]] = report
    # Separate carries while writing from those in the following two readers.
    writes = []
    original = writer.m.run
    def observe(start, *args, **kwargs):
        output = original(start, *args, **kwargs)
        if start == shape.lane.WRITER:
            writes.append(len(reports))
        return output
    writer.m.run = observe
    result = writer.run()
    assert writes == [3 if present else 0]
    assert result["counters"] == (9259259, 9259259, 0)
    assert len(reports) == (42 if present else 0)
    expected = {1: (1781, 9261053, 9261040), 2: (22373, 9281645, 9281632)}
    assert result["read"] == ((limit,)*3 if present else expected[height])
    assert all(pair == (0, "0x6493948") for pair in reports)
    print("tree", height, present, result["read"], result["counters"], writes, len(reports), result["allocs"])
    for i, (kind, after, layout) in enumerate(result["after"]):
        print("window", i, layout, len(after), after[-1])
        assert kind == "tree" and layout[0] == height + int(not present)
        if present:
            assert after[-1] == (day, limit-1 if i == 0 else limit, limit)
        else:
            assert after[-1] == (day, 0 if i == 0 else 9259259, 9259259)
        assert after[:-1] == tuple(rows[:count-int(present)])


for level in (1, 2):
    for same in (False, True):
        tree_case(level, same)


def scale_case(present):
    # Place 27 different entries before looking up the fill's asset (7).
    writer = scale.TableWriter(image, "wide", [])
    mem = writer.m.memory
    dex = scale.lane.DEX
    entries, ctrl = scale.H + 0x5100, scale.H + 0x5900
    keys = list(range(100, 127))
    if present:
        keys.append(scale.ASSET)
    tags = bytearray([255]*32)
    for i, key in enumerate(keys):
        digest = scale.sip_hash(image, key)
        bucket = digest & 31
        while tags[bucket] != 255:
            bucket = (bucket+1) & 31
        tags[bucket] = digest >> 57
        mem.write(ctrl - 8*(bucket+1), 8, i)
        value = 0.25 if key == scale.ASSET else 0.75
        mem.put_bytes(entries + 48*i, struct.pack("<dB23xQQ", value, 0, digest, key))
    mem.put_bytes(ctrl, bytes(tags + tags[:16]))
    for i, value in enumerate([28, entries, len(keys), ctrl, 31, 28-len(keys), len(keys)]):
        mem.write(dex + 0x3c0 + 8*i, 8, value)
    print("index", int(present), mem.bytes_at(ctrl-256, 304).hex())
    row = scale.lane.writer_observation(writer.run())
    assert 0x3ed29b2 in writer.m.seen
    expected = (925925, 9259259, 231481) if present else (9259259,)*3
    assert row[:5] == (1, (expected[0], 0), 1, expected, expected[:2])
    print("scale", present, row, "second group", 0x3ed29b2 in writer.m.seen)


scale_case(True)
scale_case(False)
