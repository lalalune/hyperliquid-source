"""Replay empty and sparse archive reads in the #115 log poll via the offline interpreter."""
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path("research/work-items/RE-011-i3922-get-logs-scan").resolve()))
import scan


def range_tag(image, count, required, patches=None):
    """Interpret the successful reader's count check up through its output byte."""
    x = scan.x
    m = x.Machine(image, patches)
    frame, result, rows = x.HEAP_BASE, x.HEAP_BASE + 0x200, x.HEAP_BASE + 0x400
    m.regs[x.RSP] = x.STACK_TOP - 0x80
    m.regs[x.RBX], m.regs[x.R14], m.regs[x.R12] = frame, count, count
    m.regs[x.RDI] = m.regs[x.RBP] = rows
    m.memory.write(frame + 0xE0, 8, required)
    m.memory.write(m.regs[x.RSP] + 8, 8, result)
    m.memory.write(result, 1, 0xFF)
    dropped, freed = [], []
    m.calls[0x230E6E0] = lambda cpu: dropped.append(cpu.regs[x.RDI])
    free = image.relative()[0x64DF4A0]
    assert free == 0x635DE30
    m.memory.statics[0x64DF4A0] = free
    m.slots[free] = lambda cpu: freed.append((cpu.regs[x.RDI], cpu.regs[x.RSI]))
    pc = 0x2A0B0EC
    for _ in range(100):
        assert 0x2A0B0EC <= pc < 0x2A0B14F
        pc = m.step(x.decode(m.read_code, pc))
        if pc == 0x2A0B14F:
            break
    else:
        raise AssertionError("did not reach output")
    if not patches:
        discarded = count if count != required else 0
        assert dropped == [rows + i * 0x3E0 for i in range(discarded)]
        assert freed == ([(rows, count * 0x3E0)] if discarded else [])
    return m.memory.read(result, 1)


class LocalHead(scan.Scan):
    def head(self, machine):
        machine.regs[scan.x.RAX] = self.case["head"]

    def store_range(self, machine):
        frame, out = machine.regs[scan.x.RSI], machine.regs[scan.x.RDI]
        start = machine.memory.read(frame + 0xD0, 8)
        end = machine.memory.read(frame + 0xD8, 8)
        count = sum(str(i) in self.case["blocks"] for i in range(start, end + 1))
        self.tag = range_tag(machine.image, count, end - start + 1)
        if self.tag == 0x28:
            super().store_range(machine)  # populate successful synthetic rows only
        else:
            self.chunks.append([start, end])
            machine.memory.write(out, 1, self.tag)


image = scan.x.load_image()
assert scan.x.SHA256 == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
scan.limits.check_bytes(image)
assert image.exact_fde(0x2A0ACC0) == (0x2A0ACC0, 0x2A0B327)
assert image.exact_fde(0x2A2CB70) == (0x2A2CB70, 0x2A2F0C7)
for va, raw in {
    0x2A2DC3C: "e87fd0fdff",            # call archive range
    0x2A0B0EC: "4c3bb3e00000007516",    # row count != requested count
    0x2A0B0F5: "41b728",                # complete -> success
    0x2A0B12A: "41b709",                # mismatch -> invalid block range
    0x2A0B14C: "448839",                # output discriminant
}.items():
    pos = image.offset(va)
    assert image.blob[pos:pos + len(raw) // 2].hex() == raw, hex(va)

# Count controls: excess, short, and exact reads. Inverting the conditional
# branch or changing the mismatch tag must alter the corresponding answers.
assert [range_tag(image, n, 1) for n in (0, 1, 2)] == [9, 40, 9]
assert range_tag(image, 0, 1, {0x2A0B0F3: 0x74}) == 40
assert range_tag(image, 0, 1, {0x2A0B12C: 0x0A}) == 10

for case in [
    {"name": "empty-genesis", "head": 0, "blocks": {}},
    {"name": "empty-tip", "head": 1, "blocks": {}},
    {"name": "empty-explicit", "head": 1, "blocks": {}, "from": 1, "to": 1},
    {"name": "sparse-range", "head": 2, "blocks": {"2": {}}, "from": 1, "to": 2},
    {"name": "present-genesis", "head": 0, "blocks": {"0": {}}},
    {"name": "present-tip", "head": 2, "blocks": {"2": {}}},
]:
    poll = LocalHead(image)
    reply = poll.run(case)
    reply['range_tag'] = poll.tag
    begin = case.get("from", case["head"])
    end = case.get("to", case["head"])
    assert reply["chunks"] == [[begin, end]], reply
    if case["name"].startswith("present-"):
        assert reply["outcome"] == "logs" and reply["logs"] == [], reply
    else:
        assert (reply["code"], reply["message"]) == (-32602, "invalid block range"), reply
    print(json.dumps(reply, sort_keys=True))
