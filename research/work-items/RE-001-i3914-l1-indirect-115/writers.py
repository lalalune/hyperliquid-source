"""Trace the +0x18 calls left open by the static pass. No ELF code is executed."""
import argparse
from collections import defaultdict
import csv
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "tools"))
import x86_115 as cpu

FORMAT, VTABLE, OBJECT = (cpu.HEAP_BASE + i * 256 for i in range(3))
INDENT = 0x1686bd0


def require(ok, detail):
    if not ok:
        raise ValueError(str(detail))


class Trace(cpu.Machine):
    def step(self, row):
        self.at = row.va
        return super().step(row)


def run(m, start, pcs, pretty, writer, fail=0):
    events = []
    m.seen.clear()
    m.memory.write(FORMAT, 8, OBJECT)
    m.memory.write(FORMAT + 8, 8, VTABLE)
    m.memory.write(FORMAT + 16, 8, pretty << 23)
    m.memory.write(VTABLE + 24, 8, writer)
    m.memory.write(OBJECT, 8, OBJECT + 64)

    def record(vm, destination):
        addr, size = vm.regs[cpu.RSI], vm.regs[cpu.RDX]
        require(vm.at in pcs and 0 < size < 512, hex(vm.at))
        if destination == "supplied":
            require(vm.regs[cpu.RDI] == OBJECT, hex(vm.at))
        text = vm.memory.bytes_at(addr, size).decode()
        events.append((vm.at, destination, addr, text))
        vm.regs[cpu.RAX] = int(vm.at == fail)

    def field(vm):
        # DebugStruct::field signals a written field to the finish block.
        vm.memory.write(vm.regs[cpu.RDI] + 9, 1, 1)
        vm.regs[cpu.RAX] = vm.regs[cpu.RDI]

    def inner(vm):
        fmt = vm.regs[cpu.RSI]
        require(vm.memory.read(fmt + 8, 8) == (0x64078f8 if pretty else VTABLE), hex(vm.at))
        vm.regs[cpu.RAX] = 0

    m.slots = {writer: lambda vm: record(vm, "supplied"),
               INDENT: lambda vm: record(vm, hex(INDENT)), 0x167d950: field}
    m.calls = {i.target: inner for i in cpu.decode_range(m.image, *m.image.exact_fde(start))
               if i.op == "call"}
    result = m.run(start, {cpu.RDI: OBJECT, cpu.RSI: FORMAT})
    require((result & 1) == bool(fail), (hex(start), hex(fail), result))
    if fail:
        require(events[-1][0] == fail, "wrote after failure")
    return events


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
    image = cpu.load_image(expected=digest)
    m = Trace(image)
    m.memory.statics = image.relative()
    require(m.memory.statics[0x6407910] == INDENT, "indent writer relocation")
    by_func = defaultdict(set)
    with (HERE / "sites.tsv").open() as f:
        for r in csv.DictReader(f, delimiter="\t"):
            if r["kind"] == "dynamic":
                by_func[int(r["function"], 16)].add(int(r["pc"], 16))
    rows = ["function\tpc\tpretty\twriter\taddress\tescaped_text"]
    targets = defaultdict(set)
    controls = 0
    for start, pcs in by_func.items():
        for pretty in (0, 1):
            events = run(m, start, pcs, pretty, 0x101)
            require(events == run(m, start, pcs, pretty, 0x202), "writer substitution")
            for pc, writer, addr, text in events:
                targets[writer].add(pc)
                escaped = text.encode("unicode_escape").decode("ascii")
                rows.append(f"{start:#x}\t{pc:#x}\t{pretty}\t{writer}\t{addr:#x}\t{escaped}")
                run(m, start, pcs, pretty, 0x101, pc)
                controls += 1
    require(set.union(*targets.values()) == set.union(*by_func.values()), "missing transfer")
    require(len(targets["supplied"]) == 140 and len(targets[hex(INDENT)]) == 18, "writer split")
    require(controls == 262 and len(by_func) == 85, "formatter count")
    print(digest, "offline +0x18 formatter pass")
    print(len(by_func), "functions,", controls, "writer error controls")
    for name, seen in targets.items():
        print(name, len(seen), "sites")
    data = ("\n".join(rows) + "\n").encode()
    path = HERE / "writes.tsv"
    if args.write:
        path.write_bytes(data)
    require(path.read_bytes() == data, "stale writes")


if __name__ == "__main__":
    main()
