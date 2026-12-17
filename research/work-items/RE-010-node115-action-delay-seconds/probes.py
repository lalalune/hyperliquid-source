"""Exercise the two #115 delayed-action dispatchers on isolated native records."""
import math
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import action_wire_signing_digest_115 as model

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ACT, OUT, ROWS = model.ACT, model.OUT, model.STR_AREA
CFG = ACT + 0x800


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


class Probe:
    def __init__(self, image):
        rig = self.rig = model.Rig(image)
        m = rig.m
        # The stock model supports EQ but stops on scalar UNORD. The operand
        # here is priority as u32 converted to f64 and divided by 1e8.
        va = 0x3bf073a
        require(m.read_code(va, 5).hex() == "f20fc2d203", "cmpunordsd xmm2, xmm2")
        m.cache[va] = model.Insn(va, 5, "cmpunordsd")
        step = m.step

        def local_step(row):
            if row.op != "cmpunordsd":
                return step(row)
            unordered = math.isnan(model.to_float(m.xmm[2] & model.MASK[8]))
            m.set_low(2, model.MASK[8] if unordered else 0)
            return row.next

        m.step = local_step
        m.step_limit = 500000

    def run(self, index, wrapped, flag, group, priority, cap, low, high, maximum, orders):
        rig = self.rig
        m, mem = rig.m, rig.m.memory
        for _ in range(30):
            rig.reset()
            mem.put_bytes(CFG, struct.pack("<Q24xddd", cap, low, high, maximum))
            mem.put_bytes(ACT, bytes(0x380))
            p = ACT
            for _ in range(wrapped):
                mem.write(p, 8, 0xba)
                mem.write(p+32, 8, p+0x100)
                p += 0x100
            mem.write(p, 8, 0x86+index)
            if index in (2, 14):
                mem.put_bytes(p+8, struct.pack("<QQQ", len(orders), ROWS, len(orders)))
                mem.write(p+32, 1, flag)
                if index == 14:
                    mem.write(p+88, 1, group)
                    mem.write(p+92, 4, priority)
            if index in (3, 4):
                mem.write(p+32, 1, flag)
            for i, (kind, tif, asset) in enumerate(orders):
                row = bytearray(56)
                row[9], row[0] = kind, tif
                struct.pack_into("<I", row, 32, asset)
                if index == 12:
                    mem.put_bytes(p+32, row)
                    mem.write(p+88, 1, flag)
                else:
                    mem.put_bytes(ROWS + (80*i+24 if index == 2 else 56*i), row)
            try:
                cancel = m.run(0x36c5b00, {model.RDI: ACT}) & 255
                m.run(0x36c3030, {model.RDI: OUT, model.RSI: ACT, model.RDX: CFG})
                tag, value = mem.read(OUT, 2), mem.read(OUT+8, 8)
                if tag == 0x158:
                    require(value == p+8, "batch error reference")
                return cancel, tag, f"{value:016x}" if tag == 0x1a2 else "-"
            except model.Halt as exc:
                match = re.search(r"(?:unmodelled call to|unmodelled indirect call at 0x[0-9a-f]+ target) (0x[0-9a-f]+)", str(exc))
                if not match:
                    raise
                target = int(match[1], 16)
                rig.image.exact_fde(target)
                rig.real_extra.add(target)
                rig.set_mode(True)
        raise ValueError("unresolved call")


def cases():
    alo, ioc, gtc, stop, sentinel = (2, 0, 42), (2, 1, 42), (2, 2, 42), (1, 0, 42), (3, 0, 42)

    def case(index, orders=(), *, depth=0, flag=0, group=0, priority=0, cap=0, low=0.1, high=0.4, maximum=1.0):
        return index, depth, flag, group, priority, cap, low, high, maximum, orders

    for depth in (0, 1):
        for i in range(92):
            # Exercise index 52 with a nested cancel.
            yield case(3 if i == 52 else i, [alo] if i in (2, 12, 14) else [],
                       depth=depth+int(i == 52), flag=int(i == 52))
    for index in (3, 4):
        yield case(index, flag=1)
    for flag in (0, 1):
        for row in (alo, ioc, stop, gtc, sentinel):
            yield case(12, [row], flag=flag)
        for rows in ([], [alo], [alo, ioc], [stop, alo], [sentinel]):
            yield case(2, rows, flag=flag)
        for n in (10000, 10001):
            yield case(2, [alo]*n, flag=flag)
    for group in range(4):
        for rows in ([], [alo], [ioc], [alo, ioc], [stop], [gtc], [sentinel, stop]):
            yield case(14, rows, group=group, priority=25000000)
    for n in (0, 1, 99999999, 100000000, 100000001, 0xffffffff):
        for cap in (0, 1):
            for rows in ([], [alo], [ioc], [stop], [ioc, alo]):
                yield case(14, rows, group=3, priority=n, cap=cap)
    for asset in (99999999, 100000000, 100000001, 100000002, 100000009, 100000010, 0xffffffff):
        for tif in (0, 1, 2):
            yield case(14, [(2, tif, asset)], group=3, priority=1)
    for lo, hi, mx in ((0., 1., 0.), (1., 0.5, 1.), (0., 1., 0.25),
                       (0., 1., 0.125), (0., 0., 1.), (0.375, 0.375, 2.0)):
        for cap in (0, 1):
            yield case(14, [ioc], group=3, priority=25000000, low=lo, high=hi, maximum=mx, cap=cap)


def caller_cases(probe):
    rig = probe.rig
    machine, sp = rig.m, model.STACK_TOP-0x1000
    machine.real = frozenset({0x3d08df0})
    yield "tag\tseconds\tdefault\tfloor\tscale\tproduct_bits"
    for tag in (0x1a2, 0xb6, 0xb7, 0xb9, 0xba, 0x158):
        for value, default in ((0.0, 0.25), (0.125, 0.5), (4., 1.5)):
            for flag in (0, 1):
                rig.reset()
                mem = machine.memory
                machine.regs = [model.POISON] * 16
                machine.regs[model.RSP], machine.regs[model.R12] = sp, ACT
                mem.put_bytes(sp+0xc0, bytes(112))
                mem.write(sp+0xc0, 2, tag)
                mem.write(sp+0xc8, 8, model.to_bits(value) if tag == 418 else ACT+0x400)
                mem.write(ACT+0x38, 8, model.to_bits(default))
                mem.write(ACT+0x48, 8, flag)
                mem.write(sp+0x18, 8, CFG)
                mem.write(CFG+0x70, 8, model.to_bits(1.125))
                pc, dropped = 0x3becea1, False
                for _ in range(300):
                    if pc == 0x3becf7a:
                        break
                    if pc == 0x3d08df0:
                        dropped = True
                        require(mem.read(machine.regs[model.RDI], 2) == tag, "dropped tag")
                    if pc not in machine.cache:
                        machine.cache[pc] = model.decode(machine.read_code, pc)
                    pc = machine.step(machine.cache[pc])
                else:
                    raise ValueError("caller did not reach scale product")
                require(dropped == (tag != 418), "unexpected drop edge")
                yield f"{tag}\t{value}\t{default}\t{flag}\t1.125\t{machine.xmm[3]&model.MASK[8]:016x}"


def main():
    image = model.load_image(expected=TARGET)
    print(HERE.name, TARGET)
    for entry in [0x36c5b00, 0x36c3030, 0x37b9ba0, 0x3bf0630, 0x3d29510, 0x41d5c40, 0x3becda0, 0x3d08df0]:
        print("FDE", *map(hex, image.exact_fde(entry)))
    for addr, expected in [(0x458cd0, 1e8), (0x4592b0, 1.), (0x459090, 2.**64), (0x459098, 0.4)]:
        require(struct.unpack_from("<d", image.blob, image.offset(addr))[0] == expected, "constant")
    probe = Probe(image)
    table = ["index\twrappers\tflag\tgroup\tpriority\tcap\tlow\thigh\tmaximum\trows\tcancel\ttag\tseconds_bits"]
    tags = set()
    for args in cases():
        result = probe.run(*args)
        tags.add(result[1])
        orders = args[-1]
        if len(orders) > 2:
            rows = "alo*" + str(len(orders))
        else:
            rows = ";".join(",".join(map(str, o)) for o in orders) or "-"
        table.append("\t".join(map(str, (*args[:-1], rows, *result))))
    text = "\n".join(table)+"\n"
    path = HERE / "seconds.tsv"
    if sys.argv[1:] == ["--write"]:
        path.write_text(text)
    require(text == path.read_text(), "seconds drift")
    require(tags == {182, 183, 185, 186, 344, 418}, "error outcomes")
    path = HERE / "caller.tsv"
    callers = list(caller_cases(probe))
    text = "\n".join(callers)+"\n"
    if sys.argv[1:] == ["--write"]:
        path.write_text(text)
    require(text == path.read_text(), "caller drift")
    print(len(callers)-1, "caller cases")
    print("Callees", *map(hex, sorted(probe.rig.real_extra)))
    print("PASS", len(table)-1, "cases, tags", *map(hex, sorted(tags)))


if __name__ == "__main__":
    main()
