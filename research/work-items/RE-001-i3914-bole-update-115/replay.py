"""Node #115 reserve updates, including the two caller-visible words on error."""
import argparse
from collections import Counter
from itertools import product
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
PROBE = HERE.parent / "RE-001-bole-reserve-update-5a0b300"
sys.path[:0] = [str(HERE.parent / "RE-001-i3914-bole-quote-115"), str(PROBE)]
from composed import PARENT
from dual import inputs, linked, observe
from outflow import setup
from paired import Other, Trace
from verify import HERE as QUOTES, MAX, OUT, ROW, SHA, SCALE, Quote, cpu, require
import check as reserve
import unwind_compare_115 as uw

FLAG, POLICY, FREE = 0x2BBF970, 0x5A0B300, 0x5A0B6E0
WORDS = ROW + 256
FLAGS = WORDS + 16


def sources():
    yield FLAG, (HERE / "flag.bin").read_bytes(), json.loads((HERE / "flag.json").read_text())
    blob = (PROBE / "bodies.bin").read_bytes()
    for record in json.loads((PROBE / "windows.json").read_text())["windows"]:
        start, offset = record["start"], record["source"]["offset"]
        yield start, blob[offset:offset + record["end"] - start], record["relocations"]


def rebuild(folder):
    target = uw.load_target()
    builds = reserve.objects(folder)
    for entry, key in (reserve.MISMATCH, *reserve.MATCHED):
        (symbol, raw, fields), = [r for r in builds if key in r[0]]
        require((entry, raw, fields) in list(sources()), "different object or relocation")
        found = []
        for path in folder.glob("hl_rv_bin-*hl_rv_l1*rcgu.o.rcgu.o"):
            obj = uw.Object(path.read_bytes())
            for names, sec, off, size in obj.functions():
                if symbol in names:
                    body, mask = obj.body(sec, off, size)
                    require(body == raw and mask == tuple((f["offset"], 4) for f in fields),
                            "object disagreement")
                    found.append(obj.frame(sec, off))
        frame, = found
        want = target.frame(entry)
        require(uw.cause(frame, want) == "padding", "unexpected unwind difference")
        print(hex(entry), "unwind", uw.cause(frame, want), "compiled and target CFA lengths",
              len(frame["cfa"]), len(want["cfa"]), flush=True)


def link_updates(image):
    code = {}
    for entry, raw, fields in sources():
        require(image.exact_fde(entry) == (entry, entry + len(raw)), "FDE extent")
        start = image.offset(entry)
        want = image.blob[start:start + len(raw)]
        stats = reserve.compare(raw, want, fields)
        linked_body = bytearray(raw)
        for field in fields:
            offset, name = field["offset"], field["to"]
            require(field["width"] == 4 and field["addend"] == -4, "field dimensions")
            dest = entry + offset + 4 + struct.unpack_from("<i", want, offset)[0]
            if field["kind"] == 2:
                path, line, col = image.location(dest, image.relative())
                require((path.rstrip("\0"), line, col) == tuple(name) == reserve.LOCATION, "Location")
            else:
                symbol, expected = reserve.SLOTS[dest]
                require(field["kind"] == 9 and symbol in name, "GOT symbol")
                if symbol != "memcpy":
                    require(image.relative()[dest] == expected, "GOT destination")
            struct.pack_into("<i", linked_body, offset, dest - entry - offset - 4)
        delta = [i for i, (x, y) in enumerate(zip(linked_body, want, strict=True)) if x != y]
        print(hex(entry), len(raw), "bytes, raw agreement", stats["raw_equal_bytes"],
              "relocation bytes", stats["relocation_bytes"], "remaining", list(map(hex, delta)), flush=True)
        require(delta == list(stats["non_relocation_difference_offsets"]), "field overlap")
        if entry == FLAG:
            slots(linked_body, want, delta)
        else:
            require(not delta, "policy or uncapped update mismatch")
        code[entry] = bytes(linked_body)
    require(set(code) == {FLAG, POLICY, FREE}, "missing update")
    return code


def slots(body, want, delta):
    import capstone as cs
    from capstone.x86 import X86_REG_RSP, X86_OP_MEM, X86_OP_REG

    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    swaps = []
    pc = 0
    for ins in md.disasm(body, 0):
        require(ins.address == pc, "gap in disassembly")
        pc += ins.size
        for op in ins.operands:
            if op.type == X86_OP_REG and op.reg == X86_REG_RSP:
                require(ins.mnemonic in ("sub", "add") and ins.operands[1].imm == 0x38, "frame")
            if op.type != X86_OP_MEM or op.mem.base != X86_REG_RSP:
                continue
            d = op.mem.disp
            require(not op.mem.index and ins.mnemonic != "lea", "indirect slot use")
            if d + op.size > 16 and d < 32:
                require(d in (16, 24) and ins.disp_size == 1 and op.size == 8, "partial slot")
                at = ins.address + ins.disp_offset
                require(want[at] == (d ^ 8), "not the other slot")
                swaps.append(at)
    require(pc == len(body) and len(swaps) == 14 and delta == swaps, "spill differences")


class Update(Quote):
    def __init__(self, image, code):
        super().__init__(image)
        self.code = code

    def read_code(self, va, count):
        for base, body in self.code.items():
            if base <= va < base + len(body):
                return body[va - base:va - base + count]
        return super().read_code(va, count)

    def trial(self, entry, op, skip, amount, held, total, index, cash, cap, user_cap):
        borrow, reduce = op in (0, 2), op in (2, 3)
        self.alerts = 0
        m = self.memory
        m.reset(4096)
        pool = bytearray(range(176))
        struct.pack_into("<Q", pool, 0, 1)
        struct.pack_into("<Q", pool, 24, cash)
        side = 64 if borrow else 96
        struct.pack_into("<4Q", pool, side, total, cap, user_cap, index)
        m.put_bytes(ROW, pool)
        m.put_bytes(WORDS, struct.pack("<2Q", amount, held))
        m.write(FLAGS + 10, 1, skip)
        r8 = skip if entry == FLAG else FLAGS
        self.run(entry, {cpu.RDI: OUT, cpu.RSI: ROW, cpu.RDX: int(borrow),
                         cpu.RCX: int(reduce), cpu.R8: r8, cpu.R9: WORDS}, [WORDS + 8])
        after = struct.unpack("<2Q", m.bytes_at(WORDS, 16))
        tag = m.read(OUT, 8)
        require(tag in (1, 2), "result tag")
        if tag == 2:
            return m.read(OUT + 8, 1), *after, self.alerts, None, None
        total, cash = m.read(OUT + side, 8), m.read(OUT + 24, 8)
        struct.pack_into("<Q", pool, 24, cash)
        struct.pack_into("<Q", pool, side, total)
        require(m.bytes_at(OUT, 176) == pool, "other reserve bytes changed")
        return 0, *after, self.alerts, total, cash


def probes():
    for op, skip in product(range(4), range(2)):
        # Force a choice between a cap error and an overflowing holder
        # conversion. Also exercise full reduction before total underflow.
        for cap in (0, MAX):
            yield op, skip, 1, MAX, 0, SCALE + 1, 100, cap, MAX
        for cash in (0, 100):
            yield op, skip, 20, 10, 5, SCALE, cash, MAX, MAX
        for index, amount in product((0, 1, SCALE-1, SCALE, SCALE+1, 3*SCALE//2, MAX),
                                     (0, 1, 99, 100, 101, MAX)):
            yield op, skip, amount, 100, 200, index, 100, MAX, MAX
        for total, held, cash in ((99, 100, 100), (0, 0, 0), (MAX, MAX, MAX),
                                  (100, 101, 0), (125, 1, 99), (1, MAX, 1)):
            for cap, user in ((MAX, MAX), (99, MAX), (MAX, 99), (199, 199), (200, 200)):
                yield op, skip, 100, held, total, SCALE, cash, cap, user


def direct(image, code):
    target, compiled = Update(image, {}), Update(image, code)
    lines = ["op skip amount held total index cash cap user_cap code "
             "amount_after held_after alerts total_after cash_after"]
    for case in probes():
        results = []
        for entry in (FLAG, POLICY, FREE):
            result = target.trial(entry, *case)
            require(result == compiled.trial(entry, *case), f"update {entry:#x} {case}")
            results.append(result)
        require(results[0] == results[1], "flag and policy disagree")
        for result in (results[0], results[2]):
            lines.append(" ".join(map(str, (*case, *result))))
    require(len(lines) == 1 + 608 * 2, "trial count")
    print(len(lines) // 2, "inputs per update, node and compiled", flush=True)
    for offset in (1, 2):
        codes = Counter(int(x.split()[9]) for x in lines[offset::2])
        print("refusals including 0 for success", sorted(codes.items()), flush=True)
    return "\n".join(lines) + "\n"


def controls(image, code):
    # Accepting equality at each user cap, and at the uncapped
    # reduction's subtraction, depends on strict unsigned comparisons.
    for entry, offset, old, new in ((FLAG, 0x37F, 0x82, 0x86),
                                    (POLICY, 0x338, 0x82, 0x86),
                                    (FREE, 0xF0, 0x72, 0x76)):
        changed = bytearray(code[entry])
        require(changed[offset] == old, "control opcode")
        changed[offset] = new
        good, bad = Update(image, {}), Update(image, {entry: bytes(changed)})
        count = sum(good.trial(entry, *case) != bad.trial(entry, *case) for case in probes())
        require(count, "missed equality corruption")
        print(hex(entry + offset), "changed equality results", count, flush=True)


def combined(image, code):
    for cls, entry in ((Trace, FLAG), (Other, POLICY)):
        records = json.loads((QUOTES / f"quote-{cls.entry:x}.json").read_text())
        target, build = setup(cls(image)), linked(image, cls, records)
        # Use the helper's preferred VA so Trace can still check its ABI.
        # Only the interpreter's per-trial mapping changes.
        build.raw[entry] = code[entry]
        counts = Counter()
        for case in inputs():
            a, _ = observe(target, case)
            b, _ = observe(build, case)
            require(a == b, "composed output or update")
            require(target.visits == [v for v in build.visits if v != PARENT], "helper order")
            counts.update(build.visits)
        require((counts[entry], counts[PARENT]) == (1086, 40), "update or cleanup count")
        print(hex(cls.entry), "compiled update calls", counts[entry], "drops", counts[PARENT], flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--deps", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    print("node #115", SHA, flush=True)
    image = cpu.load_image(expected=SHA)
    if args.deps:
        rebuild(args.deps)
    code = link_updates(image)
    text = direct(image, code)
    path = HERE / "updates.txt"
    if args.write:
        path.write_text(text)
    require(path.read_text() == text, "different stored rows")
    controls(image, code)
    combined(image, code)
