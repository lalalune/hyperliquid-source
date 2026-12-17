"""Static #115 UserOutcome replay through the first operation-specific input call."""
from collections import Counter
import hashlib
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import action_wire_signing_digest_115 as model
from action_wire_signing_digest_115 import ACT, OUT, RAX, RCX, RDX, RSI, RDI, RSP

OWNER, TEXT, USER = model.HEAP_BASE, ACT+0x200, ACT+0x600
NIL = 1 << 63
HANDLERS = {0x283b5b0: 0xa18, 0x567c830: 0xa18, 0x567d220: 0x1588}
# ID check, error tag, map relative to spot, key in first bucket, probe.
LOOKUP = {0x469b0b0: ("O", 252, 0xd8, 0x98, 0x3ed2280),
          0x469b4b0: ("Q", 253, 0x120, 0x70, 0x3ed2b10)}
NEXT = (0x3c068c0, 0x3c00bd0, 0x3c01190, 0x3c01a40)
PARSE, SCALE, HASH = 0x43099f0, 0x421e9d0, 0x47172c0
# Strings are opaque to the captured caller. Supply parse and scale results
# separately, including failures, then compare the latter with the Rust scaler.
AMOUNTS = [
    (None, None), ("", "parse"), ("0", 0), ("1", 100000), ("0.99999", 99999),
    ("1.00001", 100001), ("0.000001", "scale"), ("-1", "scale"),
    ("92233720368547", 9223372036854700000), ("92233720368548", "scale"),
    ("0"*98+"10", 1000000), ("0"*99+"10", "long"),
    ("0"*98+"π", "parse"), ("0"*99+"π", "long"),
]
IDS = [(0, 2**64-1), (2**64-1, 0)]


def require(cond, label):
    if not cond:
        raise ValueError(label)


class Handoff(Exception):
    pass


class Guards(model.Machine):
    def __init__(self, img, start):
        super().__init__(img)
        self.start = start
        self.real = set(LOOKUP)
        self.hist = Counter()
        for row in model.decode_range(img, *img.exact_fde(start)):
            if row.op == "calli" and row.a[4] in img.relative():
                self.memory.statics[row.a[4]] = img.relative()[row.a[4]]
        self.slots[PARSE] = self.parse
        self.slots[SCALE] = self.scale
        for address in NEXT:
            self.slots[address] = lambda cpu, dest=address: self.handoff(dest)
        self.calls[HASH] = self.hash_key
        for name, tag, field, key_at, probe in LOOKUP.values():
            self.calls[probe] = lambda cpu, kind=name: self.probe(kind)

    def step(self, row):
        # Capture the result buffer before and after each native lookup.
        if row.va in LOOKUP:
            self.current = LOOKUP[row.va]
            self.trace += self.current[0]
            self.result = self.regs[RDI]
            self.before = bytes([0x55 if self.outcome else 0xaa])*112
            self.memory.put_bytes(self.result, self.before)
            require(self.regs[RDX] == OWNER+0x90 and self.regs[RSI] == self.key(), "lookup args")
        if row.op == "ret" and self.current:
            name, tag, *_ = self.current
            success = self.hit()
            expected = bytearray(self.before)
            struct.pack_into("<H", expected, 0, 418 if success else tag)
            if success:
                struct.pack_into("<Q", expected, 8, self.key())
            require(self.memory.bytes_at(self.result, 112) == expected, "lookup result")
            self.hist[name, success] += 1
            self.current = None
        return super().step(row)

    def key(self):
        return self.outcome if self.current[0] == "O" else self.question

    def hit(self):
        return self.count > 0 and bool(self.mask & (1 if self.current[0] == "O" else 2))

    def hash_key(self, cpu):
        require(cpu.regs[RDX] == self.key(), "hash key")
        cpu.regs[RAX] = 0x1234

    def probe(self, kind):
        r = self.regs
        require(self.current[0] == kind and self.count == 2, "probe index")
        require(r[RDI] == OWNER+0x90+self.current[2] and r[RSI] == 0x1234
                and self.memory.read(r[RDX], 8) == self.key(), "probe arguments")
        r[RAX] = int(self.hit())

    def parse(self, cpu):
        self.trace += "P"
        r = cpu.regs
        require((r[RSI], r[RDX]) == (TEXT, len(self.text)), "amount slice")
        require(self.memory.bytes_at(TEXT, r[RDX]) == self.text and self.scaled != "long", "amount")
        tag = 176 if self.scaled == "parse" else 418
        self.memory.write(r[RDI], 2, tag)
        self.memory.put_bytes(r[RDI]+4, bytes(range(16)))

    def scale(self, cpu):
        self.trace += "S"
        r = cpu.regs
        require((r[RDX], r[RCX]) == (0, 5) and self.memory.bytes_at(r[RSI], 16)
                == bytes(range(16)), "scale arguments")
        if self.scaled == "scale":
            self.memory.write(r[RDI], 2, 172)
        else:
            self.memory.write(r[RDI], 2, 418)
            self.memory.write(r[RDI]+8, 8, self.scaled)

    def handoff(self, dest):
        r = self.regs
        require(dest == NEXT[self.op] and r[RSI] == OWNER+0xd8, "operation")
        if self.op == 0:
            require(r[RDX] == self.outcome, "split")
        elif self.op in (1, 2):
            key = self.outcome if self.op == 1 else self.question
            require((r[RCX], r[8], r[9]) == (key, ACT+8 if self.text is not None else 0,
                                            OWNER+0x80), "merge")
            require(self.memory.bytes_at(r[RDX], 20) == bytes(range(20)), "merge caller")
        else:
            require((r[RCX], r[8], r[9]) == (self.question, self.outcome, ACT), "negate")
            require(self.memory.bytes_at(r[RDX], 20) == bytes(range(20))
                    and self.memory.read(r[RSP], 8) == OWNER+0x80, "negate context")
        raise Handoff

    def case(self, op, amount, ids, count, mask):
        self.op, self.count, self.mask = op, count, mask
        self.outcome, self.question = IDS[ids]
        value, self.scaled = AMOUNTS[amount]
        self.text = value.encode() if value is not None else None
        self.trace, self.current = "", None
        m = self.memory
        m.reset(0x3000)
        m.write(OWNER+0x2a8, 2, 0x100)
        m.write(OWNER+HANDLERS[self.start], 16, NIL)  # empty tree
        m.put_bytes(USER, bytes(range(20)))
        if self.text is None:
            header = (NIL, 0xfeed, 2**64-1)
        else:
            header = (len(self.text), TEXT, len(self.text))
            m.put_bytes(TEXT, self.text)
        if op == 3:
            words = (*header, self.question, self.outcome)
        else:
            words = (NIL+op, *header, self.question if op == 2 else self.outcome)
        m.put_bytes(ACT, struct.pack("<5Q", *words))
        for name, _, field, key_at, _ in LOOKUP.values():
            key, bit = (self.outcome, 1) if name == "O" else (self.question, 2)
            bucket = OWNER+0x2000+bit*0x200
            m.put_bytes(OWNER+0x90+field+8, struct.pack("<QQ", bucket, count))
            m.write(bucket+key_at, 8, key if mask & bit else key ^ 1)
        try:
            self.run(self.start, {RDI: OUT, RSI: ACT, RDX: USER, RCX: OWNER})
        except Handoff:
            status = "next"
        else:
            require(m.read(OUT, 1) == 15, "envelope")
            status = str(m.read(OUT+16, 2))
            if status == "344":
                require(m.read(OUT+24, 8) == ACT+(0 if op == 3 else 8), "length reference")
        return status, self.trace or "-"


def controls(img, machines):
    for machine in machines:
        # Change the 101-byte rejection threshold to 100 and exact precision
        # from 5 to 4. Each must change the observation or fail the ABI check.
        for offset, old, args in [(0x1ee, 101, (1, 10, 0, 1, 3)),
                                  (0x25d, 5, (1, 3, 0, 1, 3)),
                                  (0x469b12e-machine.start, 252, (1, 0, 0, 0, 0)),
                                  (0x469b52b-machine.start, 253, (2, 0, 1, 0, 0))]:
            pc = machine.start+offset
            require(img.blob[img.offset(pc)] == old, f"control operand {pc:#x}")
            changed = Guards(img, machine.start)
            changed.patches[pc] = old ^ 1
            expected = machine.case(*args)
            try:
                result = changed.case(*args)
            except ValueError as exc:
                require(str(exc) in {"scale arguments", "lookup result"}, "control failure")
            else:
                require(result != expected, "undetected operand mutation")
    print("Rejected 12 static mutations of length, precision and missing-key tags")


def main():
    data = model.BINARY.read_bytes()
    require(hashlib.sha256(data).hexdigest() == model.SHA256, "target")
    print(model.SHA256)
    img = model.Image(data)
    for child in [PARSE, SCALE, HASH, *NEXT, *(r[4] for r in LOOKUP.values())]:
        img.exact_fde(child)
    sizes = {**dict.fromkeys(HANDLERS, 2541), 0x469b0b0: 141, 0x469b4b0: 138}
    for start, size in sizes.items():
        _, end = img.exact_fde(start)
        require(end-start == size, "FDE extent")
        pos = img.offset(start)
        print(f"{start:#x}..{end:#x}", hashlib.sha256(data[pos:pos+end-start]).hexdigest())
    machines = [Guards(img, start) for start in HANDLERS]
    rows = ["op\tamount\tids\tcount\tmask\tstatus\ttrace"]
    for op in range(4):
        for amount in range(int(op in (0, 3)), len(AMOUNTS)):
            for ids in range(len(IDS)):
                for count in range(3):
                    for mask in range(4 if count else 1):
                        args = op, amount, ids, count, mask
                        results = [m.case(*args) for m in machines]
                        require(len(set(results)) == 1, "handler disagreement")
                        rows.append("\t".join(map(str, (*args, *results[0]))))
    for start in LOOKUP:
        insns = model.decode_range(img, *img.exact_fde(start))
        require(all(all(r.va in m.seen for r in insns) for m in machines), "lookup coverage")
    print(len(rows)-1, "cases per copy", len(machines), "copies")
    print("Lookup returns per copy", sorted(machines[0].hist.items()))
    controls(img, machines)
    text = "\n".join(rows)+"\n"
    path = HERE / "fields.tsv"
    if sys.argv[1:] == ["--write"]:
        path.write_text(text)
    require(path.read_text() == text, "stale fields")
    print(path.name, hashlib.sha256(text.encode()).hexdigest())


if __name__ == "__main__":
    main()
