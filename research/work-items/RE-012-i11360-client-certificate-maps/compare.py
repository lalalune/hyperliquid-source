#!/usr/bin/env python3
"""Replay Client replies through the #115 certificate map readers and writers."""
import argparse
from collections import Counter
import hashlib
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
PRIOR = HERE.parent / "RE-012-i11360-client-reply-results"
expected = "9730972879fe33dc3129f4751077ecfeeeb50dc355456d9db373ee12b14520aa"
if hashlib.sha256((PRIOR / "replay.py").read_bytes()).hexdigest() != expected:
    raise ValueError("different ClientBlocks replay harness")
sys.path.insert(0, str(PRIOR))
import replay as base
from replay import require
from x86_115 import Machine, RAX, RDI, RDX, RSI

EXTRA = {
    0x4DBF950, 0x4DE66A0, 0x4E05180, 0x4E05700, 0x4FBB010,
    0x53E6AA0, 0x53EA3D0, 0x542C290, 0x542EFE0, 0x5808D90,
    0x5820C70, 0x5820E50, 0x58258F0, 0x58263C0, 0x5829210,
    0x5968F10, 0x5B2E330,
}
CMP = 0x64DFB50
RESIZE = 0x635A7A0


class CertificateMachine(Machine):
    def __init__(self):
        prior = base.load()
        super().__init__(prior.image)
        self.real = prior.real | EXTRA
        require((CMP, 6, 0, 12) in self.image.relocations(), "memcmp relocation")
        sym = self.image.named[".dynsym"]["offset"] + 12 * 24
        name = self.image.named[".dynstr"]["offset"] + struct.unpack_from("<I", self.image.blob, sym)[0]
        require(self.image.blob[name:name+7] == b"memcmp\0", "memcmp symbol")
        require(self.image.relative()[0x64DF588] == RESIZE, "reallocation target")
        self.memory.statics = {**prior.memory.statics, CMP: CMP, 0x64DF588: RESIZE}
        self.events = Counter()

    def run(self, entry, args, stack=()):
        self.slots.update({CMP: compare_signers, RESIZE: shrink})
        return super().run(entry, args, stack)


def compare_signers(m):
    require(m.regs[RDX] == 20, "signer width")
    a = m.memory.bytes_at(m.regs[RDI], 20)
    b = m.memory.bytes_at(m.regs[RSI], 20)
    m.regs[RAX] = ((a > b) - (a < b)) & 0xffffffff
    m.events["memcmp"] += 1


def shrink(m):
    # Successful in-place resize of the compacted row array.
    require(m.regs[RSI] in (96, 104, 192, 208, 288, 312), "unexpected size")
    require(base.HEAP_BASE + 0x1000 <= m.regs[RDI] < base.HEAP_BASE + 0x20000, "invalid owner")
    m.regs[RAX] = m.regs[RDI]
    m.events["resize"] += 1


# A and B differ at the last octet, C sorts after both at the first octet.
SIGNERS = {
    "A": bytes(19) + b"\x7f",
    "B": bytes(19) + b"\x80",
    "C": b"\xff" + bytes(19),
}
HEADER = b"\x09" + bytes(8) + b"\xab" + bytes(19) + bytes(3)
PREFIX = b"\0\0\1" + HEADER


def votes(keys, timeout=False):
    data = bytearray([len(keys)])
    for i, key in enumerate(keys):
        data.extend(SIGNERS[key])
        if timeout:
            data.append(40 + i)
        data.extend(bytes([90 + i]) + bytes(7) + bytes([10 + i]))
    return data


def qc(keys=""):
    return bytes((1, 2, 17, 4, 5)) + bytes(range(32)) + votes(keys)


def timeout(nested="", rows="", extra=None):
    optional = b"\0" if extra is None else b"\1" + qc(extra)
    return b"\1\x13" + qc(nested) + votes(rows, True) + optional


def cases():
    for keys in ("", "B", "AB", "BA", "AA", "BAB", "CCC", "CBA", "BACB"):
        yield "qc-" + keys, PREFIX + b"\0" + qc(keys) + b"\0\0", 4096
        yield "tc-" + keys, PREFIX + timeout(rows=keys) + b"\0\0", 4096
    yield "nested", PREFIX + timeout(nested="BAB") + b"\0\0", 4096
    yield "optional", PREFIX + timeout(extra="CBA") + b"\0\0", 4096
    yield "independent", PREFIX + timeout("BB", "CC", "AA") + b"\0\0", 4096
    for name, parent in (("qc", b"\0" + qc("BA")), ("tc", timeout(rows="BAB"))):
        proof = b"\1" + HEADER + parent + qc("BB")
        yield "proof-" + name, PREFIX + b"\0" + qc() + proof + b"\0", 4096
    for tag in ("", "02", "73", "fb7300", "fcffffffff", "fb", "fc00", "fd", "fe", "ff"):
        yield "parent-" + tag, PREFIX + bytes.fromhex(tag), 125
    yield "parent-budget", PREFIX + b"\2", 124


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    machine = CertificateMachine()
    rows = ["case\tinput\tlimit\tcharged\tleft\tresult\tencoded\n"]
    writes = changes = 0
    for label, body, limit in cases():
        observed = base.observe(machine, body, limit)
        encoded = observed.rstrip().split("\t")[-1]
        if encoded != "-":
            writes += 1
            changes += encoded != body.hex()
        rows.append(f"{label}\t{observed}")
    records = ["start\tend\tsha256\n"]
    for entry in sorted(EXTRA | {0x59D5EA0, 0x4DE6470, 0x5B2D7C0, 0x5801CA0}):
        start, end = machine.image.exact_fde(entry)
        require(start in machine.seen, f"unvisited {entry:#x}")
        raw = machine.read_code(start, end-start)
        records.append(f"{start:#x}\t{end:#x}\t{hashlib.sha256(raw).hexdigest()}\n")
    evidence = ["va\tbytes\n"]
    for pc in sorted(machine.seen):
        row = machine.cache[pc]
        if ((0x59D5F80 <= pc <= 0x59D613A and row.op in ("call", "lea", "cmp", "jcc"))
                or pc in (0x4FBB0AF, 0x4FBB1DE, 0x53E6B61, 0x53EA48A, 0x5801DBE)
                or (machine.image.fde(pc)[0] in (0x4DBF950, 0x4DE6470) and row.op == "call")):
            evidence.append(f"{pc:#x}\t{machine.read_code(pc, row.size).hex()}\n")
    for address, size in ((0x938666, 11), (0x451270, 16)):
        evidence.append(f"{address:#x}\t{machine.memory.bytes_at(address, size).hex()}\n")
    for name, lines in (("vectors.tsv", rows), ("fdes.tsv", records), ("native.tsv", evidence)):
        path = HERE / name
        if args.write:
            path.write_text("".join(lines), encoding="utf-8")
        else:
            require(path.read_text(encoding="utf-8") == "".join(lines), name)
    print(base.DIGEST, f"reads={len(rows)-1} writes={writes} changed={changes}", dict(machine.events))


if __name__ == "__main__":
    main()
