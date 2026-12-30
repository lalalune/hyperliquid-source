"""RE-008 #3926. Static re-check of the 0x5a2c270 packet against node #115 (no build)."""
import hashlib
import io
import json
from pathlib import Path
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import fde_extents  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VA, END, TABLE = 0x5a2c270, 0x5a2d1f4, 0x938e30
PLAIN, PLAIN_TABLE = 0x2e30d40, 0x6162e4
CALLERS = {0x564a940: 0x564a710, 0x564ad25: 0x564a710, 0x5a8aab0: 0x5a8a880, 0x5a8ae95: 0x5a8a880}
STRING_REF = 0x4f0d8d0


def check(ok, why):
    if not ok:
        raise SystemExit("FAIL: %s" % (why,))


def main():
    assert sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (HERE / "MANIFEST.sha256").read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")) == ['README.md', 'bodies.bin', 'build.sh', 'census.json', 'census.py', 'driver.rs', 'offline.log', 'sites.tsv', 'verify.py']
    for line in (HERE / "MANIFEST.sha256").read_text().splitlines():
        digest, name = line.split()
        check(hashlib.sha256((HERE / name).read_bytes()).hexdigest() == digest, name)
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(hashlib.sha256(data).hexdigest() == SHA, "target digest")
    elf = ELFFile(io.BytesIO(data))

    def read(a, n):
        off, = elf.address_offsets(a, n)
        return data[off:off + n]

    def dest(a, field):
        return a + field + 4 + struct.unpack_from("<i", read(a + field, 4))[0]

    idx = {r["start"]: r for r in fde_extents.eh_frame_records(data)[1]}
    check(idx[VA]["end"] == END, "FDE extent")
    target = read(VA, END - VA)
    body = (HERE / "bodies.bin").read_bytes()
    report = json.loads((HERE / "census.json").read_text())
    rec, = report["records"]
    check(report["target_sha256"] == SHA and (rec["start"], rec["end"]) == (VA, END), "record")
    check(hashlib.sha256(target).hexdigest() == rec["target_body_sha256"], "target body")
    check(hashlib.sha256(body).hexdigest() == rec["source_body_sha256"], "source body")
    sites = [tuple(int(x, 16) for x in line.split())
             for line in (HERE / "sites.tsv").read_text().splitlines()[1:]]
    check([r["offset"] for r in rec["relocations"]] == [p for p, _ in sites], "rows")
    check([int(r["endpoint"], 16) for r in rec["relocations"]] == [d for _, d in sites], "endpoints")
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    ins = list(md.disasm(target, VA))
    check(sum(x.size for x in ins) == len(target), "decode")
    fields = sorted(x.address - VA + x.size - 4 for x in ins
                    if (x.disp_size == 4 and any(o.type == capstone.x86.X86_OP_MEM and
                        o.mem.base == capstone.x86.X86_REG_RIP for o in x.operands))
                    or (x.mnemonic == "call" and x.imm_size == 4))
    check(fields == [p for p, _ in sites] and len(sites) == 150, "operand fields")
    placed = bytearray(body)
    mask = set()
    for p, d in sites:
        check(dest(VA, p) == d and body[p:p + 4] == bytes(4), hex(p))
        struct.pack_into("<i", placed, p, d - VA - p - 4)
        mask.update(range(p, p + 4))
    check(bytes(placed) == target, "placement")
    equal = sum(a == b for a, b in zip(body, target))
    fixed = sum(1 for i in range(len(body)) if i not in mask)
    check(equal == 3417 and fixed == 3372 and
          all(body[i] == target[i] for i in range(len(body)) if i not in mask), "counts")
    check(dest(VA, 0x19) == TABLE, "table operand")

    def names(base, table):
        out = {x.address: x for x in md.disasm(read(base, idx[base]["end"] - base), base)}
        result = []
        for (d,) in struct.iter_unpack("<i", read(table, 4 * 46)):
            pc = table + d
            while not (out[pc].mnemonic == "lea" and "rip" in out[pc].op_str):
                pc += out[pc].size
            addr = pc + out[pc].size + out[pc].disp
            # Length: the next `mov edx, imm`, following one shared-tail jmp.
            nxt, steps = pc + out[pc].size, 0
            while not (out[nxt].mnemonic == "mov" and out[nxt].op_str.startswith("edx, ")
                       and out[nxt].operands[1].type == capstone.x86.X86_OP_IMM):
                x = out[nxt]
                nxt = x.operands[0].imm if x.mnemonic == "jmp" else nxt + x.size
                steps += 1
                check(steps < 4 and nxt in out, hex(pc))
            result.append(read(addr, out[nxt].operands[1].imm))
        return result

    pairs = list(zip(names(VA, TABLE), names(PLAIN, PLAIN_TABLE), strict=True))
    check(all(a == b for a, b in pairs) and len({a for a, _ in pairs}) == 46, "variant names")
    for pc, fn in CALLERS.items():
        check(read(pc, 1) == b"\xe8" and dest(pc, 1) == VA and fn < pc < idx[fn]["end"], hex(pc))
    calls = [p for p, d in sites if d == STRING_REF]
    check(len(calls) == 2 and read(STRING_REF, 20).hex() ==
          "4889f2488b07488b7808488b7010ff251c1e5d01", "String ref helper")
    print("PASS", hex(VA), len(target), "B; non-relocation", fixed, "/", fixed,
          "; raw-equal", equal, "; fields", len(sites), "; tags", len(pairs), "; callers", len(CALLERS))


if __name__ == "__main__":
    main()
