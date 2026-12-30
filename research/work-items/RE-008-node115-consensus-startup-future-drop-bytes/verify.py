"""RE-008 #3926. Static re-check of the 0x2ac2bf0 / 0x2ca66b0 packet against node #115 (no build)."""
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
SIZE = 201
WINDOWS = {0x2ac2bf0: 0x2ac2050, 0x2ca66b0: 0x2ca5a00}
GOT = {0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab, 0x64e7250: 0x5a8cdb0, 0x64e7220: 0x5a8eef0}
# Direct callers whose FDE also holds node/src/consensus/server.rs Locations.
SERVER = b"node/src/consensus/server.rs"
CONSENSUS_CALLERS = {0x2af07a5: 0x2af0660, 0x2af3cf8: 0x2af0660, 0x2cbc520: 0x2cbbbe0, 0x2cbf508: 0x2cbbbe0}


def check(ok, why):
    if not ok:
        raise SystemExit("FAIL: %s" % (why,))


def main():
    assert sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (HERE / "MANIFEST.sha256").read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")) == ['README.md', 'bodies.bin', 'build.sh', 'census.json', 'census.py', 'offline.log', 'probe.rs', 'up.rs', 'verify.py']
    for line in (HERE / "MANIFEST.sha256").read_text().splitlines():
        digest, name = line.split()
        check(hashlib.sha256((HERE / name).read_bytes()).hexdigest() == digest, name)
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(hashlib.sha256(data).hexdigest() == SHA, "target digest")
    elf = ELFFile(io.BytesIO(data))
    relative = {p: a for p, info, a in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
                if info == 8}

    def read(a, n):
        off, = elf.address_offsets(a, n)
        return data[off:off + n]

    def dest(a, field):
        return a + field + 4 + struct.unpack_from("<i", read(a + field, 4))[0]

    idx = {r["start"]: r for r in fde_extents.eh_frame_records(data)[1]}
    body = (HERE / "bodies.bin").read_bytes()
    report = json.loads((HERE / "census.json").read_text())
    check(report["target_sha256"] == SHA and len(report["records"]) == 2, "report")
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    for rec in report["records"]:
        va = rec["start"]
        check(va in WINDOWS and rec["end"] == va + SIZE == idx[va]["end"], hex(va))
        target = read(va, SIZE)
        check(hashlib.sha256(target).hexdigest() == rec["target_body_sha256"], "target body")
        check(hashlib.sha256(body).hexdigest() == rec["source_body_sha256"], "source body")
        ins = list(md.disasm(target, va))
        fields = sorted(x.address - va + x.size - 4 for x in ins
                        if (x.disp_size == 4 and any(o.type == capstone.x86.X86_OP_MEM and
                            o.mem.base == capstone.x86.X86_REG_RIP for o in x.operands))
                        or (x.mnemonic == "call" and x.imm_size == 4))
        rows = rec["relocations"]
        check(fields == [r["offset"] for r in rows], "fields")
        placed = bytearray(body)
        mask = set()
        for r in rows:
            p, d = r["offset"], int(r["endpoint"], 16)
            check(dest(va, p) == d and body[p:p + 4] == bytes(4), hex(p))
            if r["type"] == 9:
                check(relative[d] == GOT[d], hex(d))
            struct.pack_into("<i", placed, p, d - va - p - 4)
            mask.update(range(p, p + 4))
        check(bytes(placed) == target, "placement")
        check(all(body[i] == target[i] for i in range(SIZE) if i not in mask), "non-relocation bytes")
        check(WINDOWS[va] in [int(r["endpoint"], 16) for r in rows], "awaitee drop callee")
        # State byte and drop-flag stores of the layout claim.
        check(target[7:14] == bytes.fromhex("0fb687") + struct.pack("<i", 0x1102), "state +0x1102")
        check(bytes.fromhex("66c7830511000000") in target and bytes.fromhex("c6830711000000") in target, "flags")
        print("PASS", hex(va), SIZE, "B; non-relocation", SIZE - len(mask), "/", SIZE - len(mask),
              "; fields", len(rows))
    for pc, fn in CONSENSUS_CALLERS.items():
        check(read(pc, 1) == b"\xe8" and dest(pc, 1) in WINDOWS and fn < pc < idx[fn]["end"], hex(pc))
        found = False
        for x in md.disasm(read(fn, idx[fn]["end"] - fn), fn):
            if x.mnemonic == "lea" and "rip" in x.op_str:
                d = x.address + x.size + x.disp
                if d in relative and struct.unpack("<Q", read(d + 8, 8))[0] == len(SERVER):
                    found |= read(relative[d], len(SERVER)) == SERVER
        check(found, ("server.rs Location", hex(fn)))
    print("PASS callers", len(CONSENSUS_CALLERS))


if __name__ == "__main__":
    main()
