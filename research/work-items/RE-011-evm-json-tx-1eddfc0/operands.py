"""RE-011 #3918. Decode every measured #115 operand and table destination. MIT."""
import collections
import hashlib
import json
from pathlib import Path
import struct

import capstone as cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def decode(md, start, code):
    instructions = {i.address: i for i in md.disasm(code, start)}
    assert sum(i.size for i in instructions.values()) == len(code)
    operands = {}
    for pc, i in instructions.items():
        if i.mnemonic in ("call", "jmp") and i.imm_size == 4:
            assert i.imm_offset + 4 == i.size
            operands[pc+i.imm_offset-start] = (4, i.operands[0].imm)
        # Capstone 5.0.7 reports disp_size 2 on 66 0f 74 05 disp32.
        # Require both a trailing four-byte field and its full RIP-relative value.
        if i.disp_offset and i.disp_offset+4 == i.size and any(
                x.type == cs.x86.X86_OP_MEM and x.mem.base == cs.x86.X86_REG_RIP
                for x in i.operands):
            operands[pc+i.disp_offset-start] = (2, pc+i.size+i.disp)
    return instructions, operands


def verify():
    if not __debug__:
        raise RuntimeError("assertions required")
    doc = json.loads((HERE/"census.json").read_bytes())
    obj = (HERE/"bodies.bin").read_bytes()
    with open("artifacts/node/115/hl-node", "rb") as f:
        assert doc["target_sha256"] == hashlib.file_digest(f, "sha256").hexdigest() == SHA
        text = ELFFile(f).get_section_by_name(".text")
        raw, base = text.data(), text["sh_addr"]
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    counts = collections.Counter()
    windows = set()
    for row in doc["records"]:
        start, end = row["start"], row["end"]
        code = raw[start-base:end-base]
        assert code.hex() == row["target_hex"]
        a = row["source_offset"]
        candidate = obj[a:a+len(code)]
        assert hashlib.sha256(candidate).hexdigest() == row["source_body_sha256"]
        assert not windows.intersection(range(start, end))
        windows.update(range(start, end))
        ins, operands = decode(md, start, code)
        for table in row["tables"]:
            assert all(int(label, 16) in ins for label in table["labels"])
            counts["arms"] += len(table["labels"])
        mask = set()
        for field in row["relocations"]:
            off = field["offset"]
            kind, effective = operands[off]
            assert field["kind"] in ((2, 9) if kind == 2 else (4,))
            assert not mask.intersection(range(off, off+4)) and field["width"] == 4
            mask.update(range(off, off+4))
            displacement, = struct.unpack_from("<i", code, off)
            assert effective == start + off + 4 + displacement
            dest, = row["comparison"]["symbol_to_target"][field["object_symbol"]]
            assert int(dest, 16) + field["addend"] == start + off + displacement
            counts["fields"] += 1
        equal = [x == y for x, y in zip(code, candidate, strict=True)]
        assert all(ok or i in mask for i, ok in enumerate(equal))
        counts["unmasked"] += len(code)-len(mask)
        counts["raw"] += sum(equal)
        counts["bodies"] += 1
    assert len(windows) == len(obj) == 109999
    assert counts == dict(bodies=19, raw=101276, unmasked=100679, fields=2330, arms=125)
    print(SHA, len(windows), dict(counts))


if __name__ == "__main__":
    verify()
