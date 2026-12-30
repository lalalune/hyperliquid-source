"""#3925. Test the attribution of the lower mapped-inventory bracket on #115."""
import csv
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
LEFT, GAP, RIGHT = 0x293C870, 0x293CFD0, 0x293D110
VISITOR = 0x28606A0
FIELDS = ROOT / "src/node115-vaults-field-visitors"
VECTORS = FIELDS / "tests/bracket_115.tsv"


def require(ok, label):
    if not ok:
        raise ValueError(label)


class Visitor(x.Machine):
    def step(self, row):
        # The shared interpreter treats indirect jumps as tail calls.
        # This one dispatches within the visitor via the length jump table.
        if row.va == 0x28606BE:
            dest = self.regs[x.RDX]
            require(row.op == "jmpi" and row.a == ("r", x.RDX)
                    and VISITOR <= dest < 0x2860901, "visitor switch")
            return dest
        return super().step(row)

    def visit(self, key):
        out = x.HEAP_BASE
        self.memory.reset(256)
        self.memory.put_bytes(out + 64, key)
        result = self.run(VISITOR, {x.RDI: out, x.RSI: out+64, x.RDX: len(key)})
        require(result == out and self.memory.read(out, 1) == 9, "visitor result")
        return self.memory.read(out+1, 1)


def inspect(image):
    inventory = HERE.parent / "RE-001-node115-vaults-mapped-inventory/inventory.tsv"
    with inventory.open() as fp:
        rows = list(csv.DictReader(fp, delimiter="\t"))
    leads = [int(r["start_va"], 16) for r in rows if r["in_bracket"] == "1"
             and int(r["start_va"], 16) < 0x3800000]
    require(leads == [GAP, 0x366B500], leads)
    shard = json.loads((ROOT / "research/byte-windows/fp-vaults.json").read_text())
    registered = {w["start"]: w for w in shard["windows"]}
    for start in [LEFT, RIGHT, VISITOR, 0x366B500]:
        row = registered[start]
        require(image.exact_fde(start)[1] == row["end"], "neighbor extent")
        pos = image.offset(start)
        digest = hashlib.sha256(image.blob[pos:pos + row["end"] - start]).hexdigest()
        require(digest == row["target_body_sha256"], row["id"])
    print("Previously compared", registered[0x366B500]["id"], flush=True)
    print("mapped inventory lower bracket", [hex(a) for a in leads], flush=True)
    base, text = image.text_bytes()
    rel = image.relative()
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def data(addr, n):
        pos = image.offset(addr)
        return image.blob[pos:pos+n]

    def decode(start, end):
        require(image.exact_fde(start) == (start, end), hex(start))
        body = list(md.disasm(data(start, end-start), start))
        require(sum(ins.size for ins in body) == end-start, hex(start))
        return {ins.address: ins for ins in body}

    require(image.exact_fde(VISITOR)[1] == 0x2860901, "visitor extent")
    for start, end in [(LEFT, 0x293CFCA), (GAP, 0x293D109), (RIGHT, 0x293D19B)]:
        decode(start, end)
    require([a for a in image.starts if LEFT <= a <= RIGHT] == [LEFT, GAP, RIGHT], "adjacency")
    refs = {a: [] for a in [LEFT, GAP, RIGHT]}
    for op in (b"\xe8", b"\xe9"):
        i = text.find(op)
        while 0 <= i <= len(text) - 5:
            dest = base + i + 5 + struct.unpack_from("<i", text, i+1)[0]
            if dest in refs:
                refs[dest].append(base+i)
            i = text.find(op, i+1)
    require(GAP not in rel.values(), "additional relative pointer")
    for dest, site, start, end in [(LEFT, 0x28B9C41, 0x28B9990, 0x28B9E21),
                                   (GAP, 0x292728F, 0x2927020, 0x292743C),
                                   (RIGHT, 0x28BA0E8, 0x28B9E30, 0x28BA158)]:
        call = decode(start, end)[site]
        require(refs[dest] == [site] and call.mnemonic == "call"
                and int(call.op_str, 16) == dest, hex(dest))
        print(f"parent {start:#x}, call {site:#x} -> {dest:#x}", flush=True)

    def schema(array):
        keys = []
        for pos in range(array, array + 13*16, 16):
            size = int.from_bytes(data(pos+8, 8), "little")
            require(0 < size < 64, "key size")
            keys.append(data(rel[pos], size))
        return keys

    keys = schema(0x6440998)
    require(keys == schema(0x6476928) and len(set(keys)) == 13, "field arrays")
    require(keys[6] == b"evm_contract", "field 6")
    image.exact_fde(0x25E8750)

    def key_at(site, key):
        raw = data(site, 20)
        require(raw[:3] == b"\x48\x8d\x35" and raw[7] == 0xBA and raw[15] == 0xE8, hex(site))
        addr = site + 7 + struct.unpack_from("<i", raw, 3)[0]
        size = struct.unpack_from("<I", raw, 8)[0]
        require(site + 20 + struct.unpack_from("<i", raw, 16)[0] == 0x25E8750, "writer")
        require(size == len(key) and data(addr, size) == key, "literal mismatch")
        print(f"key at {site:#x} -> {addr:#x} {key.decode()}", flush=True)

    for index, site in [(1, 0x292715F), (2, 0x292719D), (3, 0x29271DB),
                        (4, 0x2927228), (6, 0x293CFEA)]:
        key_at(site, keys[index])
    for wrong in [b"relationship", keys[5], keys[7]]:
        try:
            key_at(0x293CFEA, wrong)
        except ValueError as err:
            require(str(err) == "literal mismatch", str(err))
        else:
            raise ValueError("wrong field accepted")
    visitor = Visitor(image)
    vectors = [(k.decode(), visitor.visit(k)) for k in keys + [b"relationship", b"s"]]
    require([f for _, f in vectors] == [13]*13 + [10, 12], vectors)
    print("three wrong fields rejected, target visitor", vectors, flush=True)
    require(VECTORS.read_text() == "".join(f"{k}\t{f}\n" for k, f in vectors), "vector drift")


if __name__ == "__main__":
    print(HERE.name, SHA, "Capstone", capstone.__version__, flush=True)
    inspect(x.load_image(expected=SHA))
    for _ in range(2):
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run(["cargo", "+1.95.0", "test", "--offline", "--locked", "--release",
                            "--test", "bracket_115", "--target-dir", tmp], cwd=FIELDS, check=True)
