"""RE-010 #3914. Compare the two #115 representations of the agent cap exceptions."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PROBE = HERE.parent / "RE-010-node115-agent-named-approve-partial/probe"
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TABLE, BLOCK, NONCE = 0x7C936D, 0x3BE761E, 0x4228356
LOADS = [(48*i + j, 20*i + j) for i in range(3) for j in (0, 16)]


def check(condition, what):
    if not condition:
        raise ValueError(what)


def extract(folder):
    from elftools.elf.elffile import ELFFile
    symbols = {}
    for path in (folder / "release/deps").glob("agent_named_probe-*.agent_named_probe.*rcgu.o"):
        with path.open("rb") as f:
            obj = ELFFile(f)
            symtab = obj.get_section_by_name(".symtab")
            for sym in symtab.iter_symbols():
                if not sym["st_size"]:
                    continue
                for name in ("6limits9UNLIMITED", "13approve_named"):
                    if name not in sym.name:
                        continue
                    idx = sym["st_shndx"]
                    sec = obj.get_section(idx)
                    check(name not in symbols and sym["st_value"] == 0 and
                          sym["st_size"] == sec.data_size, "ambiguous compiler section")
                    refs = [(r["r_offset"], r["r_info_type"], r["r_addend"],
                             symtab.get_symbol(r["r_info_sym"]).name)
                            for rel in obj.iter_sections()
                            if rel["sh_type"] == "SHT_RELA" and rel["sh_info"] == idx
                            for r in rel.iter_relocations()]
                    symbols[name] = sym.name, sec.data(), refs
    name, table, data_refs = symbols["6limits9UNLIMITED"]
    _, body, refs = symbols["13approve_named"]
    check(len(table) == 60 and not data_refs and len(body) == 1898, "probe sizes")
    check([r for r in refs if r[3] == name or 0x418 <= r[0] < 0x4a8] ==
          [(0x41c + off, 2, index - 4, name) for off, index in LOADS], "PC32 relocations")
    return table, body[0x418:0x4a8]


def build(path):
    subprocess.run(["cargo", "+1.95.0", "rustc", "--offline", "--locked", "--release",
                    "--manifest-path", str(PROBE / "Cargo.toml"), "--target-dir", str(path),
                    "--", "-Csave-temps"], check=True)
    return extract(path)


def compare(raw, table, code, nonce, read):
    check(len(table) == 60 and table == read(".rodata", TABLE, 60), "table")
    linked = bytearray(raw)
    for off, index in LOADS:
        check(raw[off+4:off+8] == bytes(4), "unlinked field")
        struct.pack_into("<i", linked, off+4, TABLE + index - (BLOCK + off + 8))
    rows = []
    for i in range(3):
        # The next cmp [rsp+disp],rbx is three bytes shorter on #115.
        j = 48*i + 46
        check(raw[j] == 0x74 and j + 2 + raw[j+1] == 0x9e, "probe append edge")
        check(code[j] == 0x74 and BLOCK + j + 2 + code[j+1] == 0x3be76b9, "append edge")
        linked[j+1] -= 3
        k = 41*i
        check(nonce[k:k+10] == bytes.fromhex("f30f6f4500660f6e4d10"), "nonce loads")
        def constant(delta, modrm):
            start = k + delta
            check(nonce[start:start+4] == bytes((0x66, 15, 0x74, modrm)), "nonce comparison")
            return NONCE + start + 8 + struct.unpack_from("<i", nonce, start+4)[0]
        tail, head = constant(10, 13), constant(18, 5)
        suffix = read(".rodata", tail, 16)
        check(suffix[4:] == bytes(12), "nonce high lanes")
        check(read(".rodata", head, 16) + suffix[:4] == table[20*i:20*i+20], "nonce key")
        check(nonce[k+26:k+39] == bytes.fromhex("660fdbc1660fd7c03dffff0000"), "nonce mask")
        rows.append(dict(agent=hex(TABLE+20*i), nonce_head=hex(head), nonce_tail=hex(tail)))
    check(linked == code, "agent comparisons")
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rebuild", action="store_true")
    args = ap.parse_args()
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(sha256(data).hexdigest() == SHA, "node digest")
    secs = {s["name"]: s for s in sections(data)}
    def read(name, address, size):
        s = secs[name]
        index = address - s["address"]
        check(0 <= index <= s["size"] - size, "section bounds")
        start = s["offset"] + index
        return data[start:start+size]

    table = (HERE / "owners.bin").read_bytes()
    raw = (HERE / "comparisons.bin").read_bytes()
    if args.rebuild:
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
            first, second = (build(Path(tmp) / n) for n in ("first", "second"))
            check(first == second == (table, raw), "compiler output")
    code = read(".text", BLOCK, 144)
    nonce = read(".text", NONCE, 123)
    rows = compare(raw, table, code, nonce, read)
    count = 0
    for blob, offsets in [(table, range(60)), (code, [o+4 for o, _ in LOADS] + [47, 95, 143]),
                          (nonce, [41*i+j for i in range(3) for j in (14, 22)])]:
        for off in offsets:
            bad = bytearray(blob)
            bad[off] ^= 1
            try:
                compare(raw, *(bad if x is blob else x for x in (table, code, nonce)), read)
            except ValueError:
                count += 1
            else:
                raise ValueError(f"accepted mutation at {off}")
    print(json.dumps(dict(target_sha256=SHA, rows=rows, controls=count,
                          raw_sha256=sha256(raw).hexdigest(), table_sha256=sha256(table).hexdigest(),
                          pc32=[dict(field=hex(BLOCK+off+4), addend=i-4, resolves=hex(TABLE+i))
                                for off, i in LOADS]), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
