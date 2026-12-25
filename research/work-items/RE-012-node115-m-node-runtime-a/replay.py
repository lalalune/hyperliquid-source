# SPDX-License-Identifier: MIT
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

P = Path(__file__).parent.relative_to(Path.cwd())
NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CASES = [
    (0x2a64130, 2727, 0x2a64614, 0x2ac88f0, 0x2ab0780),
    (0x2b905a0, 2722, 0x2b90a79, 0x2cab610, 0x2c96c90),
    (0x5a5e290, 10163, 0x5a5f5d6, 0x5a5ba20, 0x5a4b8f0),
]


def digest(data):
    return hashlib.sha256(data).hexdigest()


def save(name, data):
    if sys.argv[1:] == ["--write"]:
        (P / name).write_bytes(data)
    else:
        assert (P / name).read_bytes() == data, name


def build(tmp):
    rust = ["rustc", "+1.95.0", "-O", str(P / "model.rs")]
    subprocess.run(rust + ["--test", "-o", tmp / "test"], check=True)
    subprocess.run([tmp / "test", "--quiet"], check=True)
    subprocess.run(rust + ["--crate-type=lib", "--emit=obj", "-o", tmp / "model.o"], check=True)
    with (tmp / "model.o").open("rb") as f:
        elf = ELFFile(f)
        syms = elf.get_section_by_name(".symtab")
        fn, = syms.get_symbol_by_name("dispose")
        assert fn["st_info"]["type"] == "STT_FUNC" and fn["st_value"] == 0
        text = elf.get_section(fn["st_shndx"])
        assert text.name == ".text.dispose" and fn["st_size"] == len(text.data()) == 35
        rel = elf.get_section_by_name(".rela.text.dispose")
        assert rel["sh_info"] == fn["st_shndx"]
        r, = rel.iter_relocations()
        assert (r["r_offset"], r["r_info_type"], r["r_addend"]) == (30, 4, -4)
        section = syms.get_symbol(r["r_info_sym"])["st_shndx"]
        callee, = [s for s in syms.iter_symbols() if s["st_shndx"] == section
                   and s["st_info"]["type"] == "STT_FUNC"]
        assert "drop_in_place$LT$std..io..error..Error" in callee.name and callee["st_value"] == 0
        return text.data(), callee.name, callee["st_size"]


def compare(code, native, start, dest):
    # R_X86_64_PLT32 with local binding, S + A - P.
    linked = code[:30] + (dest - 4 - (start + 30)).to_bytes(4, "little", signed=True) + code[34:]
    return linked == native


def main():
    if not __debug__:
        sys.exit("assertions required")
    assert digest(NODE.read_bytes()) == SHA
    with TemporaryDirectory(dir="work") as tmp:
        code, name, size = build(Path(tmp))
    with NODE.open("rb") as f:
        sec = ELFFile(f).get_section_by_name(".text")
        data, va = sec.data(), sec["sh_addr"]
    frames = subprocess.check_output(["readelf", "-wf", NODE], text=True)
    index = {int(a, 16): int(b, 16) for a, b, *_ in
             (line.split() for line in Path("work/index/node-115-fde.tsv").read_text().splitlines()[1:])}
    cs = Cs(CS_ARCH_X86, CS_MODE_64)
    cs.detail = True

    def body(a, n):
        assert index[a] == a+n and f"pc={a:016x}..{a+n:016x}" in frames
        buf = data[a-va:a-va+n]
        ops = list(cs.disasm(buf, a))
        assert sum(i.size for i in ops) == n
        return buf, ops

    records, rows = [], []
    for caller, n, site, start, dest in CASES:
        _, parent = body(caller, n)
        native, ops = body(start, 35)
        drop, _ = body(dest, 209)
        k, = [j for j, i in enumerate(parent) if i.address == site]
        for ins, expected in [(parent[k], start), (parent[k-4], dest)]:
            assert ins.mnemonic == "call" and ins.bytes[0] == 0xe8 and ins.operands[0].imm == expected
        assert all(i.mnemonic == "mov" and i.op_str.endswith(", 2") for i in parent[k-3:k-1])
        assert ops[-2].mnemonic == "jmp" and ops[-2].operands[0].imm == dest
        assert compare(code, native, start, dest)
        for j in range(35):
            bad = bytearray(native)
            bad[j] ^= 1
            assert not compare(code, bad, start, dest)
        assert not compare(code, native[:-1], start, dest)
        assert not compare(code, native, start, CASES[(len(rows)+1) % 3][-1])
        records.append(dict(caller=hex(caller), call=hex(site), sibling=hex(parent[k-4].address),
                            helper=hex(start), native=native.hex(), drop=hex(dest), drop_sha256=digest(drop),
                            relocations=[dict(offset=30, kind=4, width=4, addend=-4, symbol=name)]))
        rows.append(dict(id=f"node115-bind-operation-drop-{start:x}", target="node115",
                         component="node-runtime", dependency="rust-core",
                         label=f"Listener bind nested operation cleanup model ({start:#x})",
                         source_kind="rustc 1.95.0 optimized unplaced Rust object",
                         start=start, end=start+35, target_body_sha256=digest(native),
                         evidence=str(P / "records.json"),
                         boundary_basis="Complete linked FDE and dispose STT_FUNC with local PLT32 tail",
                         source=dict(path=str(P / "body.bin"), encoding="binary", offset=0,
                                     length=35, body_sha256=digest(code)),
                         relocations=dict(path=str(P / "records.json"),
                                          pointer=["records", len(rows), "relocations"])))
    save("body.bin", code)
    for record, window in zip(records, rows, strict=True):
        source = window["source"]
        record.update(start=window["start"], end=window["end"],
                      source_offset=source.get("offset", 0),
                      source_body_sha256=source["body_sha256"])
    for filename, result in [
        ("records.json", dict(node=SHA, source=code.hex(), source_drop_size=size, records=records)),
        ("candidates.json", dict(schema_version=1, windows=rows)),
    ]:
        save(filename, (json.dumps(result, indent=2) + "\n").encode())
    print("source", code.hex(), "callee", name, size)
    for row in records:
        print(row["call"], row["helper"], row["native"], "->", row["drop"])
    print("3 complete 35-byte matches after PLT32 binding; 105 flips, 3 truncations, 3 redirects rejected")


if __name__ == "__main__":
    main()
