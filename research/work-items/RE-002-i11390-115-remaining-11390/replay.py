# SPDX-License-Identifier: MIT
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess as sp
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = Path(sys.argv[1]).resolve() if len(sys.argv) == 2 else HERE.parents[2]
OLD = ROOT / "research/work-items/RE-009-node115-btree-intoiter-drop"
NODE = ROOT / "artifacts/node/115/hl-node"
START, END = 0x24842d0, 0x248444b
FIELDS = [(28, 4, -4), (59, 9, -4), (91, 4, -4)]
DEST = [0x2441210, 0x64df4a0, 0x2441210]
PREFIX = ".text._ZN99_$LT$alloc..collections..btree..map..IntoIter"
FLAGS = ["rustc", "--edition=2024", "--target", "x86_64-unknown-linux-gnu",
         "-O", "-Coverflow-checks=true", "-Adead_code"]


def digest(data):
    return hashlib.sha256(data).hexdigest()


def pinned(name, expected):
    data = (OLD / name).read_bytes()
    assert digest(data) == expected, name
    return data


def build():
    lib = pinned("src/lib.rs", "e662ed1173899f84902bf3551ddf48b506af76e11459eea410a61b1482c9dbfd")
    main = pinned("src/main.rs", "42bb6671c454d30a75733cefc0b7d152d4a65f0b5e506e8163d541e5280b9b65")
    start = lib.index(b"#[repr(u32)]\npub enum In")
    stop = lib.index(b"#[repr(C)]", start)
    source = lib[:start] + (HERE / "inner.rs").read_bytes() + lib[stop:]
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        (d / "lib.rs").write_bytes(source)
        (d / "main.rs").write_bytes(main)
        (d / "saved").mkdir()
        (d / "out").mkdir()
        shutil.copyfile(HERE / "capture.sh", d / "capture")
        (d / "capture").chmod(0o700)
        for args in [
            ["--crate-type=rlib", "--crate-name", "lib", "-Ccodegen-units=4", "--out-dir", "out", "lib.rs"],
            ["--crate-type=bin", "--crate-name", "main", "-Clto=thin", "-Clinker=./capture",
             "--out-dir", "out", "--extern", "lib=out/liblib.rlib", "main.rs"],
        ]:
            sp.run(FLAGS + args, cwd=d, env=dict(os.environ, TMPDIR=tmp), check=True)
        found = []
        for obj in (d / "saved").glob("*.o"):
            with obj.open("rb") as f:
                elf = ELFFile(f)
                for section in elf.iter_sections():
                    if not section.name.startswith(PREFIX):
                        continue
                    assert "Drop$GT$4drop" in section.name
                    rel = elf.get_section_by_name(".rela" + section.name)
                    syms = elf.get_section(rel["sh_link"])
                    rows = list(rel.iter_relocations())
                    assert [(r["r_offset"], r["r_info_type"], r["r_addend"]) for r in rows] == FIELDS
                    names = [syms.get_symbol(r["r_info_sym"]).name for r in rows]
                    assert names[0] == names[2] and "10dying_next" in names[0] and names[1] == "sdallocx"
                    found.append(section.data())
        body, = found
        return body


def target():
    with NODE.open("rb") as f:
        sha = hashlib.file_digest(f, "sha256").hexdigest()
        assert sha == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
        f.seek(0)
        elf = ELFFile(f)
        text = elf.get_section_by_name(".text")
        base = text["sh_addr"] - text["sh_offset"]
        assert base == 4096
        f.seek(START - base)
        body = f.read(END - START)
        assert digest(body) == "2bffc70169386f47b791f5adbc6ab33f48c7cf52e593ad4f368a9ec91bf55b54"
        for addr, op in [(0x2bdf082, 0xe8), (0x2c9116b, 0xe9)]:
            f.seek(addr - base)
            opcode, displacement = struct.unpack("<Bi", f.read(5))
            assert opcode == op and addr + 5 + displacement == START
        rela = elf.get_section_by_name(".rela.dyn")
        f.seek(rela["sh_offset"])
        assert rela["sh_entsize"] == 24
        hits = []
        for _ in range(rela["sh_size"] // 24):
            addr, info, value = struct.unpack("<QQq", f.read(24))
            if addr == DEST[1]:
                hits.append((info, value))
        assert hits == [(8, 0x635de30)]
    with sp.Popen(["readelf", "-wf", NODE], stdout=sp.PIPE) as p:
        fdes = [line for line in p.stdout if b" FDE " in line and b"pc=00000000024842d0.." in line]
        assert p.wait() == 0
    assert len(fdes) == 1 and fdes[0].strip().endswith(b"..000000000248444b")
    return body, sha


def compare(body, expected):
    assert len(body) == len(expected) == END - START
    assert all(body[o:o+4] == bytes(4) for o, _, _ in FIELDS)
    fixed = bytearray(body)
    for (off, _, addend), destination in zip(FIELDS, DEST):
        struct.pack_into("<i", fixed, off, destination + addend - (START + off))
    raw = [i for i in range(len(body)) if body[i] != expected[i]]
    diff = [i for i in range(len(body)) if fixed[i] != expected[i]]
    return dict(sha256=digest(body), raw_equal=len(body)-len(raw), raw_diff=raw,
                relocated_equal=len(body)-len(diff), relocated_diff=diff, relocated_sha256=digest(fixed))


def main():
    if not __debug__:
        raise RuntimeError("assertions required")
    version = sp.check_output(["rustc", "--version"], text=True).strip()
    assert version == "rustc 1.95.0 (59807616e 2026-04-14)"
    expected, sha = target()
    old = pinned("rebuilt.bin", "2c3200b886a6938e2cddec213ffe60c981c60585e631e1c424120c201b5535f3")
    record = json.loads(pinned("match.json", "03067e2bc7aa21c86a3b8c02fb815a5a81f727bfdb4af9e4f05abf18fa28eaac"))["records"][0]
    baseline = compare(old, expected)
    assert baseline["relocated_diff"] == record["unmasked_diff_offsets"] == [228, 289]
    new = build()
    assert new == build()
    result = compare(new, expected)
    assert result["relocated_diff"] == [] and result["raw_equal"] == 367
    for off in (228, 289):
        changed = bytearray(new)
        changed[off] = old[off]
        assert compare(changed, expected)["relocated_diff"] == [off]
    for off, _, _ in FIELDS:
        changed = bytearray(expected)
        changed[off] ^= 1
        assert compare(new, changed)["relocated_diff"] == [off]
    for invalid in (new[:-1], new + bytes(1)):
        try:
            compare(invalid, expected)
        except AssertionError:
            continue
        raise AssertionError("wrong extent accepted")
    print(json.dumps(dict(node115=sha, start=hex(START), end=hex(END), bytes=len(expected),
                          target_sha256=digest(expected), compiler=version, identical_builds=2,
                          relocations=FIELDS, destinations=list(map(hex, DEST)), got_target="0x635de30",
                          original=baseline, rebuilt=result, rejected_mutations=7), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
