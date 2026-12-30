"""Rebuild the unlinked question status serializer and check its settlement path."""

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import eh_frame_records

NODE = "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BUILD = ["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
         "--lib", "--", "--emit=obj"]
START = 0x2F162C0
NAME = "encode_question_status"
# From the response constructor through the optional question to its numeric tag.
PATH = [
    (0x2EF4DA0, 0x2EF4FBF, 0xE8, 0x2F16720),
    (0x2F16720, 0x2F167EE, 0xE8, 0x2EC9FE0),
    (0x2EC9FE0, 0x2ECA0BD, 0xE8, 0x2F16FA0),
    (0x2F16FA0, 0x2F16FEB, 0xE8, 0x2EC66B0),
    (0x2EC66B0, 0x2EC676A, 0xE9, START),
]
CALLS = [("format_escaped_str_contents", 0x2ECABD0), ("write_u64", 0x2EE1EE0)]
CALLS += [("do_reserve_and_handle", 0x2EF3770)] * 7


def _strict_object_pairs_215_2204(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def extract(file):
    elf = ELFFile(file)
    table = elf.get_section_by_name(".symtab")
    sym, = table.get_symbol_by_name(NAME)
    section = elf.get_section(sym["st_shndx"])
    require(section.name == ".text." + NAME and sym["st_value"] == 0
            and sym["st_size"] == section.data_size, "incomplete function")
    rela = elf.get_section_by_name(".rela" + section.name)
    require(rela["sh_info"] == sym["st_shndx"], "wrong relocation section")
    entries = []
    for rel in rela.iter_relocations():
        target = table.get_symbol(rel["r_info_sym"])
        sec = elf.get_section(target["st_shndx"])
        require(target["st_info"]["type"] == "STT_SECTION" and not target["st_value"],
                "expected section relocation")
        row = dict(offset=rel["r_offset"], kind=rel["r_info_type"], addend=rel["r_addend"],
                   width=4, symbol=sec.name, size=sec.data_size)
        if sec.name.startswith(".rodata."):
            row["literal"] = sec.data().decode("ascii")
        entries.append(row)
    return dict(symbol=NAME, body=section.data().hex(), entries=entries)


def build(variant=False):
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        crate = Path(tmp)
        for file in ("Cargo.toml", "Cargo.lock"):
            shutil.copyfile(HERE / file, crate / file)
        shutil.copytree(HERE / "src", crate / "src")
        if variant:
            src = crate / "src/lib.rs"
            src.write_text(src.read_text().replace('"settled"', '"pending"'))
        env = dict(os.environ, RUSTFLAGS="", CARGO_TARGET_DIR=str(crate / "target"))
        subprocess.run(BUILD, cwd=crate, env=env, check=True, stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE)
        obj, = (crate / "target/release/deps").glob("info_question-*.o")
        with obj.open("rb") as file:
            return extract(file)


def resolve(raw, offset, base):
    return base + offset + 4 + struct.unpack_from("<i", raw, offset)[0]


def compare(obj, raw, rodata, ro_va, fdes):
    body = bytes.fromhex(obj["body"])
    require(len(body) == len(raw) and obj["symbol"] == NAME, "extent or symbol")
    mask, bindings, destinations, relocs = set(), {}, {}, []
    refs = [("settled", None), ("active", None)] + CALLS
    for row, (role, callee) in zip(obj["entries"], refs, strict=True):
        off, symbol = row["offset"], row["symbol"]
        require(row["addend"] == -4 and row["width"] == 4 and off >= 3
                and off not in mask and body[off:off+4] == bytes(4), "invalid operand")
        mask.update(range(off, off+4))
        dest = resolve(raw, off, START)
        if callee is None:
            pos = dest - ro_va
            require(row["kind"] == 2 and body[off-3:off] == b"\x48\x8d\x35"
                    and symbol.startswith(".rodata.") and row["literal"] == role
                    and row["size"] == len(role) and 0 <= pos <= len(rodata) - len(role)
                    and rodata[pos:pos+len(role)] == role.encode(), "literal mismatch")
        else:
            require(row["kind"] == 4 and body[off-1] == 0xE8 and symbol.startswith(".text.")
                    and role + "17h" in symbol and dest == callee and dest in fdes,
                    "callee mismatch")
        require(bindings.setdefault(symbol, dest) == dest
                and destinations.setdefault(dest, symbol) == symbol, "non-bijective map")
        relocs.append({key: row[key] for key in ("offset", "width", "kind", "addend")})
    diffs = [i for i, (a, b) in enumerate(zip(body, raw)) if a != b]
    require(set(diffs) <= mask, "non-relocation difference")
    return dict(name="QuestionStatus", start=START, end=START+len(raw), fde=fdes[START]["fde"],
                target_sha256=sha(raw), source_body_sha256=sha(body), source_offset=0,
                bindings=bindings, relocations=relocs, raw_diff_offsets=diffs, non_reloc_diffs=0)


def verify(obj, variant=None):
    data = (ROOT / NODE).read_bytes()
    require(sha(data) == SHA, "wrong target")
    elf = ELFFile(io.BytesIO(data))
    text = elf.get_section_by_name(".text")
    ro = elf.get_section_by_name(".rodata")
    fdes = {f["start"]: f for f in eh_frame_records(data)[1]}

    def code(va, end):
        offset = va - text["sh_addr"]
        require(0 <= offset < offset + end - va <= text.data_size, "outside text")
        pos = offset + text["sh_offset"]
        return data[pos:pos+end-va]

    for caller, site, opcode, dest in PATH:
        ins = code(site, site+5)
        require(caller <= site and site+5 <= fdes[caller]["end"] and dest in fdes
                and ins[0] == opcode and resolve(ins, 1, site) == dest, "caller mismatch")
    raw = code(START, fdes[START]["end"])
    args = (ro.data(), ro["sh_addr"], fdes)
    row = compare(obj, raw, *args)
    controls = []
    for pos, reason in [(7, "non-relocation difference"), (0x46, "literal mismatch"),
                        (0xD0, "callee mismatch"), (0x1C7, "callee mismatch")]:
        bad = bytearray(raw)
        bad[pos] ^= 1
        controls.append((obj, bad, reason))
    if variant:
        require(variant["body"] == obj["body"], "expected identical text in key variant")
        controls.append((variant, raw, "literal mismatch"))
    for source, target, reason in controls:
        try:
            compare(source, target, *args)
        except ValueError as exc:
            require(str(exc) == reason, "unexpected rejection")
        else:
            raise ValueError("missed corruption")
    print(HERE.name, NODE, SHA)
    print(hex(START), len(raw), "bytes,", len(row["raw_diff_offsets"]), "raw differences,",
          len(row["relocations"]), "relocations, 0 other differences")
    print(len(PATH), "caller edges,", len(row["bindings"]), "unique bindings,",
          len(controls), "controls rejected")
    return dict(work_item=HERE.name, component="info-api", target=NODE, sha256=SHA,
                build=BUILD, object=obj, path=[list(x) for x in PATH], records=[row])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    args = parser.parse_args()
    saved = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_215_2204)
    obj = saved["object"]
    variant = None
    if args.rebuild:
        print(" ".join(BUILD))
        require(build() == obj and build() == obj, "Rust object drift")
        variant = build(variant=True)
    records = verify(obj, variant)
    require(records == saved and bytes.fromhex(obj["body"]) == (HERE / "bodies.bin").read_bytes(),
            "evidence drift")


if __name__ == "__main__":
    main()
