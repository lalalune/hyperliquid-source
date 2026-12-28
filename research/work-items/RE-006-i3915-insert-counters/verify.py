"""Static comparison of the two insertion counter updates."""
import argparse
import shutil
import hashlib
import io
import os
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PATH = HERE.relative_to(ROOT).as_posix()
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress
import fde_extents

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
NODE = "artifacts/node/115/hl-node"
PREFIX = "node115-insert-count-"
STARTS = (0x5919540, 0x5919660)
FIELDS = (0x30, 0x6d, 0xb0, 0xf8, 0x100)
ROLES = [("IndexMap", "4hash"), ("RawTable", "4find"), ("indexmap", "10or_default"),
         ("L1Map", "5entry"), ("l1_map", "10or_default")]
USERS = [
    [(0x58fabd0, 0x58fbf32), (0x5900070, 0x59014ac),
     (0x5909b30, 0x590be23), (0x590da50, 0x5910089)],
    [(0x58fc770, 0x58fdbac), (0x58fe4d0, 0x58ff832),
     (0x5901dd0, 0x59040c3), (0x5905cf0, 0x5908329)],
]


def check(value, msg):
    if not value:
        raise ValueError(msg)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def object_unwind(elf, index):
    frame = elf.get_section_by_name(".eh_frame")
    rel = elf.get_section_by_name(".rela.eh_frame")
    check(elf.get_section(rel["sh_info"]).name == frame.name, "frame RELA")
    syms = elf.get_section(rel["sh_link"])
    entries = {r["r_offset"]: syms.get_symbol(r["r_info_sym"])["st_shndx"]
               for r in rel.iter_relocations() if r["r_info_type"] == 2 and r["r_addend"] == 0
               and syms.get_symbol(r["r_info_sym"])["st_value"] == 0}
    pc, = [i for i, idx in entries.items() if idx == index]
    data = frame.data()
    cie = data[:24]
    fde = data[pc-8:pc+68]
    check(struct.unpack_from("<IIII", fde) == (72, pc-4, 0, 288), "object FDE")
    return cie, fde


def check_frame(section, entry, cie, fde):
    raw = section.data()
    base = section["sh_addr"]
    pos = entry["fde"] - base
    parent = entry["cie"] - base
    check(entry["lsda"] is None and 0 <= parent < pos <= len(raw)-76, "bounds")
    check(len(cie) == 24 and raw[parent:parent+24] == cie, "CIE")
    placed = bytearray(fde)
    struct.pack_into("<Ii", placed, 4, pos+4-parent, entry["start"]-(entry["fde"]+8))
    check(placed == raw[pos:pos+76], "FDE")
    return placed.hex()


def build():

    # Compile temporary dependency copies with four local inlining choices.
    # No edits to the vendored source or object code.
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        crate = Path(tmp) / "trial"
        crate.mkdir()
        for name in ("lib.rs", "Cargo.lock"):
            shutil.copyfile(HERE / name, crate / name)
        manifest = (HERE / "Cargo.toml").read_text(encoding="utf-8")
        for name in ("indexmap-2.10.0", "hashbrown-0.15.4"):
            path = "../../../src/node115-risk-spot-hold-release/vendor/" + name
            folder = name.split("-")[0]
            shutil.copytree(HERE / path, crate / folder)
            manifest = manifest.replace(path, folder)
        (crate / "Cargo.toml").write_text(manifest, encoding="utf-8")

        def hint(path, signature, mode, previous=""):
            file = crate / path
            old = file.read_text(encoding="utf-8")
            pattern = previous + "    " + signature
            check(old.count(pattern) == 1, signature)
            file.write_text(old.replace(pattern, f"    #[inline({mode})]\n    " + signature), encoding="utf-8")

        hint("indexmap/src/map.rs", "pub fn entry(&mut self, key: K)", "always")
        hint("indexmap/src/map/core/entry.rs", "pub(crate) fn entry(&mut self, hash", "always")
        hint("indexmap/src/map.rs", "pub(crate) fn hash<Q:", "never")
        hint("hashbrown/src/raw/mod.rs", "pub fn find(&self, hash: u64, mut eq:", "never",
             "    #[inline]\n")
        subprocess.run(["cargo", "+1.95.0", "rustc", "-j4", "--offline", "--locked",
                        "--release", "--lib", "--target-dir", tmp, "--", "-Csave-temps",
                        "-Crelocation-model=pie"], cwd=crate, check=True,
                       env=dict(os.environ, RUSTFLAGS="-Cllvm-args=-inline-threshold=80"))
        found = {}
        for path in Path(tmp).glob("release/deps/book_counters-*.book_counters.*rcgu.o"):
            elf = ELFFile(io.BytesIO(path.read_bytes()))
            symbols = elf.get_section_by_name(".symtab")
            for sym in symbols.iter_symbols():
                if sym.name not in ("high", "low") or sym["st_info"]["type"] != "STT_FUNC":
                    continue
                sec = elf.get_section(sym["st_shndx"])
                check(sec.name == ".text." + sym.name and sym["st_value"] == 0
                      and sym["st_size"] == sec.data_size == 288, "symbol extent")
                rel = elf.get_section_by_name(".rela" + sec.name)
                check(rel["sh_info"] == sym["st_shndx"], "RELA section")
                rows = []
                for r in rel.iter_relocations():
                    s = symbols.get_symbol(r["r_info_sym"])
                    name = s.name or elf.get_section(s["st_shndx"]).name
                    rows.append(dict(offset=r["r_offset"], width=4, addend=r["r_addend"],
                                     kind=r["r_info_type"], symbol=name))
                check(sym.name not in found, "duplicate")
                found[sym.name] = (sec.data(), rows, *object_unwind(elf, sym["st_shndx"]))
        check(set(found) == {"high", "low"}, "missing symbol")
        return found


def place(raw, rows, base, dest):
    check(len(raw) == 288 and len(rows) == len(FIELDS), "extent/RELA count")
    out = bytearray(raw)
    for r, i, keys, addr in zip(rows, FIELDS, ROLES, dest, strict=True):
        check(r["offset"] == i and r["kind"] == 4 and r["addend"] == -4
              and r["width"] == 4 and all(k in r["symbol"] for k in keys)
              and raw[i-1:i+4] == b"\xe8"+bytes(4), "PLT32 call")
        struct.pack_into("<i", out, i, addr+r["addend"]-(base+i))
    return bytes(out)


def reject(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise ValueError("corruption survived")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    data = (ROOT / NODE).read_bytes()
    check(sha(data) == SHA, "node digest")
    version = subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True)
    check("rustc 1.95.0 " in version and "host: x86_64-unknown-linux-gnu" in version, "toolchain")
    print(HERE.name, SHA, sys.version.split()[0], capstone.__version__, elftools.__version__)
    print(version.strip())
    found = build()
    check(found == build(), "unstable builds")
    elf = ELFFile(io.BytesIO(data))
    text = elf.get_section_by_name(".text")
    records = fde_extents.eh_frame_records(data)[1]
    fdes = {r["start"]: r["end"] for r in records}
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def body(a):
        end = fdes[a]
        check(text["sh_addr"] <= a < end <= text["sh_addr"] + text["sh_size"], "text")
        pos = text["sh_offset"] + a - text["sh_addr"]
        return data[pos:pos+end-a]


    def call(start, site):
        ins = {a: (n, op, arg) for a, n, op, arg in cs.disasm_lite(body(start), start)}
        n, op, arg = ins[site]
        check(n == 5 and op == "call", "direct call")
        return int(arg, 16)

    # Each larger sibling has the five calls outside our two measured ranges.
    def sibling(start):
        return [call(start, start+i) for i in (0x43d, 0x489, 0x566, 0x5ae, 0x5be)]

    dest = sibling(0x5919780)
    check(dest == sibling(0x5919fc0), "sibling calls")
    known = {w["start"]: w for w in byte_progress.load_registry(ROOT)["windows"]
             if w["target"] == "node115"}
    for a, label in zip(dest, ["IndexMap", "RawTable", "or_default", "L1Map", "or_default"]):
        check(label in known[a]["label"] and sha(body(a)) == known[a]["target_body_sha256"],
              "helper role and hash")
    print("sibling destinations", [hex(a) for a in dest])
    section = elf.get_section_by_name(".eh_frame")
    bodies = bytearray()
    objects = bytearray()
    windows, results = [], []
    for name, start, callers in zip(("high", "low"), STARTS, USERS, strict=True):
        raw, rows, cie, frame = found[name]
        entry, = [r for r in records if r["start"] == start]
        check(all(call(a, site) == start for a, site in callers), "caller")
        ref = body(start)
        placed = place(raw, rows, start, dest)
        stats = byte_progress.compare(raw, ref, rows)
        check(placed == ref and stats["relocation_qualified"], "complete body")
        unwind = check_frame(section, entry, cie, frame)
        reject(check_frame, section, entry, cie[:-1]+bytes([cie[-1]^1]), frame)
        reject(check_frame, section, entry, cie, frame[:-1]+bytes([frame[-1]^1]))
        reject(place, raw, rows[:-1], start, dest)
        reject(place, raw, [dict(rows[0], kind=9), *rows[1:]], start, dest)
        check(place(raw, rows, start+1, dest) != ref, "base shift")
        check(place(found["low" if name == "high" else "high"][0], rows, start, dest) != ref,
              "wrong layout")
        for j in range(5):
            wrong = dest.copy()
            wrong[j] = dest[(j+1) % len(dest)]
            check(place(raw, rows, start, wrong) != ref, "swapped helper")
        for i in (0, 0xcd, 0xd3, 0xda, 287):
            bad = bytearray(raw)
            bad[i] ^= 1
            check(place(bad, rows, start, dest) != ref, "changed source")
        print(name, hex(start), "unplaced", stats["raw_equal_bytes"], sha(raw),
              "placed 288/288", sha(placed), "16/16 controls", "FDE", hex(entry["fde"]), unwind)
        windows.append(dict(id=PREFIX+f"{start:x}", target="node115", component="orderbook",
            label=f"Book insertion path per-user saturating counters (0x{start:x})", start=start,
            end=fdes[start], target_body_sha256=sha(ref), source_kind="first-party clean-room rebuild",
            boundary_basis="Complete #115 .text FDE, four direct callers and Rust 1.95.0 STT_FUNC with five PLT32 calls placed via two outside siblings",
            source=dict(path=PATH+"/bodies.bin", encoding="binary", offset=len(bodies),
                        body_sha256=sha(placed)), evidence=PATH+"/README.md", relocations=None))
        results.append(dict(symbol=name, entry=entry, linked_frame=unwind, cie=cie.hex(),
            frame=frame.hex(), callers=callers, raw=stats, relocations=rows,
            unplaced_offset=len(objects), unplaced_sha256=sha(raw),
            differences=[(i, x, y) for i, (x, y) in enumerate(zip(raw, ref)) if x != y]))
        objects += raw
        bodies += placed
    report = dict(target=dict(path=NODE, sha256=SHA), windows=windows, comparisons=results,
                  destinations=dest)
    files = {"windows.json": (json.dumps(report, indent=2)+"\n").encode(),
             "bodies.bin": bodies, "unplaced.bin": objects}
    for name, content in files.items():
        path = HERE / name
        if args.write:
            path.write_bytes(content)
        check(path.read_bytes() == content, name)
    if args.write:
        sys.path.insert(0, str(HERE.parent / "RE-006-node115-orderbook-fde-rebuild"))
        import register
        register.PACKET, register.PREFIX = PATH, PREFIX
        register.PINNED = (*files, "README.md")
        # The registrar checks a byte-for-byte JSON round trip. The index
        # switched to two-space indentation while shards stayed compact.
        if (ROOT / "research/byte-windows.json").read_text(encoding="utf-8").startswith("{\n  "):
            compact = register.dump

            def serialize(doc, newline, asc):
                if "shards" in doc:
                    return json.dumps(doc, indent=2, ensure_ascii=asc) + ("\n" if newline else "")
                return compact(doc, newline, asc)

            register.dump = serialize
        register.main()
    else:
        check(all(known[w["start"]] == w for w in windows), "registry")


if __name__ == "__main__":
    main()
