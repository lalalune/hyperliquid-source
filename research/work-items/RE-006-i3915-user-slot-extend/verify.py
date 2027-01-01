"""RE-006 #3915. Verify the Vec extension shared by both book scans."""
import os
import re
import struct
import argparse
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PREFIX = HERE.relative_to(ROOT).as_posix()
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress
import fde_extents

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BASE, END = 0x5b6d8f0, 0x5b6daaf
INDEX = "/home/ubuntu/hl/code_Mainnet/z_vendor/indexmap"
BINDINGS = [
    (0x1c, 4, "10dying_next17h", 0x51e1590),
    (0x67, 4, "10dying_next17h", 0x51e1590),
    (0x9f, 4, "12get_index_of17h", 0x4ef4010),
    (0x180, 4, "7reserve21do_reserve_and_handle", 0x5963a10),
    (0x1af, 2, "anon.", 0x649e918),
    (0x1bb, 9, "panic_bounds_check", 0x64df620),
]
EDGES = [(0x5594f60, 0x5596480, BASE), (0x55988f0, 0x5599df9, BASE)]
EDGES.extend((BASE, BASE+i-1, dest) for i, kind, _, dest in BINDINGS if kind == 4)


def check(ok, why):
    if not ok:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build():
    vendor = ROOT / "src/node115-risk-spot-hold-release/vendor/indexmap-2.10.0"
    env = dict(os.environ, RUSTFLAGS=f"--remap-path-prefix={vendor}={INDEX}")
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["cargo", "+1.95.0", "rustc", "--offline", "--locked", "--release",
                        "--lib", "--target-dir", tmp, "--", "-Csave-temps", "-Crelocation-model=pie"],
                       cwd=HERE, env=env, check=True)
        objects = [ELFFile(io.BytesIO(f.read_bytes())) for f in
                   Path(tmp).glob("release/deps/extend-*.rcgu.o")
                   if ".extend." in f.name or ".hl_i3908_b11_one-" in f.name]
        obj, rel = next((o, s) for o in objects for s in o.iter_sections()
                        if s.name == ".rela.text.collect")
        symtab = obj.get_section(rel["sh_link"])
        name, = (symtab.get_symbol(r["r_info_sym"]).name for r in rel.iter_relocations()
                 if "extend_desugared" in symtab.get_symbol(r["r_info_sym"]).name)
        obj, = (o for o in objects if o.get_section_by_name(".text." + name))
        symbols = obj.get_section_by_name(".symtab")
        sym, = symbols.get_symbol_by_name(name)
        sec = obj.get_section(sym["st_shndx"])
        raw = sec.data()
        check(sec.name == ".text." + name and sym["st_info"]["type"] == "STT_FUNC"
              and sym["st_value"] == 0 and sym["st_size"] == len(raw), name)
        rel = obj.get_section_by_name(".rela" + sec.name)
        check(rel["sh_info"] == sym["st_shndx"], "RELA section")
        rows = [dict(offset=r["r_offset"], width=4, kind=r["r_info_type"],
                     addend=r["r_addend"], symbol=symbols.get_symbol(r["r_info_sym"]).name)
                for r in rel.iter_relocations()]
        # Resolve the source PC32 symbol in the lookup crate, then follow its filename pointer.
        o, loc = next((o, s) for o in objects
                      for s in o.get_section_by_name(".symtab").get_symbol_by_name(rows[4]["symbol"]) or []
                      if s["st_shndx"] != "SHN_UNDEF")
        data = o.get_section(loc["st_shndx"])
        check(loc["st_size"] == 24 and loc["st_value"] == 0, "source Location")
        ref = o.get_section_by_name(".rela" + data.name)
        link, = ref.iter_relocations()
        check(link["r_info_type"] == 1 and link["r_offset"] == link["r_addend"] == 0, "filename pointer")
        path = o.get_section(ref["sh_link"]).get_symbol(link["r_info_sym"])
        buf = o.get_section(path["st_shndx"]).data()
        start = path["st_value"]
        length, line, col = struct.unpack_from("<QII", data.data(), 8)
        return name, raw, rows, (buf[start:start+length].decode(), line, col)


def compare(raw, target, rows, location):
    check(len(raw) == len(target) == END - BASE, "extent")
    check(location == (INDEX + "/src/map.rs", 762, 26), "Location")
    check(len(rows) == len(BINDINGS), "RELA count")
    for row, (i, kind, fragment, dest) in zip(rows, BINDINGS):
        check((row["offset"], row["kind"], row["addend"]) == (i, kind, -4)
              and fragment in row["symbol"] and raw[i:i+4] == bytes(4), str(row))
        op = {4: b"\xe8", 2: b"\x48\x8d\x05", 9: b"\xff\x15"}[kind]
        check(raw[i-len(op):i] == op, "encoding")
        check(BASE+i+4+struct.unpack_from("<i", target, i)[0] == dest, "destination")
    check(rows[0]["symbol"] == rows[1]["symbol"], "iterator calls")
    stats = byte_progress.compare(raw, target, rows)
    check(stats["relocation_qualified"], "non-relocation difference")
    return stats


def reject(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise ValueError("accepted corruption")


def overlap(entry, before):
    hits = [w for w in byte_progress.load_registry(ROOT)["windows"]
            if w["target"] == "node115" and w["start"] < END and BASE < w["end"]]
    check(hits == ([] if before else [entry]), "overlap or registry drift")
    print("overlap check passed", "before" if before else "after")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(sha(node) == SHA, "digest")
    rust = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    check("release: 1.95.0\n" in rust and "host: x86_64-unknown-linux-gnu" in rust, "rustc")
    print(HERE.name, SHA, sys.version.split()[0], elftools.__version__, capstone.__version__)
    print(rust.strip())
    builds = build(), build()
    check(builds[0] == builds[1], "unstable builds")
    name, raw, rows, location = builds[0]
    print("two fresh builds agree", name, len(raw), "bytes", location)
    fdes = {f["start"]: f["end"] for f in fde_extents.eh_frame_records(node)[1]}
    check(fdes[BASE] == END, "target FDE")
    elf = ELFFile(io.BytesIO(node))
    text = elf.get_section_by_name(".text")
    slots = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
             if r["r_info_type"] == 8 and r["r_offset"] in (0x649e918, 0x64df620)}
    check(slots == {0x649e918: 0x449ca9, 0x64df620: 0x1680cbf} and 0x1680cbf in fdes, "RELATIVE")

    def read(section, addr, size):
        s = elf.get_section_by_name(section)
        i = addr - s["sh_addr"]
        check(0 <= i <= s["sh_size"] - size, section)
        return s.data()[i:i+size]

    read(".got", 0x64df620, 8)
    length, line, col = struct.unpack_from("<QII", read(".data.rel.ro", 0x649e918, 24), 8)
    check((read(".rodata", 0x449ca9, length).decode(), line, col) == location, "target Location")
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def body(start):
        va, end = text["sh_addr"], fdes[start]
        check(va <= start < end <= va + text["sh_size"], "outside .text")
        offset = text["sh_offset"] + start - va
        return node[offset:offset+end-start]

    def edge(start, site, dest):
        calls = {a: (n, op, arg) for a, n, op, arg in decoder.disasm_lite(body(start), start)}
        check(dest in fdes and calls.get(site) == (5, "call", hex(dest)), "call site")

    for start, site, dest in EDGES:
        edge(start, site, dest)
        print(hex(start), hex(site), "->", hex(dest))
    target = body(BASE)
    stats = compare(raw, target, rows, location)
    for i in range(len(raw)):
        changed = bytearray(target)
        changed[i] ^= 1
        reject(compare, raw, changed, rows, location)
    reject(compare, raw, target, rows[:-1], location)
    reject(compare, raw, target, rows, (location[0], line, col+1))
    reject(compare, raw, target, [rows[0], rows[1], dict(rows[2], symbol=rows[0]["symbol"]), *rows[3:]], location)
    print(hex(BASE), stats["raw_equal_bytes"], "raw equal, 6 bindings, 450 controls rejected")
    record = dict(target_sha256=SHA, start=BASE, end=END, edges=EDGES, symbol=name, location=location,
                  destinations=[b[3] for b in BINDINGS], relocations=rows,
                  comparison=stats, body_sha256=sha(raw))
    files = {"body.bin": raw, "records.json": (json.dumps(record, indent=2, sort_keys=True)+"\n").encode()}
    entry = dict(id="node115-user-slot-extend-5b6d8f0",
                 label="Vec extend filtered book slots from per-user ordered IDs",
                 component="orderbook", dependency="rust-alloc", target="node115",
                 start=BASE, end=END, target_body_sha256=sha(target), source_kind="sysroot-crate rebuild",
                 boundary_basis="Complete #115 FDE, two book callers, ThinLTO STT_FUNC and six verified RELA",
                 source=dict(path=PREFIX+"/body.bin", encoding="binary", offset=0, body_sha256=sha(raw)),
                 evidence=PREFIX+"/records.json",
                 relocations=dict(path=PREFIX+"/records.json", pointer=["relocations"]))
    if args.register:
        overlap(entry, True)
        for file, content in files.items():
            (HERE / file).write_bytes(content)
        shard = ROOT / "research/byte-windows/dep-rust-alloc-02.json"
        reg = json.loads(shard.read_bytes())
        reg["windows"].append(entry)
        shard.write_text(json.dumps(reg, separators=(",", ":"), ensure_ascii=False, sort_keys=True)+"\n")
        index = ROOT / "research/byte-windows.json"
        reg = json.loads(index.read_bytes())
        for file, content in files.items():
            reg["evidence_sha256"][PREFIX+"/"+file] = sha(content)
        index.write_text(json.dumps(reg, separators=(",", ":"), ensure_ascii=False, sort_keys=True)+"\n")
    check((HERE / "body.bin").read_bytes() == raw, "body.bin")
    saved = (HERE / "records.json").read_bytes()
    pins = json.loads((ROOT / "research/byte-windows.json").read_bytes())["evidence_sha256"]
    check(sha(saved) == pins[PREFIX+"/records.json"], "record digest")
    # Cargo hashes the absolute remap flag. Compare symbol identities across
    # checkouts only after both local builds, the Location and all sites agree.
    def stable_symbols(data):
        doc = json.loads(data)
        for obj in [doc, *doc["relocations"]]:
            symbol = re.sub(r"\.llvm\.[0-9]+$", "", obj["symbol"])
            symbol = re.sub(r"17h[0-9a-f]{16}E$", "E", symbol)
            obj["symbol"] = re.sub(r"^anon\.[0-9a-f]{32}\.", "anon.", symbol)
        return doc

    check(stable_symbols(saved) == stable_symbols(files["records.json"]), "records.json")
    overlap(entry, False)


if __name__ == "__main__":
    main()
