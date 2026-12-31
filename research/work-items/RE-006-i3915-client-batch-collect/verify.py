"""RE-006 #3915. Compare complete client-ID batch collection helpers without placing operands."""
import argparse
import hashlib
import io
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
PREFIX = HERE.relative_to(ROOT).as_posix()
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress
import fde_extents

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# Pinned by RE-006-node115-whole-orderbook-proof. Match through the
# compiler's two caller symbols, never through an unordered body search.
CONVERT, DROP, RESUME = 0x5b31050, 0x5b0c670, 0x63f0a50
ROUTES = {"large": (0x5133120, 0x556f2c0, 0x5b31ea0, 0x5864a40, 0x55f77c0),
          "small": (0x5132f80, 0x556f420, 0x5b320d0, 0x5866670, 0x55f8530)}
GOT = {"handle_error": (0x64df498, 0x141e264), "_rjem_malloc": (0x64df480, 0x6355830),
       "_rjem_sdallocx": (0x64df4a0, 0x635de30), "panic_in_cleanup": (0x64df4c0, 0x1680cab)}


def check(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def build():
    functions = {}
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["cargo", "+1.95.0", "rustc", "--offline", "--locked", "--release",
                        "--lib", "--target-dir", tmp, "--", "-Csave-temps", "-Crelocation-model=pie"],
                       cwd=HERE, check=True)
        for obj in Path(tmp).glob("release/deps/batch-*.batch*.rcgu.o"):
            elf = ELFFile(io.BytesIO(obj.read_bytes()))
            for rel in elf.iter_sections():
                if not rel.name.startswith(".rela.text."):
                    continue
                section = elf.get_section(rel["sh_info"])
                name = section.name.removeprefix(".text.")
                if (name not in ROUTES and "SpecFromIterNested" not in name
                        and not ("IntoIter" in name and "4fold17h" in name)):
                    continue
                symbols = elf.get_section(rel["sh_link"])
                sym, = symbols.get_symbol_by_name(name)
                raw = section.data()
                check(name not in functions and sym["st_info"]["type"] == "STT_FUNC"
                      and sym["st_value"] == 0 and sym["st_shndx"] == rel["sh_info"]
                      and sym["st_size"] == len(raw), name)
                rows = [dict(offset=r["r_offset"], width=4, kind=r["r_info_type"],
                             addend=r["r_addend"], symbol=symbols.get_symbol(r["r_info_sym"]).name)
                        for r in rel.iter_relocations()]
                functions[name] = raw, rows
    result = {}
    for mode, (_, _, collector, loop, _) in ROUTES.items():
        raw, rows = functions[mode]
        check(len(raw) == 332, "unexpected unclaimed batch extent")
        mapper, collect = [r["symbol"] for r in rows if "SpecFromIterNested" in r["symbol"]]
        for base, name in [(CONVERT, mapper), (collector, collect)]:
            check(base not in result or result[base][0] == name, "converter disagreement")
            result[base] = (name, *functions[name])
        fold, = [r["symbol"] for r in functions[collect][1] if "4fold17h" in r["symbol"]]
        result[loop] = fold, *functions[fold]
    check(len(set(v[0] for v in result.values())) == 5, "collector alias")
    return result


def dynamic(elf, fdes):
    got = elf.get_section_by_name(".got")
    slots = {r["r_offset"]: r for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
             if r["r_offset"] in {slot for slot, _ in GOT.values()}}
    for name, (slot, dest) in GOT.items():
        check(got["sh_addr"] <= slot < got["sh_addr"] + got["sh_size"], name)
        check(slots[slot]["r_info_type"] == 8 and slots[slot]["r_addend"] == dest
              and dest in fdes, "GOT destination " + name)
        print(name, hex(slot), "-> FDE", hex(dest))
    plt = elf.get_section_by_name(".plt")
    off = RESUME - plt["sh_addr"]
    check(0 <= off <= plt["sh_size"] - 6 and
          plt.data()[off:off+6] == b"\xff\x25" + struct.pack("<i", 0x64ee178-RESUME-6), "resume PLT")
    table = elf.get_section_by_name(".rela.plt")
    jump, = (r for r in table.iter_relocations() if r["r_offset"] == 0x64ee178)
    check(jump["r_info_type"] == 7 and
          elf.get_section(table["sh_link"]).get_symbol(jump["r_info_sym"]).name == "_Unwind_Resume",
          "resume JUMP_SLOT")


def compare(base, loop, raw, rows, target):
    if base == CONVERT:
        expected = [(0x66, "handle_error"), (0x7d, "_rjem_malloc"), (0xe0, "_rjem_sdallocx"),
                    (0x148, "_rjem_sdallocx"), (0x150, "_Unwind_Resume")]
    elif base in {path[3] for path in ROUTES.values()}:
        expected = [(0x138, "item"), (0x1c7, "_rjem_sdallocx"),
                    (0x207, "_rjem_sdallocx"), (0x20f, "_Unwind_Resume")]
    else:
        expected = [(0x2c, "handle_error"), (0x47, "_rjem_malloc"), (0xb7, "fold"),
                    (0xe2, "drop_in_place"), (0xea, "panic_in_cleanup"), (0xfe, "_Unwind_Resume"),
                    (0x10d, "_rjem_sdallocx"), (0x115, "_Unwind_Resume")]
    check(len(raw) == len(target) == {5: 340, 4: 531, 8: 281}[len(expected)], "extent")
    check(len(rows) == len(expected), "RELA count")
    destinations = []
    for r, (i, role) in zip(rows, expected):
        check(r["offset"] == i and raw[i:i+4] == bytes(4) and r["addend"] == -4, "unplaced operand")
        name = r["symbol"]
        if role in GOT:
            check(r["kind"] == 9 and raw[i-2:i] == b"\xff\x15" and name.endswith(role), role)
            dest = GOT[role][0]
        else:
            check(r["kind"] == 4 and raw[i-1] == 0xe8, "PLT32")
            if role == "item":
                check(name.startswith("_ZN5batch4item17h"), "per-item callback")
                dest = loop
            elif role == "fold":
                check("IntoIter" in name and "4fold17h" in name, "iterator loop")
                dest = loop
            elif role == "drop_in_place":
                check("drop_in_place" in name and "vec..Vec" in name and
                      "option..Option" in name and "batch..L1Err" in name, "result drop")
                dest = DROP
            else:
                check(name == "_Unwind_Resume", "resume")
                dest = RESUME
        check(base+i+4+struct.unpack_from("<i", target, i)[0] == dest, "wrong destination")
        destinations.append(dest)
    stats = byte_progress.compare(raw, target, rows)
    check(stats["relocation_qualified"], "non-relocation difference")
    return stats, destinations


def reject(*args):
    try:
        compare(*args)
    except ValueError:
        return
    raise ValueError("accepted corruption")


def overlaps(entries, before):
    registry = byte_progress.load_registry(ROOT)
    for e in entries:
        hits = [w for w in registry["windows"] if w["target"] == "node115"
                and w["start"] < e["end"] and e["start"] < w["end"]]
        check(hits == ([] if before else [e]), "registry collision or drift " + e["id"])
    print("registry overlap check passed", "before" if before else "after")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--register", action="store_true", help="initial registration only")
    args = parser.parse_args()
    node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(digest(node) == SHA, "node digest")
    rust = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    check("release: 1.95.0\n" in rust and "host: x86_64-unknown-linux-gnu" in rust, "toolchain")
    print(HERE.name, SHA, sys.version.split()[0], elftools.__version__, capstone.__version__)
    print(rust.strip())
    builds = [build(), build()]
    check(builds[0] == builds[1], "unstable code or RELA")
    print("two fresh offline locked builds identical for five sections and RELA")
    elf = ELFFile(io.BytesIO(node))
    text = elf.get_section_by_name(".text")
    fdes = {f["start"]: f["end"] for f in fde_extents.eh_frame_records(node)[1]}
    dynamic(elf, fdes)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def body(start):
        end = fdes[start]
        va = text["sh_addr"]
        check(va <= start < end <= va + text["sh_size"], "text bounds")
        pos = text["sh_offset"] + start - va
        return node[pos:pos+end-start]

    def edge(start, site, destination):
        instructions = {a: (n, op, arg) for a, n, op, arg in decoder.disasm_lite(body(start), start)}
        check(destination in fdes and instructions.get(site) == (5, "call", hex(destination)),
              "missing call " + hex(site))

    records, entries = [], []
    payload = b""
    bindings = {CONVERT: None}
    for mode, (dispatch, batch, collector, loop, cancel) in ROUTES.items():
        edge(dispatch, dispatch+0xba, batch)
        edge(batch, batch+0x7f, CONVERT)
        edge(batch, batch+0x137, collector)
        edge(collector, collector+0xb6, loop)
        edge(collector, collector+0xe1, DROP)
        edge(loop, loop+0x137, cancel)
        bindings[collector] = loop
        bindings[loop] = cancel
        print(mode, hex(dispatch), "->", hex(batch), "->", hex(CONVERT), "then",
              hex(collector), "->", hex(loop), "->", hex(cancel))
    for base, loop in sorted(bindings.items()):
        name, raw, rows = builds[0][base]
        target = body(base)
        stats, destinations = compare(base, loop, raw, rows, target)
        for i in [0] + [r["offset"] for r in rows]:
            bad = bytearray(target)
            bad[i] ^= 1
            reject(base, loop, raw, rows, bad)
        reject(base, loop, raw, rows[:-1], target)
        if loop:
            column = 3 if base in {path[2] for path in ROUTES.values()} else 4
            other, = (path[column] for path in ROUTES.values() if path[column] != loop)
            reject(base, other, raw, rows, target)
        print(hex(base), len(raw), "bytes", stats["raw_equal_bytes"], "raw equal",
              len(rows), "bindings", len(rows)+2+int(bool(loop)), "controls rejected")
        role = {5: "Vec SpecFromIterNested convert requests", 8: "Vec SpecFromIterNested collect cancel results",
                4: "Vec IntoIter fold client-ID cancellations"}[len(rows)]
        entries.append(dict(
            id=f"node115-cloid-collect-{base:x}", label=f"{role} ({base:#x})",
            component="orderbook", dependency="rust-alloc", target="node115", start=base, end=fdes[base],
            target_body_sha256=digest(target), source_kind="Rust 1.95.0 alloc specialization",
            boundary_basis="Complete #115 FDE, client-ID batch call sites, ThinLTO STT_FUNC and verified RELA",
            source=dict(path=PREFIX+"/bodies.bin", encoding="binary", offset=len(payload),
                        body_sha256=digest(raw)), evidence=PREFIX+"/README.md",
            relocations=dict(path=PREFIX+"/records.json", pointer=["records", len(records), "relocations"])))
        records.append(dict(source_offset=len(payload), source_body_sha256=digest(raw), symbol=name,
                            start=base, end=fdes[base], callback=loop, relocations=rows,
                            destinations=destinations, comparison=stats))
        payload += raw
    data = {"target_sha256": SHA, "records": records}
    files = {"bodies.bin": payload, "records.json": (json.dumps(data, indent=2, sort_keys=True)+"\n").encode()}
    if args.register:
        overlaps(entries, True)
        for name, content in files.items():
            (HERE / name).write_bytes(content)
        shard = ROOT / "research/byte-windows/dep-rust-alloc-02.json"
        book = json.loads(shard.read_bytes())
        book["windows"].extend(entries)
        shard.write_text(json.dumps(book, separators=(",", ":"), ensure_ascii=False, sort_keys=True)+"\n")
        path = ROOT / "research/byte-windows.json"
        registry = json.loads(path.read_bytes())
        for name in [*files, "README.md"]:
            registry["evidence_sha256"][PREFIX+"/"+name] = digest((HERE / name).read_bytes())
        path.write_text(json.dumps(registry, separators=(",", ":"), ensure_ascii=False, sort_keys=True)+"\n")
    for name, content in files.items():
        check((HERE / name).read_bytes() == content, name)
    overlaps(entries, False)


if __name__ == "__main__":
    main()
