"""Static Rust fork lookup and name table comparisons for #115. MIT."""
import argparse
import io
import os
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
PACKETS = ROOT / "research/work-items"
sys.path.insert(0, str(PACKETS / "RE-011-node115-evm-rpc-identity-batch-7"))
import verify as plain
from verify import SHA, batch6, digest, references, require
import unwind_compare_115 as unwind
import vaults_registry_i3925 as registry

DOC, BIN = HERE/"records.json", HERE/"lookup.bin"
DEPS = PACKETS/"RE-011-i3918-evm-logdata-drops-raw-equal-115"
CACHE = ROOT/"work/fee-fork-deps"
INPUTS = [HERE/"lookup.rs", DEPS/"Cargo.toml", DEPS/"Cargo.lock", DEPS/"lib.rs",
          Path(plain.__file__), Path(batch6.__file__), Path(unwind.__file__)]
GOT = {0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab, 0x64dfb50: "memcmp"}
COMMON = {"_rjem_sdallocx": 0x64df4a0, "panic_in_cleanup": 0x64df4c0,
          "_Unwind_Resume": 0x63f0a50, "memcmp": 0x64dfb50,
          "drop_in_place$LT$alloc..boxed..Box": 0x26b6500,
          "5SIZES": 0x45a5d0, "4PTRS": 0x63f5e08}
CASES = {0x2692260: "fork_lookup", 0x144dcd0: "Fork::name", 0x26b6500: "Box drop"}
NEW = {0x2692260, 0x144dcd0}


def tables(t, data, refs):
    obj = plain.ELFFile(io.BytesIO(data))
    syms = obj.get_section_by_name(".symtab")
    sizes, pointers = [s for _, _, _, s in refs]
    lengths = obj.get_section_by_name(sizes).data()
    at = t._offset(".rodata", 0x45a5d0)
    require(len(lengths) == 200 and lengths == t.data[at:at+200], "name lengths")
    array = obj.get_section_by_name(pointers).data()
    off = t._offset(".data.rel.ro", 0x63f5e08)
    require(len(array) == 200 and array == t.data[off:off+200], "unplaced table")
    names = []
    for r in obj.get_section_by_name(".rela"+pointers).iter_relocations():
        offset = r["r_offset"]
        require(r["r_info_type"] == 1 and offset == len(names)*8, "pointer relocation")
        symbol = syms.get_symbol(r["r_info_sym"])
        pos = symbol["st_value"] + r["r_addend"]
        n, = struct.unpack_from("<Q", lengths, offset)
        raw = obj.get_section(symbol["st_shndx"]).data()[pos:pos+n]
        slot = 0x63f5e08 + offset
        addr = int(t.slots[slot], 16)
        p = t._offset(".rodata", addr)
        require(len(raw) == n and n > 0 and t.data[p:p+n] == raw, "fork string")
        names.append(dict(slot=slot, pointer=addr, length=n, text=raw.decode(),
                          object_addend=r["r_addend"], object_section=obj.get_section(symbol["st_shndx"]).name))
    require(len(names) == 25 and names[0]["text"] == "Frontier" and names[-1]["text"] == "Amsterdam",
            "hardfork endpoints")
    return names


def build(t, control):
    deps = CACHE/"release/deps"
    flags = ["rustc", "+1.95.0", "--edition=2021", "-O", "-Coverflow-checks=yes",
             "-Ccodegen-units=1", "-L", f"dependency={deps}"]
    if control:
        flags.extend(["--cfg", "relative"])
    else:
        flags.append("-Cllvm-args=-inline-cold-callsite-threshold=80")
    for name in ("tikv_jemallocator",):
        lib, = sorted(deps.glob(f"lib{name}-*.rlib"))
        flags.extend(["--extern", f"{name}={lib}"])
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        path = Path(tmp)
        shutil.copyfile(INPUTS[0], path/"collect.rs")
        subprocess.run([*flags, "-Csave-temps", "-Clinker=true", "-Clto=thin", "collect.rs"],
                       cwd=path, check=True)
        found, names_table = {}, None
        for obj in sorted(path.glob("collect.collect*.rcgu.o")):
            data = obj.read_bytes()
            unit = unwind.Object(data)
            for names, sec, pos, size in unit.functions():
                name = names[0]
                if name != "fork_lookup" and "4name17" not in name and "ForkName$GT$$GT$" not in name:
                    continue
                code, mask = unit.body(sec, pos, size)
                refs = references(data, name)
                require(pos == 0 and sorted(mask) == sorted((x, 4) for x, *_ in refs), "object mask")
                if not control and "4name17" in name:
                    names_table = tables(t, data, refs)
                found[name] = name, code, refs, unit.frame(sec, pos)
        name_fn, = [row for key, row in found.items() if "4name17" in key]
        drop, = [row for key, row in found.items() if "drop_in_place" in key]
        require(drop[0] in [s for *_, s in found["fork_lookup"][2]], "lookup to drop")
        return {0x2692260: found["fork_lookup"], 0x144dcd0: name_fn, 0x26b6500: drop}, names_table


def read(t, addr, size):
    pos = t._offset(".text", addr)
    require(t._offset(".text", addr+size-1) == pos+size-1, "text extent")
    return t.data[pos:pos+size]


def roots(t):
    elf = plain.ELFFile(io.BytesIO(t.data))
    syms = elf.get_section_by_name(".dynsym")
    imports = {r["r_offset"]: syms.get_symbol(r["r_info_sym"]).name
               for r in elf.get_section_by_name(".rela.dyn").iter_relocations() if r["r_info_type"] == 6}
    for slot, dest in GOT.items():
        require((imports[slot] if isinstance(dest, str) else int(t.slots[slot], 16)) == dest, "GOT target")
    site = 0x2a2136b
    require(0x2a1fd20 < site < t.fdes[0x2a1fd20]["end"]-5, "fee history FDE")
    require(read(t, site, 5) == bytes([232])+struct.pack("<i", 0x2692260-site-5), "lookup xref")
    vtable = 0x64be970
    header = struct.unpack_from("<3Q", t.data, t._offset(".data.rel.ro", vtable))
    require(header == (0, 1, 1) and vtable not in t.slots, "fork object layout")
    slots = [int(t.slots[vtable+i], 16) for i in range(24, 64, 8)]
    require(slots == [0x5bd5670, 0x5bd44c0, 0x64be950, 0x144dcd0, 0x5bd43c0], "vtable")
    return dict(site=site, caller=t.fdes[0x2a1fd20], instructions=read(t, 0x2a21356, 42).hex(),
                table=vtable, header=header, slots=slots)


def bindings(t, refs):
    fields = []
    for offset, kind, addend, symbol in refs:
        va, = [v for fragment, v in COMMON.items() if fragment in symbol]
        require(addend == -4 and kind == (9 if va in GOT else 2 if va in (0x45a5d0, 0x63f5e08) else 4), "relocation type")
        require(va in GOT or va in t.fdes or va in (0x63f0a50, 0x45a5d0, 0x63f5e08), "direct callee")
        fields.append(dict(offset=offset, kind=kind, addend=addend, symbol=symbol,
                           reference=va, destination=GOT.get(va, va)))
    return fields


def place(start, body, fields):
    placed = bytearray(body)
    for field in fields:
        off = field["offset"]
        struct.pack_into("<i", placed, off, field["reference"] + field["addend"] - start - off)
    return bytes(placed)


def compare(t):
    paths, names = build(t, False)
    control, _ = build(t, True)
    rows, blob, offsets = [], bytearray(), {}
    for start, key in CASES.items():
        name, code, refs, frame = paths[start]
        target = t.frame(start)
        end = t.fdes[start]["end"]
        body = read(t, start, end-start)
        fields = bindings(t, refs)
        stats = plain.measure(code, body, fields)
        require(place(start, code, fields) == body, f"{key} placement")
        mode = unwind.cause(frame, target)
        require(mode in ("equal", "padding") and frame["sites"] == target["sites"]
                and frame["filters"] == target["filters"] and frame["range"] == len(code), "unwind")
        same = [a for a, rec in t.fdes.items() if rec["end"]-a == len(code)]
        matches = sorted(a for a in same if batch6.compare(code, read(t, a, len(code)),
                                                            fields)["relocation_qualified"])
        require(start in matches and (start not in NEW or matches == [start]), "extent candidates")
        plain.rejected(code[:-1], body, fields)
        plain.rejected(bytes([code[0]^1])+code[1:], body, fields)
        plain.rejected(code, body, fields[1:])
        wrong = [dict(fields[0], reference=fields[0]["reference"]+1), *fields[1:]]
        require(place(start, code, wrong) != body, "changed destination")
        if code not in offsets:
            offsets[code] = len(blob)
            blob.extend(code)
        rows.append(dict(start=start, end=end, method=key, units=1, symbol=name,
                         fde=t.fdes[start], source_offset=offsets[code], source_body_sha256=digest(code),
                         target_body_sha256=digest(body), placed_sha256=digest(place(start, code, fields)),
                         relocations=fields, unwind=mode, sites=target["sites"],
                         cfa=target["cfa"].hex(), object_cfa=frame["cfa"].hex(),
                         lsda=(target["lsda"] or b"").hex(), filters=target["filters"],
                         equal_length=len(same), matches=matches, comparison=stats))
    negative = {}
    for start, (name, code, refs, _) in control.items():
        body = read(t, start, t.fdes[start]["end"]-start)
        fields = [dict(offset=o, kind=k, addend=a) for o, k, a, _ in refs]
        plain.rejected(code, body, fields)
        result = (batch6.compare(code, body, fields) if len(code) == len(body) else
                  dict(relocation_qualified=False, reason="extent", target_length=len(body)))
        require(not result["relocation_qualified"], "control accepted")
        negative[hex(start)] = dict(symbol=name, length=len(code), body=code.hex(),
                                    relocations=refs, comparison=result)
    return rows, bytes(blob), negative, names


def register(rows):
    source, proof = [str(p.relative_to(ROOT)) for p in (BIN, DOC)]
    windows = []
    current = registry.load()["windows"]
    for i, row in enumerate(rows):
        if row["start"] not in NEW:
            continue
        a, end = row["start"], row["end"]
        ident = f"node115-i3922-fee-fork-{a:x}"
        for w in current:
            if w["target"] == "node115" and w["start"] < end and a < w["end"]:
                require(w["id"] == ident and w["source"]["body_sha256"] == row["source_body_sha256"],
                        f"overlap {w['id']}")
        windows.append(dict(id=ident, component="evm-rpc", target="node115", start=a, end=end,
            dependency="vendored-crates",
            label=f"Fee history {row['method']} ({a:#x})", target_body_sha256=row["target_body_sha256"],
            source=dict(path=source, encoding="binary", offset=row["source_offset"],
                        body_sha256=row["source_body_sha256"]),
            source_kind="Rust hardfork lookup and name layout probe with tikv-jemallocator",
            boundary_basis="Full FDE, fee history and vtable xrefs, call bindings and LSDA in rebuild.py",
            evidence=proof, relocations=dict(path=proof, pointer=["records", i, "relocations"])))
    registry.upsert_windows(windows, shard="research/byte-windows/fp-evm-rpc.json",
                            evidence={p: digest(Path(p).read_bytes()) for p in (source, proof)})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    target = unwind.load_target()
    require(digest(target.data) == SHA, "node")
    callers = roots(target)
    compiler = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    print(HERE.name, "Linux node #115", SHA, compiler)
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--lib", "--offline", "--locked",
                    "--manifest-path", DEPS/"Cargo.toml", "--target-dir", CACHE, "-j4"],
                   env=dict(os.environ, CARGO_PROFILE_RELEASE_LTO="thin"), check=True)
    rows, blob, controls, names = compare(target)
    require((rows, blob, controls, names) == compare(target), "second build")
    for r in rows:
        print("new" if r["start"] in NEW else "prior", hex(r["start"]), hex(r["end"]), r["method"],
              r["end"]-r["start"], r["comparison"]["raw_equal_bytes"],
              r["comparison"]["equal_non_relocation_bytes"], len(r["relocations"]), r["unwind"],
              len(r["sites"] or ()), len(r["matches"]), "of", r["equal_length"])
    totals = batch6.summarize([r["comparison"] for r in rows if r["start"] in NEW])
    print(totals)
    print("two builds agree", len(blob), digest(blob))
    print("control lengths", {a: r["length"] for a, r in controls.items()})
    print("checked", len(names), "name pointers, lengths and literals")
    print("rejected short body, opcode, omitted field and wrong destination for each FDE")
    doc = dict(packet=HERE.name, target_sha256=SHA, component="evm-rpc", issue=3922, compiler=compiler,
               inputs={str(p.relative_to(ROOT)): digest(p.read_bytes()) for p in INPUTS},
               new_starts=sorted(NEW), totals=totals, records=rows, callers=callers, controls=controls, names=names)
    raw = (json.dumps(doc, indent=1, sort_keys=True)+"\n").encode()
    if args.write:
        DOC.write_bytes(raw)
        BIN.write_bytes(blob)
    require(DOC.read_bytes() == raw and BIN.read_bytes() == blob, "packet drift")
    if args.register:
        register(rows)


if __name__ == "__main__":
    main()
