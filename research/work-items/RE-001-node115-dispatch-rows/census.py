"""Static #115 RE-001 comparison of the 88-byte dispatch row iterator cleanup."""
import argparse
import hashlib
from io import BytesIO
import json
import re
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare
from fde_extents import eh_frame_records

WINDOW_PREFIX = "node115-dispatch-rows-"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
HARNESS = ROOT / "research/work-items" / "RE-001-node115-upper-struct-drop-glue/harness"
CARGO = "cargo +1.95.0 build -j4 --locked --offline --release -p tikv-jemallocator"
BUILD = ("rustc +1.95.0 --edition=2024 -O -Ccodegen-units=16 -Coverflow-checks=yes "
         "-Clto=thin -Clinker=true -Csave-temps")
PARENT, GUARD, INNER, SLICE, TREE = 0x24812e0, 0x2435970, 0x2483990, 0x24abca0, 0x2442b80
CASES = [(PARENT, 430, 31), (GUARD, 411, 1)]
FREE, PANIC, UNWRAP, RESUME = 0x64df4a0, 0x64df4c0, 0x64df830, 0x63f0a50



def build(tmp, deps):
    out = Path(tmp)
    jem, = deps.glob("libtikv_jemallocator-*.rlib")
    subprocess.run(BUILD.split() + ["-L", f"dependency={deps}", "--extern",
                   f"tikv_jemallocator={jem}", str(HERE.relative_to(ROOT)/"probe.rs"),
                   "--out-dir", tmp], cwd=ROOT, check=True)
    functions = {}
    for path in out.glob("probe.probe.*.rcgu.o"):
        obj = path.read_bytes()
        elf = ELFFile(BytesIO(obj))
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if sym["st_info"]["type"] == "STT_FUNC" and sym["st_size"] in (430, 411, 231, 186, 958):
                check(sym.name not in functions, "duplicate function")
                functions[sym.name] = obj

    return functions

def sha(data):
    return hashlib.sha256(data).hexdigest()


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def rel32(raw, start, offset):
    return start + offset + 4 + struct.unpack_from("<i", raw, offset)[0]


def frame_at(data, pos):
    return data[pos:pos + 4 + struct.unpack_from("<I", data, pos)[0]]


def destination(raw, start, off, expected):
    address = rel32(raw, start, off)
    check(address == expected, "redirected operand")
    return address


def incoming(text, base, va, frames):
    # Check candidates against instruction boundaries from the caller FDE.
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    refs = []
    for match in re.finditer(rb"[\xe8\xe9]", text):
        i = match.start()
        if i + 5 > len(text):
            break
        if rel32(text, base, i+1) == va:
            site = base+i
            f, = [f for f in frames if f["start"] <= site < f["end"]]
            code = text[f["start"]-base:i+5]
            last = list(md.disasm(code, f["start"]))[-1]
            check(last.address == site and last.mnemonic in ("call","jmp"), "caller alignment")
            refs.append(dict(site=site, caller=f["start"], opcode=last.mnemonic, call_hex=last.bytes.hex()))
    return refs


def twins(text, base, body, masks, frames):
    matches = []
    for f in frames:
        if f["end"] - f["start"] != len(body):
            continue
        at = f["start"]
        raw = text[at-base:at-base+len(body)]
        if compare(body, raw, masks)["relocation_qualified"]:
            matches.append(dict(start=at, slots=[rel32(raw, at, m["offset"]) for m in masks]))
    return matches


def unwind(elf, sym, frame, data):
    tab = elf.get_section_by_name(".symtab")
    reloc = elf.get_section_by_name(".rela.eh_frame")
    refs = {r["r_offset"]: tab.get_symbol(r["r_info_sym"])["st_shndx"]
            for r in reloc.iter_relocations() if r["r_info_type"] == 2 and r["r_addend"] == 0}
    off, = [p for p, idx in refs.items() if idx == sym["st_shndx"]]
    src = frame_at(elf.get_section_by_name(".eh_frame").data(), off-8)
    dst = frame_at(data, frame["fde"])
    lsda = elf.get_section(refs[off+9])
    check(lsda.name == ".gcc_except_table." + sym.name and len(lsda.data()) in (40,60),
          "LSDA reference")
    pos = frame["lsda"]
    check(data[pos:pos+len(lsda.data())] == lsda.data(), "exception table")
    check(src[12:17] == dst[12:17] == struct.pack("<IB",sym["st_size"],4)
          and src[21:].rstrip(b"\0") == dst[21:].rstrip(b"\0"), "CFI program")
    return dict(object_frame=src.hex(), target_frame=dst.hex(), lsda_hex=lsda.data().hex())


def analyze(data, objects):
    _, frames = eh_frame_records(data)
    index = {f["start"]: f for f in frames}
    node = ELFFile(BytesIO(data))
    section = node.get_section_by_name(".text")
    text, base = section.data(), section["sh_addr"]

    def read(va, size):
        offset, = node.address_offsets(va)
        return data[offset:offset+size]

    dyn = {a: v for a, typ, v in struct.iter_unpack("<QQq", node.get_section_by_name(".rela.dyn").data())
           if typ == 8}
    got = {FREE: 0x635de30, PANIC: 0x1680cab, UNWRAP: 0x1680c10}
    check(all(dyn[a] == dst for a, dst in got.items()), "GOT bindings")
    stub = read(RESUME, 6)
    slot = rel32(stub, RESUME, 2)
    plt, = [r for r in node.get_section_by_name(".rela.plt").iter_relocations()
            if r["r_offset"] == slot and r["r_info_type"] == 7]
    check(stub[:2] == b"\xff\x25" and node.get_section_by_name(".dynsym").get_symbol(
          plt["r_info_sym"]).name == "_Unwind_Resume", "unwind import")

    helpers = {}

    def verify(name, va, expected):
        elf = ELFFile(BytesIO(objects[name]))
        syms = elf.get_section_by_name(".symtab")
        sym, = syms.get_symbol_by_name(name)
        idx = sym["st_shndx"]
        sec = elf.get_section(idx)
        body = sec.data()
        frame = index[va]
        check(sec.name == ".text."+name and sym["st_value"] == 0 and
              len(body) == sym["st_size"] == frame["end"] - va, "complete FDE and symbol")
        raw = read(va, len(body))
        table, = [s for s in elf.iter_sections()
                  if s["sh_type"] in ("SHT_RELA","SHT_REL") and s["sh_info"] == idx]
        masks, edges = [], []
        for r, target in zip(table.iter_relocations(), expected, strict=True):
            off, kind = r["r_offset"], r["r_info_type"]
            symbol = syms.get_symbol(r["r_info_sym"])
            label = symbol.name or elf.get_section(symbol["st_shndx"]).name
            check(r["r_addend"] == -4 and body[off:off+4] == bytes(4), "object field")
            dest = destination(raw, va, off, target)
            edge = dict(symbol=label, operand=va+off, destination=dest,
                        target_field=raw[off:off+4].hex())
            if target in got:
                check(kind == 9 and label.endswith({FREE:"_rjem_sdallocx", PANIC:"panic_in_cleanup",
                                                    UNWRAP:"unwrap_failed"}[target]), "GOT symbol")
                edge["points_to"] = got[target]
            else:
                check(kind == 4 and body[off-1] == 0xe8, "PLT32")
                if target == RESUME:
                    check(label == "_Unwind_Resume", "unwind call")
                else:
                    child = label.removeprefix(".text.")
                    check({GUARD:"DropGuard", TREE:"10dying_next", INNER:"IntoIter", SLICE:"probe..Key$C$probe..Value"}[target] in child,
                          "helper role")
                    if target == GUARD:
                        check(child == guard_name, "wrong guard")
                    elif target not in helpers:
                        helpers[target] = helper(child, target)
                    else:
                        check(helpers[target]["name"] == child, "inconsistent reference")
            masks.append(dict(offset=off, width=4, kind=kind, addend=-4))
            edges.append(edge)
        metrics = compare(body, raw, masks)
        check(metrics["relocation_qualified"], "non-relocation difference")
        record = dict(**frame, name=name, source_body_sha256=sha(body), target_body_sha256=sha(raw),
                      relocations=masks, edges=edges, **metrics)
        record.update(unwind(elf, sym, frame, data))
        return record, body, raw

    def helper(name, va):
        elf = ELFFile(BytesIO(objects[name]))
        syms = elf.get_section_by_name(".symtab")
        sym, = syms.get_symbol_by_name(name)
        idx = sym["st_shndx"]
        body = elf.get_section(idx).data()
        raw = read(va,index[va]["end"]-va)
        check(len(body) == sym["st_size"] and sym["st_value"] == 0, "helper extent")
        table, = [s for s in elf.iter_sections() if s["sh_type"] == "SHT_RELA" and s["sh_info"] == idx]
        masks = [dict(offset=r["r_offset"],width=4,kind=r["r_info_type"],addend=r["r_addend"])
                 for r in table.iter_relocations()]
        check(all(m["kind"] in (2,4,9) and m["addend"] == -4 for m in masks), "helper relocations")
        result = dict(**index[va], name=name, source_body_sha256=sha(body), target_body_sha256=sha(raw),
                      source_length=len(body), relocations=masks)
        if len(body) == len(raw):
            result.update(compare(body,raw,masks))
            check(result["relocation_qualified"] and va in (INNER, SLICE), "helper comparison changed")
            targets = {INNER: [0x244c1f0, 0x244c1f0, 0x2434c60, RESUME, PANIC, PANIC],
                       SLICE: [0x24ab500, RESUME, PANIC, PANIC]}
            result["destinations"] = [destination(raw,va,m["offset"],dest)
                                      for m,dest in zip(masks,targets[va],strict=True)]
            result["indirect_calls"] = [va+i for i,n,op,arg in
                capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64).disasm_lite(raw,va)
                if op == "call" and "+ 0x20]" in arg]
            check(len(result["indirect_calls"]) == 3, "indirect drop dispatch")
        else:
            check(va == TREE and len(raw) == 938 and len(body) == 958, "tree mismatch")
        return result

    guard_name, = [n for n in objects if "DropGuard" in n and "probe..l1_map" in n]
    parent, = [n for n in objects if "IntoIter" in n and "4drop17h" in n
               and len(ELFFile(BytesIO(objects[n])).get_section_by_name(".text."+n).data()) == 430]
    records, blob = [], b""
    for va, size, count in CASES:
        name = guard_name if va == GUARD else parent
        slots = [TREE, INNER, TREE, SLICE, SLICE, FREE, SLICE]
        slots += [PANIC, FREE, RESUME] if va == GUARD else [FREE, PANIC, GUARD, RESUME, PANIC]
        record, body, raw = verify(name, va, slots)
        check(len(body) == size, "wrong extent")
        masks = record["relocations"]
        check(not compare(bytes([body[0]^1])+body[1:],raw,masks)["relocation_qualified"],
              "opcode control")
        try:
            compare(body[:-1],raw,masks)
        except ValueError:
            pass
        else:
            raise ValueError("truncated symbol accepted")
        for field, dest in zip(masks, slots, strict=True):
            pos = field["offset"]
            bad = bytearray(raw)
            bad[pos] ^= 1
            check(compare(body,bad,masks)["relocation_qualified"], "redirect control")
            try:
                destination(bad,va,pos,dest)
            except ValueError:
                continue
            raise ValueError("accepted redirected reference")
        callers = incoming(text, base, va, frames)
        check(len(callers) == count, f"caller count {va:x} {callers}")
        copies = twins(text, base, body, masks, frames)
        check([c["start"] for c in copies if c["slots"] == slots] == [va], "ambiguous placement")
        record.update(callers=callers, masked_fde_matches=copies, source_offset=len(blob))
        blob += body
        records.append(record)
    check(records[1]["callers"][0]["site"] == 0x248147b, "guard parent")
    check(records[0]["edges"][9]["operand"] == 0x248147c, "wrong guard call")
    check(any(c["site"] == 0x2a0bd2f and c["caller"] == 0x2a0b970
              for c in records[0]["callers"]), "missing EVM RPC caller")
    check(len(records[0]["masked_fde_matches"]) >= 1, "no FDE")
    records[1]["source_hex"] = blob[430:].hex()
    del records[1]["source_offset"]
    blob = blob[:430]
    return blob, records, list(helpers.values())


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT)
    code, evidence = [str(base / f) for f in ("bodies.bin", "census.json")]
    windows = []
    for i, r in enumerate(records[:1]):
        check(r["relocation_qualified"], "unqualified")
        windows.append(dict(id=WINDOW_PREFIX + format(r["start"], "x"),
                            label="alloc BTreeMap IntoIter drop of hybrid maps with 88-byte dispatch rows",
                            component="foundation", dependency="rust-alloc",
                            target="node115", start=r["start"], end=r["end"],
                            target_body_sha256=r["target_body_sha256"],
                            source=dict(path=code, offset=r["source_offset"], length=r["bytes"],
                                        encoding="binary", body_sha256=r["source_body_sha256"]),
                            source_kind="sysroot-crate rebuild",
                            boundary_basis="Complete #115 FDE and rustc STT_FUNC with corresponding CFI",
                            evidence=evidence,
                            relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={code: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--generate", action="store_true")
    parser.add_argument("--register", action="store_true")
    parser.add_argument("--target-dir", type=Path, default=ROOT/"work/genesis-drop-deps")
    args = parser.parse_args()
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(sha(data) == DIGEST, "node #115 digest")
    version = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    check("59807616e1fa2540724bfbac14d7976d7e4a3860" in version, "compiler")
    deps = args.target_dir.resolve()
    subprocess.run(CARGO.split()+["--target-dir",deps],cwd=HARNESS,check=True)
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as one, tempfile.TemporaryDirectory(dir=ROOT/"work") as two:
        objects = build(one, deps/"release/deps")
        check(objects == build(two, deps/"release/deps"), "nondeterministic objects")
    blob, results, helpers = analyze(data, objects)
    files = [HERE/"probe.rs",ROOT/"src/node115-base/src/l1_map.rs", HARNESS/"Cargo.lock", HARNESS/"Cargo.toml"]
    doc = dict(target_sha256=DIGEST, command=BUILD, cargo=CARGO, compiler=version, builds=2,
               inputs={str(f.relative_to(ROOT)):sha(f.read_bytes()) for f in files},
               records=results, helpers=helpers)
    for name, payload in (("bodies.bin", blob), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())):
        path = HERE / name
        if args.generate:
            path.write_bytes(payload)
        check(path.read_bytes() == payload, "stale " + name)
    print("RE-001 #115", DIGEST, "two identical probe builds")
    for r in results:
        print(hex(r["start"]), r["raw_equal_bytes"], "/", r["bytes"], "raw equal,",
              len(r["relocations"]), "relocations, non-relocation differences",
              r["non_relocation_difference_offsets"])
    for r in helpers:
        print(hex(r["start"]), r["source_length"], "vs", r["end"]-r["start"],
              "non-relocation differences", len(r.get("non_relocation_difference_offsets", []))
              if "bytes" in r else "extent mismatch")
    print("opcode, short symbol and all 22 redirect controls passed")
    if args.register:
        from register_census_delta import register
        register(HERE)
        root = ROOT/"research/byte-windows.json"
        reg = json.loads(root.read_bytes())
        rows = reg["windows"][-1:]
        check([w["start"] for w in rows] == [PARENT], "unexpected registration")
        for row in rows:
            path = "research/byte-windows/dep-"+row["dependency"]+"-02.json"
            check(path in reg["shards"], "missing shard")
            shard = json.loads((ROOT/path).read_bytes())
            shard["windows"].append(row)
            (ROOT/path).write_text(json.dumps(shard,separators=(",",":"))+"\n")
        del reg["windows"][-1:]
        root.write_text(json.dumps(reg,separators=(",",":"))+"\n")
