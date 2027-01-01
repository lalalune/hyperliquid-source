"""RE-001 #115 consensus row and guard. Comparison routines adapted from
RE-001-node115-archive-iter-drops/census.py (MIT)."""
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

WINDOW_PREFIX = "node115-consensus-row-guard-"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
HARNESS = ROOT / "research/work-items" / "RE-001-node115-upper-struct-drop-glue/harness"
CARGO = "cargo +1.95.0 build -j4 --locked --offline --release -p tikv-jemallocator"
BUILD = ("rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes "
         "--crate-name=app -Ccodegen-units=16 --emit=obj --crate-type=lib "
         "-Crelocation-model=pic -Cllvm-args=-import-instr-limit=")
GUARD, ROW, PARENT, ENTRIES, ARC = 0x27755c0, 0x27807e0, 0x2780350, 0x2776e90, 0x5a8e7c0
FREE, PANIC, RESUME, SLOW = 0x64df4a0, 0x64df4c0, 0x63f0a50, 0x64e4cb8
REGISTER = [GUARD, ROW]
LABEL = {GUARD: "InPlaceDrop of 432-byte consensus rows", ROW: "consensus row with optional block and shared byte entries"}
EXPECTED = {
    GUARD: [ROW, ROW, RESUME, PANIC],
    ROW: [FREE, PARENT, SLOW, FREE, ENTRIES, PANIC, FREE, RESUME, PANIC],
    ENTRIES: [SLOW, FREE, FREE, RESUME, PANIC],
    ARC: [FREE, FREE]
}
HINT = {GUARD:"InPlaceDrop$LT$app..Row", ROW:"drop_in_place$LT$app..Row",
        PARENT:"drop_in_place$LT$app..Parent", ENTRIES:"Vec$LT$app..Entry",
        ARC:"9drop_slow", SLOW:"9drop_slow", FREE:"_rjem_sdallocx",
        PANIC:"panic_in_cleanup", RESUME:"_Unwind_Resume"}


def build(tmp, deps, cmd):
    jem, = deps.glob("libtikv_jemallocator-*.rlib")
    subprocess.run(cmd.split() + ["-L", f"dependency={deps}", "--extern",
                   f"tikv_jemallocator={jem}", str(HERE.relative_to(ROOT)/"probe.rs"),
                   "--out-dir", tmp], cwd=ROOT, check=True)
    return {p.name: p.read_bytes() for p in sorted(Path(tmp).glob("*.o"))}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def rel32(raw, start, offset):
    return start + offset + 4 + struct.unpack_from("<i", raw, offset)[0]


def frame_at(data, pos):
    check(0 <= pos and pos + 4 <= len(data), 'truncated frame')
    end = pos + 4 + struct.unpack_from("<I", data, pos)[0]
    check(end <= len(data), 'truncated frame')
    return data[pos:end]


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
    check(lsda.name == ".gcc_except_table." + sym.name and len(lsda.data()) == {119:24, 288:40, 256:28}[sym["st_size"]],
          "LSDA reference")
    pos = frame["lsda"]
    check(data[pos:pos+len(lsda.data())] == lsda.data(), "exception table")
    check(src[12:17] == dst[12:17] == struct.pack("<IB",sym["st_size"],4)
          and src[21:].rstrip(b"\0") == dst[21:].rstrip(b"\0"), "CFI program")
    return dict(object_frame=src.hex(), target_frame=dst.hex(), lsda_hex=lsda.data().hex())


def analyze(data, builds):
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
    got = {FREE: 0x635de30, PANIC: 0x1680cab, SLOW: ARC}
    check(all(dyn[a] == dst for a, dst in got.items()), "GOT bindings")
    stub = read(RESUME, 6)
    slot = rel32(stub, RESUME, 2)
    plt, = [r for r in node.get_section_by_name(".rela.plt").iter_relocations()
            if r["r_offset"] == slot and r["r_info_type"] == 7]
    check(stub[:2] == b"\xff\x25" and node.get_section_by_name(".dynsym").get_symbol(
          plt["r_info_sym"]).name == "_Unwind_Resume", "unwind import")

    results, helpers, negatives = [], [], []
    blob = bytearray()
    damaged = bytearray(data)
    for cmd, objects, root, wide in builds:
        candidates = []
        for obj in objects.values():
            elf = ELFFile(BytesIO(obj))
            syms = elf.get_section_by_name(".symtab")
            for sym in syms.iter_symbols():
                if sym["st_info"]["type"] == "STT_FUNC" and sym["st_size"]:
                    candidates.append((elf, sym))
        def select(va, name=None, parent=None):
            matches = [(e,s) for e,s in candidates if HINT[va] in s.name
                       and (name is None or name == s.name)
                       and (parent is None or parent is e)]
            elf, sym = next((e,s) for e,s in matches if s["st_size"] == index[va]["end"]-va)
            check(len([s for e,s in matches if s["st_size"] == sym["st_size"]]) == 1, "ambiguous match")
            return elf, sym

        def verify(va, elf, sym):
            name = sym.name
            syms = elf.get_section_by_name(".symtab")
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
            for r, target in zip(table.iter_relocations(), EXPECTED[va], strict=True):
                off, kind = r["r_offset"], r["r_info_type"]
                symbol = syms.get_symbol(r["r_info_sym"])
                label = symbol.name or elf.get_section(symbol["st_shndx"]).name
                check(r["r_addend"] == -4 and body[off:off+4] == bytes(4), "object field")
                masks.append(dict(offset=off, width=4, kind=kind, addend=-4))
                check(HINT[target] in label, "wrong symbol")
                if wide:
                    continue
                dest = destination(raw, va, off, target)
                edge = dict(symbol=label, operand=va+off, destination=dest,
                            target_field=raw[off:off+4].hex())
                if target in got:
                    check(kind == 9, "GOTPCREL")
                    edge["points_to"] = got[target]
                else:
                    check(kind == 4 and body[off-1] == 0xe8, "PLT32 call")
                if target in (PARENT, ROW):
                    child, = syms.get_symbol_by_name(label.removeprefix(".text."))
                    local = elf.get_section(child["st_shndx"]).data()
                    check(len(local) == child["st_size"], "local helper extent")
                    edge["local_length"] = child["st_size"]
                    edge["local_sha256"] = sha(local)
                    edge["target_length"] = index[target]["end"]-target
                edges.append(edge)
            metrics = compare(body, raw, masks)
            check(metrics["relocation_qualified"] != wide, "comparison")
            record = dict(**frame, name=name, command=cmd, source_offset=len(blob),
                          source_body_sha256=sha(body), target_body_sha256=sha(raw),
                          relocations=masks, edges=edges, **metrics)
            blob.extend(body)
            if va != ARC and not wide:
                record.update(unwind(elf, sym, frame, data))
            print(hex(va), "wide" if wide else "positive", metrics["raw_equal_bytes"], "/",
                  len(body), "raw equal,", len(masks), "fields, other differences",
                  len(metrics["non_relocation_difference_offsets"]))
            return record, body, raw

        def controls(record, body, raw, slots):
            va = record["start"]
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
            copies = twins(text, base, body, masks, frames)
            check(any(c["start"] == va and c["slots"] == slots for c in copies), "self match")
            record.update(callers=incoming(text, base, va, frames), masked_fde_matches=copies)
            check([c["start"] for c in copies if c["slots"] == slots] == [va], "twin")

        elf, sym = select(root)
        if wide and root == ROW:
            # Opaque tail size is invisible in the row destructor itself.
            check(sha(elf.get_section(sym["st_shndx"]).data()) == results[1]["source_body_sha256"],
                  "unexpected row body change")
            print("440-byte row has identical destructor bytes at limit 65")
            continue
        record, body, raw = verify(root, elf, sym)
        if wide:
            check(len(record["non_relocation_difference_offsets"]) == 11, "440 byte control")
            negatives.append(record)
            continue
        controls(record, body, raw, EXPECTED[root])
        check([(r["caller"], r["site"]) for r in record["callers"]] == {
            GUARD: [(0x2705af0,0x27062ad)],
            ROW: [(GUARD,0x27755f0),(GUARD,0x277561f),(0x28284e0,0x2828520),(0x28284e0,0x282856f)]
        }[root], "callers")
        for at, error in [(record["lsda"], "exception table"), (record["fde"] + 21, "CFI program")]:
            damaged[at] ^= 1
            try:
                unwind(elf, sym, record, damaged)
            except ValueError as exc:
                check(str(exc) == error, "unexpected metadata rejection")
            else:
                raise ValueError("accepted damaged metadata")
            damaged[at] ^= 1
        results.append(record)
        if root == ROW:
            entries = verify(ENTRIES, *select(ENTRIES, record["edges"][4]["symbol"], elf))[0]
            check(entries["edges"][0]["symbol"] == record["edges"][2]["symbol"], "Arc symbol")
            arc = verify(ARC, *select(ARC, entries["edges"][0]["symbol"]))[0]
            helpers.extend([entries, arc])
    check(results[0]["edges"][0]["symbol"].removeprefix(".text.") ==
          results[1]["name"].split(".llvm.")[0], "row symbol across configurations")
    return results, helpers, negatives, bytes(blob)


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT)
    code, evidence = [str(base / f) for f in ("bodies.bin", "census.json")]
    windows = []
    for i, r in enumerate(records):
        if r["start"] not in REGISTER:
            continue
        check(r["relocation_qualified"], "unqualified")
        windows.append(dict(id=WINDOW_PREFIX + format(r["start"], "x"),
                            label="core::ptr::drop_in_place for "+LABEL[r["start"]]+" (layout stand-in)",
                            component="consensus", dependency="rust-core",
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
    parser.add_argument("--target-dir", type=Path, default=ROOT/"work/consensus-row-deps")
    args = parser.parse_args()
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(sha(data) == DIGEST, "node #115 digest")
    version = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    check("59807616e1fa2540724bfbac14d7976d7e4a3860" in version, "compiler")
    deps = args.target_dir.resolve()
    subprocess.run(CARGO.split()+["--target-dir",deps],cwd=HARNESS,check=True)
    builds = []
    for limit, root, wide in [(35, GUARD, False), (65, ROW, False), (35, GUARD, True), (65, ROW, True)]:
        cmd = BUILD + str(limit) + (" --cfg wide" if wide else "")
        with tempfile.TemporaryDirectory(dir=ROOT/"work") as one, tempfile.TemporaryDirectory(dir=ROOT/"work") as two:
            objects = build(one, deps/"release/deps", cmd)
            check(objects == build(two, deps/"release/deps", cmd), "nondeterministic objects")
        builds.append((cmd, objects, root, wide))
    results, helpers, negatives, blob = analyze(data, builds)
    files = [HERE/"probe.rs", HARNESS/"Cargo.lock", HARNESS/"Cargo.toml"]
    doc = dict(target_sha256=DIGEST, cargo=CARGO, compiler=version, builds=2,
               inputs={str(f.relative_to(ROOT)):sha(f.read_bytes()) for f in files},
               records=results, helpers=helpers, negatives=negatives)
    for name, payload in (("bodies.bin", blob), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())):
        path = HERE / name
        if args.generate:
            path.write_bytes(payload)
        check(path.read_bytes() == payload, "stale " + name)
    print("RE-001 #115", DIGEST, "two identical builds per probe")
    print("opcode, truncation, CFI, LSDA, twin, stride and all 13 root redirect controls passed")
    if args.register:
        from register_census_delta import register
        register(HERE)
        root = ROOT/"research/byte-windows.json"
        reg = json.loads(root.read_bytes())
        rows = reg["windows"][-len(REGISTER):]
        check([w["id"] for w in rows] == [WINDOW_PREFIX + format(a, "x") for a in REGISTER],
              "unexpected registration")
        del reg["windows"][-len(REGISTER):]
        for row in rows:
            path = ROOT / "research/byte-windows" / ("dep-" + row["dependency"] + "-02.json")
            check(str(path.relative_to(ROOT)) in reg["shards"], "missing shard")
            shard = json.loads(path.read_bytes())
            shard["windows"].append(row)
            path.write_text(json.dumps(shard, separators=(",", ":")) + "\n")
        root.write_text(json.dumps(reg, separators=(",", ":")) + "\n")
