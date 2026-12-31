"""RE-001 #3929, static tree row slice cleanup in node #115."""
import argparse

from io import BytesIO
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SUPPORT = HERE.parent / "RE-001-node115-book-entry-visitors/census.py"
lib = runpy.run_path(str(SUPPORT))
sha, check, destination, incoming, twins, unwind, compare, frames_of = (
    lib[k] for k in "sha check destination incoming twins unwind compare eh_frame_records".split())
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

WINDOW_PREFIX = "node115-row-tree-slice-"
HARNESS = lib["HARNESS"]
CARGO = lib["CARGO"] + " -p tikv-jemallocator"


BUILD = ("rustc +1.95.0 --edition=2024 -O -Coverflow-checks=yes -Clinker=true "
         "-Csave-temps -Clto=thin -Ccodegen-units=2 -Cllvm-args=-inline-threshold=550 "
         "-Cllvm-args=-inlinehint-threshold=550")
SITES = [0x1537770]
FREE, FRONT, UNWRAP = 0x64df4a0, 0x63fd858, 0x64df830


def build(deps, units):
    jem, = deps.glob("libtikv_jemallocator-*.rlib")
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        args = BUILD.replace("units=2", f"units={units}").split()
        subprocess.run(args + ["-L", f"dependency={deps}", "--extern", f"tikv_jemallocator={jem}",
                               str(HERE.relative_to(ROOT)/"probe.rs"), "--out-dir", tmp], cwd=ROOT, check=True)
        objects = [f.read_bytes() for f in Path(tmp).glob("probe.probe.*.rcgu.o")]
    (name, obj), = [(s.name, obj) for obj in objects
                    for s in ELFFile(BytesIO(obj)).get_section_by_name(".symtab").iter_symbols()
                    if s["st_info"]["type"] == "STT_FUNC" and "drop_in_place$LT$$u5b$$LP$u64" in s.name
                    and "BTreeMap" in s.name and "u128" in s.name]
    return name, obj


def location(elf, sym, target, read, dyn):
    # Resolve the Location's absolute pointer through both sets of relocations.
    sec = elf.get_section(sym["st_shndx"])
    payload = sec.data()
    check(len(payload) == 24 and payload == read(target, 24), "Location fields")
    _, length, line, column = struct.unpack("<QQII", payload)
    check((line, column) == {FRONT: (600, 48)}[target], "navigate.rs coordinates")
    table = elf.get_section_by_name(".rela" + sec.name)
    r, = table.iter_relocations()
    check(r["r_offset"] == 0 and r["r_info_type"] == 1, "absolute path relocation")
    sym = elf.get_section_by_name(".symtab").get_symbol(r["r_info_sym"])
    off = sym["st_value"] + r["r_addend"]
    path = elf.get_section(sym["st_shndx"]).data()[off:off+length]
    check(path == read(dyn[target], length) and path.endswith(b"/alloc/src/collections/btree/navigate.rs"),
          "panic source")
    return dict(location_hex=payload.hex(), path=path.decode(), path_address=dyn[target])


def analyze(data, pair, units):
    _, frames = frames_of(data)
    index = {f["start"]: f for f in frames}
    node = ELFFile(BytesIO(data))
    section = node.get_section_by_name(".text")
    text, base = section.data(), section["sh_addr"]

    def read(va, size):
        offset, = node.address_offsets(va)
        return data[offset:offset+size]

    dyn = {a: v for a, typ, v in struct.iter_unpack("<QQq", node.get_section_by_name(".rela.dyn").data())
           if typ == 8}
    got = {FREE: 0x635de30, UNWRAP: 0x1680c10}
    check(all(dyn[a] == dst for a, dst in got.items()), "GOT bindings")
    root, = SITES
    slots = [FREE, FREE, FRONT, UNWRAP]

    def verify(name, va, expected):
        elf = ELFFile(BytesIO(pair[1]))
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
                check(kind == 9 and label.endswith({FREE:"_rjem_sdallocx", UNWRAP:"unwrap_failed"}[target]),
                      "GOT symbol")
                edge["points_to"] = got[target]
            elif target == FRONT:
                check(kind == 2 and symbol["st_value"] == 0, "Location PC32")
                edge.update(location(elf, symbol, target, read, dyn))
            else:
                raise ValueError("unexpected target")
            masks.append(dict(offset=off, width=4, kind=kind, addend=-4))
            edges.append(edge)
        metrics = compare(body, raw, masks)
        check(metrics["non_relocation_difference_offsets"] == ([] if units == 2 else [350,351,352,354]),
              "unexpected comparison")
        record = dict(**frame, name=name, source_body_sha256=sha(body), target_body_sha256=sha(raw),
                      relocations=masks, edges=edges, **metrics)
        record.update(unwind(elf, sym, frame, data))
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

    record, body, raw = verify(pair[0], root, slots)
    if units == 2:
        controls(record, body, raw, slots)
        check([c["site"] for c in record["callers"]] ==
              [0x148a469, 0x149c560, 0x152aca3, 0x152de0b, 0x1537c23], "caller set")
        check(read(0x148a465,4).hex() == "48c1ee05" and read(0x1537c30,4).hex() == "48c1e605",
              "32 byte rows")
    record.update(units=units, source_offset=0, object_sha256=sha(pair[1]))
    return record, body


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT)
    code, evidence = [str(base / f) for f in ("bodies.bin", "census.json")]
    windows = []
    for i, r in enumerate(records):
        if r["start"] not in SITES:
            continue
        check(r["relocation_qualified"], "unqualified")
        windows.append(dict(id=WINDOW_PREFIX + format(r["start"], "x"),
                            label="core drop_in_place, slice of 32-byte rows with BTreeMap at +8 (layout model)",
                            component="foundation", dependency="rust-core", target="node115", start=r["start"], end=r["end"],
                            target_body_sha256=r["target_body_sha256"],
                            source=dict(path=code, offset=r["source_offset"], length=r["bytes"],
                                        encoding="binary", body_sha256=r["source_body_sha256"]),
                            source_kind="sysroot-crate rebuild",
                            boundary_basis="Complete #115 FDE and rustc STT_FUNC with corresponding CFI",
                            evidence=evidence,
                            relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={code: bodies_sha, evidence: census_sha})


def register_drops():
    from register_census_delta import register
    root = ROOT / "research/byte-windows.json"

    register(HERE)
    reg = json.loads(root.read_bytes())
    rows = reg["windows"][-len(SITES):]
    check([w["id"] for w in rows] == [WINDOW_PREFIX + format(a, "x") for a in SITES], "registration")
    del reg["windows"][-len(SITES):]
    shard = ROOT / f"research/byte-windows/dep-rust-core-02.json"
    check(str(shard.relative_to(ROOT)) in reg["shards"], "missing shard")
    doc = json.loads(shard.read_bytes())
    doc["windows"].extend(rows)
    shard.write_text(json.dumps(doc, separators=(",", ":"), sort_keys=True) + "\n")
    root.write_text(json.dumps(reg, separators=(",", ":"), sort_keys=True) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--generate", action="store_true")
    parser.add_argument("--register", action="store_true")
    parser.add_argument("--target-dir", type=Path, default=ROOT/"work/row-tree-slice-deps")
    args = parser.parse_args()
    data = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    check(sha(data) == DIGEST, "wrong target")
    version = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    check("59807616e1fa2540724bfbac14d7976d7e4a3860" in version, "wrong compiler")

    out = args.target_dir.resolve()
    subprocess.run(CARGO.split() + ["--target-dir", out], cwd=HARNESS,
                   env=dict(os.environ, RUSTFLAGS=lib["FLAGS"]), check=True)
    deps = out/"release/deps"
    pair = build(deps, 2)
    check(pair == build(deps, 2), "different objects")
    record, blob = analyze(data, pair, 2)
    control, other = analyze(data, build(deps, 1), 1)
    files = [HERE/"probe.rs", SUPPORT, lib["HELPERS"], HARNESS/"Cargo.lock", HARNESS/"Cargo.toml"]
    doc = dict(target_sha256=DIGEST, compiler=version, rustc=BUILD, cargo=CARGO, rustflags=lib["FLAGS"],
               inputs={str(f.relative_to(ROOT)):sha(f.read_bytes()) for f in files},
               records=[record], control=control, control_source_hex=other.hex())
    print("RE-001 #115", DIGEST, "two identical slice builds")
    for r in (record, control):
        print(hex(r["start"]), r["units"], "CGU", r["raw_equal_bytes"], "/", r["bytes"],
              "raw, non-relocation differences", r["non_relocation_difference_offsets"])
    print("Opcode, truncation and four redirect controls passed")
    for name, payload in (("bodies.bin", blob), ("census.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode())):
        path = HERE / name
        if args.generate:
            path.write_bytes(payload)
        check(path.read_bytes() == payload, "stale " + name)
    if args.register:
        register_drops()
