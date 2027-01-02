"""Buffered recursive root serializer. Offline companion to pair.py."""
import argparse
import io
from pathlib import Path
import shutil
import struct
import subprocess

from elftools.elf.elffile import ELFFile

from pair import (BASE, CMD, HERE, ROOT, SHA, Target, h, load, operands, require,
                  sha, upsert_windows)

START, END = 0x41b9330, 0x41b94ff
DEST = (0x3d51450, 0x41771f0, 0x64e4d08, 0x41c6610, 0x41d4150, 0x43bd910, 0x43bd910)


def build(out, source):
    main = out / "app/src/main.rs"
    main.write_bytes(source)
    subprocess.run(CMD.split(), cwd=out, check=True)
    # Only objects at least as new as the source just written, as in
    # the sibling digest.py/vote.py packets: a reused --out scratch
    # dir still holds the previous probe's app-*.rcgu.o, and an
    # unfiltered glob makes the unique-function unpack below fail
    # (or judge a stale object) instead of this build's.
    paths = [p for p in (out / "target/release/deps").glob("app-*.rcgu.o")
             if p.stat().st_mtime_ns >= main.stat().st_mtime_ns]
    functions = h.functions(paths, "", strict=False)
    fn, = [f for f in functions if "$RF$T$GT$9serialize" in f.name]
    require(any(p.stat().st_mtime_ns >= main.stat().st_mtime_ns and
                p.read_bytes() == fn.obj.data for p in paths), "stale serializer")
    return fn, {f.name: f for f in functions}


def frames(t, fn):
    elf = ELFFile(io.BytesIO(fn.obj.data))
    syms = elf.get_section_by_name(".symtab")
    refs = []
    for rel in elf.get_section_by_name(".rela.eh_frame").iter_relocations():
        sym = syms.get_symbol(rel["r_info_sym"])
        if sym["st_shndx"] == fn.index:
            require((rel["r_info_type"], rel["r_addend"], sym["st_value"]) == (2, 0, 0),
                    "frame relocation")
            refs.append(rel["r_offset"])
    pc, = refs
    section = elf.get_section_by_name(".eh_frame").data()

    def read(reader, offset):
        return reader(offset, 4 + int.from_bytes(reader(offset, 4), "little"))

    def obj(offset, n):
        return section[offset:offset+n]

    target = t.fdes[START]
    fde = read(obj, pc-8)
    cie = read(obj, pc-4-struct.unpack_from("<I", fde, 4)[0])
    tf, tc = read(t.read, target["fde"]), read(t.read, target["cie"])
    require(target["lsda"] is None and cie == tc, "unexpected CIE or LSDA")
    require(fde[12:].rstrip(b"\0") == tf[12:].rstrip(b"\0"), "CFI")
    return dict(target=target, cie=cie.hex(), object_fde=fde.hex(), target_fde=tf.hex())


def inspect(t, node, fn, table):
    native = t.body(START)
    require(len(native) == len(fn.body) == END-START, "extent")
    row = h.match(node, START, fn)
    require(row and row["consistent"], "reference serializer")
    require([r["start"] for r in h.census(node, fn)] == [START], "indexed census")
    sites = [i.address for va in (0x41c7780, 0x41771f0)
             for i in t.disassemble(va, t.body(va))
             if i.mnemonic == "call" and i.op_str == hex(START)]
    require(sites == [0x41c77c7, 0x41772b7, 0x41772e9, 0x41773ed, 0x417741b], "call sites")

    def edges(body):
        decoded = operands(t.disassemble(START, body), START, END)
        return {off: dest for off, (_, dest) in decoded.items()}

    expected = dict(zip([r["offset"] for r in fn.fields], DEST, strict=True))
    require(edges(native) == expected and t.relative[0x64e4d08] == 0x2eabb50, "destinations")
    for off in expected:
        changed = bytearray(native)
        changed[off] ^= 1
        require(h.byte_progress.compare(fn.body, changed, fn.relocations)["relocation_qualified"]
                and edges(changed) != expected, "masked mutation")
    for data in (native[:-1], native + b"\xcc"):
        try:
            h.byte_progress.compare(fn.body, data, fn.relocations)
        except ValueError as err:
            require("Unequal/empty comparison extent" in str(err), "extent error")
        else:
            raise ValueError("accepted changed length")
    for off in (0, 0x31, 0x4f, 0x80):
        changed = bytearray(native)
        changed[off] ^= 1
        require(not h.byte_progress.compare(fn.body, changed, fn.relocations)["relocation_qualified"],
                "instruction mutation")
    helpers = {}
    for binding in row["bindings"]:
        name = binding["symbol"].removeprefix(".text.")
        va = int(binding["node"], 16)
        if name == "hex" or hex(va) in helpers:
            continue
        callee = table[name]
        target = t.body(va)
        match = h.match(node, va, callee)
        helpers[hex(va)] = dict(source=len(callee.body), target=len(target),
                                source_sha256=sha(callee.body), target_sha256=sha(target),
                                comparison=match and match["comparison"])
    require({k for k, v in helpers.items() if v["comparison"]} == {"0x41c6610", "0x43bd910"},
            "helper comparisons")
    row.update(source_offset=0, callers=sites, frame=frames(t, fn), helpers=helpers)
    return row


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--register", action="store_true")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    out = args.out.resolve()
    require((ROOT/"work").resolve() in out.parents, "scratch path")
    if not out.exists():
        shutil.copytree(BASE, out)
    for name in ("Cargo.toml", "app/Cargo.toml", "Cargo.lock"):
        require((out/name).read_bytes() == (BASE/name).read_bytes(), name)
    src = (HERE/"buffered.rs").read_bytes()
    print("RE-009 #3923 node #115", SHA)
    print(CMD)
    t, node = Target(), h.Node()
    first, table = build(out, src)
    row = inspect(t, node, first, table)
    second, table = build(out, src)
    require(first.body == second.body and row == inspect(t, node, second, table), "build drift")
    print("two builds 0x41b9330..0x41b94ff", row["comparison"])
    print("indexed census 1, CIE and CFI match, callers", [hex(s) for s in row["callers"]])
    for r in row["bindings"]:
        print(hex(r["offset"]), r.get("slot", "direct"), r["node"], r["symbol"])
    print("rejected both lengths, entry, markers, child tag and seven field mutations")
    for key, info in row["helpers"].items():
        print("helper", key, info)
    print("source", sha(src), "object body", sha(first.body), "target", row["target_body_sha256"])
    negative = src.replace(b"Vec<(u32, u32)>", b"u32")
    other, _ = build(out, negative)
    require(len(other.body) == 406, "negative extent")
    print("scalar control", len(other.body), sha(other.body))
    data = h.dump(dict(target_sha256=SHA, probe_sha256=sha(src),
                       lock_sha256=sha((BASE/"Cargo.lock").read_bytes()), records=[row]))
    files = {"buffered.json": data, "buffered.bin": first.body}
    pins = {str((HERE/k).relative_to(ROOT)): sha(v) for k, v in files.items()}
    evidence, body = pins
    window = dict(id="node115-abci-root-buffered-41b9330", component="foundation",
                  dependency="vendored-crates", target="node115", start=START, end=END,
                  label="serde_core reference writer for buffered ABCI root pair (0x41b9330)",
                  source_kind="published-crate rebuild",
                  boundary_basis="Complete #115 .text FDE, rustc 1.95.0 STT_FUNC and matching CFI",
                  target_body_sha256=row["target_body_sha256"], evidence=evidence,
                  source=dict(path=body, encoding="binary", offset=0, length=len(first.body),
                              body_sha256=sha(first.body)),
                  relocations=dict(path=evidence, pointer=["records", 0, "relocations"]))
    hits = [w for w in load()["windows"] if w["target"] == "node115"
            and w["start"] < END and START < w["end"]]
    if args.register:
        require(not hits or hits == [window], "overlap")
        for name, raw in files.items():
            (HERE/name).write_bytes(raw)
        upsert_windows([window], shard="research/byte-windows/dep-vendored-crates-06.json", evidence=pins)
    else:
        hit, = hits
        while hit != window and "prior_candidate" in hit:
            hit = hit["prior_candidate"]
        require(hit == window, "registration")
        for name, raw in files.items():
            require((HERE/name).read_bytes() == raw, name)
    print("PASS", pins)


if __name__ == "__main__":
    main()
