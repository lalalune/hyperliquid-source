"""RE-009 #3923, node 115 height/hash vote writer, static object comparison."""
import argparse
import io
from pathlib import Path
import shutil
import struct
import subprocess
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
WORK = HERE.parent
ROOT = WORK.parents[1]
sys.path.insert(0, str(WORK / "RE-009-node115-abci-config-readers"))
import harness as h
sys.path.insert(0, str(WORK / "RE-009-node115-abci-checkpoint-execution"))
from verify import Target, operands, require, sha, SHA
from vaults_registry_i3925 import load, upsert_windows

BASE = WORK / "RE-009-node115-abci-quorum-row-seq-element/probe"
START, END = 0x41d4610, 0x41d4864
CMD = ("cargo +1.95.0 rustc -p app --release --locked --offline -j2 --target-dir target -- "
       "-Csave-temps -Clink-arg=-Wl,--unresolved-symbols=ignore-all")
DEST = [0x3d50270, 0x41ce7d0, 0x3d50270, 0x3d517e0, 0x64df4a0, 0x64e4d08,
        0x41c6110, 0x41d3f60, 0x64df4a0, 0x64df4a0, 0x63f0a50]
SLOTS = {0x64e4d08: 0x2eabb50, 0x64df4a0: 0x635de30}


def build(out, source):
    main = out / "app/src/main.rs"
    main.write_bytes(source)
    subprocess.run(CMD.split(), cwd=out, check=True)
    paths = [path for path in (out/"target/release/deps").glob("app-*.rcgu.o")
             if path.stat().st_mtime_ns >= main.stat().st_mtime_ns]
    funcs = h.functions(paths, "encode11write_named")
    fn, = [f for f in funcs if any(r["symbol"] == "hex" for r in f.fields)]
    return fn, paths


def unwind(t, fn):
    e = ELFFile(io.BytesIO(fn.obj.data))
    text = ".text." + fn.name
    syms = e.get_section_by_name(".symtab")
    refs = {}
    for r in e.get_section_by_name(".rela.eh_frame").iter_relocations():
        sym = syms.get_symbol(r["r_info_sym"])
        if r["r_info_type"] == 2 and r["r_addend"] == 0:
            refs[r["r_offset"]] = sym.name or e.get_section(sym["st_shndx"]).name
    off, = [k-8 for k, name in refs.items() if name == text]
    data = e.get_section_by_name(".eh_frame").data()
    def frame(i):
        return data[i:i+4+struct.unpack_from("<I", data, i)[0]]
    def native(i):
        return t.read(i, 4 + int.from_bytes(t.read(i, 4), "little"))
    fde = frame(off)
    cie_off = off + 4 - struct.unpack_from("<I", fde, 4)[0]
    cie = frame(cie_off)
    target = t.fdes[START]
    tf, tc = native(target["fde"]), native(target["cie"])
    require(refs[cie_off+19] == "DW.ref.rust_eh_personality", "personality reference")
    slot = target["cie"] + 19 + struct.unpack_from("<i", tc, 19)[0]
    require(t.relative[slot] == 0x5cad7b0, "personality slot")
    require(cie[:19]+cie[23:] == tc[:19]+tc[23:], "CIE")
    require(fde[12:17] == tf[12:17] and fde[21:].rstrip(b"\0") == tf[21:].rstrip(b"\0"), "CFI")
    require(refs[off+17] == ".gcc_except_table." + fn.name, "LSDA pointer")
    lsda = e.get_section_by_name(refs[off+17]).data()
    require(len(lsda) == 36 and lsda == t.read(target["lsda"], len(lsda)), "LSDA")
    return dict(target=target, object_fde=fde.hex(), target_fde=tf.hex(), object_cie=cie.hex(),
                target_cie=tc.hex(), lsda=lsda.hex(), personality_slot=slot, personality=t.relative[slot])


def helpers(t, node, fn, paths, row):
    table = {f.name: f for f in h.functions(paths, "", strict=False)}
    results = {}
    for edge in row["bindings"]:
        va = int(edge["node"], 16)
        if va not in (0x3d50270, 0x41ce7d0, 0x3d517e0, 0x41c6110, 0x41d3f60):
            continue
        f = table[edge["symbol"].removeprefix(".text.")]
        if va == 0x41ce7d0:
            require(f.obj.data == fn.obj.data and f.index == fn.fields[1]["section"],
                    "local element definition")
        match = h.match(node, va, f)
        target = t.body(va)
        info = dict(source_sha256=sha(f.body), target_sha256=sha(target),
                    source=len(f.body), target=len(target),
                    comparison=match and match["comparison"])
        if va == 0x41ce7d0:
            require(len(f.body) == len(target) == 316, "element extent")
            masked = {r["offset"]+i for r in f.fields for i in range(4)}
            info["differences"] = [i for i in range(len(target))
                                   if i not in masked and f.body[i] != target[i]]
            info["bindings"] = h.bind(node, va, target, f)
            require([b["node"] for b in info["bindings"]] ==
                    ["0x3d50270", "0x3d517e0", "0x635de30", "0x3d517e0"], "element calls")
        results[hex(va)] = info
    require(len(results) == 5 and results["0x41c6110"]["comparison"] and
            results["0x41d3f60"]["comparison"], "helper coverage")
    return results


def inspect(t, node, fn, paths):
    native = t.body(START)
    require(len(native) == len(fn.body) == END - START, "extent")
    row = h.match(node, START, fn)
    require(row and row["consistent"], "object comparison")
    require([r["start"] for r in h.census(node, fn)] == [START], "additional indexed match")
    sites = [i.address for caller in (0x38d2920, 0x38d2b00)
             for i in t.disassemble(caller, t.body(caller))
             if i.mnemonic == "call" and i.op_str == hex(START)]
    require(sites == [0x38d2956, 0x38d2b36], "callers")

    def edges(data):
        return {off: dest for off, (_, dest) in
                operands(t.disassemble(START, data), START, END).items()}
    expected = dict(zip([r["offset"] for r in fn.fields], DEST, strict=True))
    require(edges(native) == expected and len(expected) == 11, "external fields")
    for slot, dest in SLOTS.items():
        require(t.relative[slot] == dest, "GOT")
    for off in expected:
        changed = bytearray(native)
        changed[off] ^= 1
        require(h.byte_progress.compare(fn.body, changed, fn.relocations)["relocation_qualified"]
                and edges(changed) != expected, "undetected masked change")
    for changed in [native[:-1], native + b"\xcc"]:
        try:
            h.byte_progress.compare(fn.body, changed, fn.relocations)
        except ValueError as err:
            require("Unequal/empty comparison extent" in str(err), "wrong extent rejection")
        else:
            raise ValueError("accepted an invalid extent")
    changed = bytes([native[0] ^ 1]) + native[1:]
    require(not h.byte_progress.compare(fn.body, changed, fn.relocations)["relocation_qualified"],
            "entry control")
    row.update(source_offset=0, callers=sites, frame=unwind(t, fn),
               helpers=helpers(t, node, fn, paths, row))
    return row


def control(out, source, node):
    # A direct string serializer also runs the formatter during the byte probe.
    start = source.index("#[derive(Serialize)]")
    end = source.index("    fn serialize", start)
    direct = source[:start] + "struct Hash([u8; 32]);\nimpl Serialize for Hash {\n" + source[end:]
    f, _ = build(out, direct.encode())
    require(len(f.body) == 675 and not h.match(node, START, f), "direct hash control")
    require(sum(r["symbol"] == "hex" for r in f.fields) == 2, "format calls")
    print("rejected direct Hash", len(f.body), sha(f.body), "two hex references")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--register", action="store_true")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    out = args.out.resolve()
    require((ROOT/"work").resolve() in out.parents, "use a scratch directory under work/")
    if not out.exists():
        shutil.copytree(BASE, out)
    for name in ("Cargo.toml", "app/Cargo.toml", "Cargo.lock"):
        require((out/name).read_bytes() == (BASE/name).read_bytes(), name)
    source = (HERE/"vote.rs").read_bytes()
    print("RE-009 #3923 node #115", SHA)
    print(CMD)
    t, node = Target(), h.Node()
    first, paths = build(out, source)
    row = inspect(t, node, first, paths)
    second, paths = build(out, source)
    require(first.body == second.body and row == inspect(t, node, second, paths), "build drift")
    print("two builds 0x41d4610..0x41d4864", row["comparison"])
    print("indexed census 1, CFI and LSDA match, callers", [hex(s) for s in row["callers"]])
    for va, result in row["helpers"].items():
        print(va, result["source"], result["target"], result["comparison"])
    for r in row["bindings"]:
        print(hex(r["offset"]), r.get("slot", "direct"), r["node"], r["symbol"])
    print("rejected truncation, extension, entry and all 11 field mutations")
    print("source", sha(source), "object body", sha(first.body), "target body", row["target_body_sha256"])
    control(out, source.decode(), node)
    data = h.dump(dict(target_sha256=SHA, probe_sha256=sha(source),
                       lock_sha256=sha((BASE/"Cargo.lock").read_bytes()), records=[row]))
    files = {"records.json": data, "body.bin": first.body}
    pins = {str((HERE/k).relative_to(ROOT)): sha(v) for k, v in files.items()}
    evidence, body = pins
    window = dict(id="node115-abci-vote-writer-41d4610", component="foundation",
                  dependency="vendored-crates", target="node115", start=START, end=END,
                  label="rmp-serde named vote height and hash writer (0x41d4610)",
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
