"""RE-009 #3923, node 115 root digest, static object comparison."""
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

BASE = WORK / "RE-010-node115-l1-shared-hash-byte-matches/harness"
START, END = 0x41c5140, 0x41c540a
CMD = ("cargo +1.95.0 rustc --release --locked --offline -j1 --target-dir target -- "
       "-Csave-temps -Clink-arg=-Wl,--unresolved-symbols=ignore-all")
DEST = [0x41444a0, 0x64e4d08, 0x41c6110, 0x64df4a0, 0x41c6ff0, 0x64df488,
        0x457ae0, 0x457af0, 0x64df510, 0x64df518, 0x64df4a0, 0x64df4a0, 0x63f0a50]
SLOTS = {0x64e4d08: 0x2eabb50, 0x64df4a0: 0x635de30, 0x64df488: 0x160bee0,
         0x64df510: 0x160b3a0, 0x64df518: 0x160bcd0, 0x64e7820: START}


def build(out, source):
    main = out / "src/main.rs"
    main.write_bytes(source)
    subprocess.run(CMD.split(), cwd=out, check=True)
    paths = [p for p in (out/"target/release/deps").glob("l1_shared_hash-*.rcgu.o")
             if p.stat().st_mtime_ns >= main.stat().st_mtime_ns]
    funcs = h.functions(paths, "l1_shared_hash4root17h")
    fn, = [f for f in funcs if len(f.body) == END - START]
    require(any(p.stat().st_mtime_ns >= main.stat().st_mtime_ns and
                p.read_bytes() == fn.obj.data for p in paths), "stale object")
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
    require(len(lsda) == 28 and lsda == t.read(target["lsda"], len(lsda)), "LSDA")
    return dict(target=target, object_fde=fde.hex(), target_fde=tf.hex(), object_cie=cie.hex(),
                target_cie=tc.hex(), lsda=lsda.hex(), personality_slot=slot, personality=t.relative[slot])


def inspect(t, node, fn, paths):
    native = t.body(START)
    require(len(native) == len(fn.body) == END - START, "extent")
    row = h.match(node, START, fn)
    require(row and row["consistent"], "object comparison")
    require([r["start"] for r in h.census(node, fn)] == [START], "additional indexed match")
    caller = 0x548dad0
    calls = operands(t.disassemble(caller, t.body(caller)), caller, t.fdes[caller]["end"])
    sites = [i.address for i, dest in calls.values() if i.mnemonic == "call" and dest == 0x64e7820]
    require(sites == [0x548db1a], "caller")
    iv = t.read(0x457ae0, 32)
    require([r.get("literal") for r in row["bindings"] if r["kind"] == 2] ==
            [iv.hex(), iv[16:].hex()], "initialization vector")
    def edges(data):
        return {off: dest for off, (_, dest) in
                operands(t.disassemble(START, data), START, END).items()}
    expected = dict(zip([r["offset"] for r in fn.fields], DEST, strict=True))
    require(edges(native) == expected and len(expected) == 13, "external fields")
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
    for off in (0, 0x54, 0x55, 0x12c):
        changed = bytearray(native)
        changed[off] ^= 1
        require(not h.byte_progress.compare(fn.body, changed, fn.relocations)["relocation_qualified"],
                "entry, branch or zero control")
    table = {f.name: f for f in h.functions(paths, "", strict=False)}
    own, = [path for path in paths if path.read_bytes() == fn.obj.data]
    local = {f.name: f for f in h.functions([own], "")}
    helpers = {}
    for binding in row["bindings"]:
        va = int(binding["node"], 16)
        if va not in (0x41444a0, 0x41c6110, 0x41c6ff0, 0x160bee0, 0x160b3a0, 0x160bcd0):
            continue
        name = binding["symbol"]
        f = local[name[6:]] if name.startswith(".text.") else table[name]
        body = t.body(va)
        match = h.match(node, va, f)
        helpers[hex(va)] = dict(source=len(f.body), target=len(body), source_sha256=sha(f.body),
                                target_sha256=sha(body), comparison=match and match["comparison"])
    require(len(helpers) == 6, "helper coverage")
    require({k for k, v in helpers.items() if v["comparison"]} ==
            {"0x160bee0", "0x160b3a0", "0x160bcd0"}, "BLAKE3 helper comparisons")
    # A same-name local symbol in another codegen unit is not the called function.
    drop_name, = [b["symbol"] for b in row["bindings"] if b["node"] == "0x41c6ff0"]
    require(drop_name.startswith(".text.") and helpers["0x41c6ff0"]["source"] == 173,
            "local I/O drop")
    twin, = [f for path in paths if path != own for f in h.functions([path], drop_name[6:])
             if f.name == drop_name[6:]]
    alternative = h.match(node, 0x41c6ff0, twin)
    require(alternative and alternative["consistent"], "other I/O drop")
    row["uncalled_drop"] = alternative
    row["helpers"] = helpers
    row.update(source_offset=0, callers=sites, frame=unwind(t, fn))
    for r in row["bindings"]:
        if "literal" in r:
            r["symbol"] = "BLAKE3 IV"
    return row


def control(out, node):
    other, _ = build(out, (HERE/"control.rs").read_bytes())
    native = node.body(START)
    mask = {r["offset"]+i for r in other.fields for i in range(4)}
    diff = [i for i, (a, b) in enumerate(zip(other.body, native, strict=True))
            if i not in mask and a != b]
    require(diff == [84, 85], "control changed")
    print("enum control", sha(other.body), diff, other.body[84:86].hex(), native[84:86].hex())


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--register", action="store_true")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    out = args.out.resolve()
    require((ROOT/"work").resolve() in out.parents, "use a scratch directory under work/")
    if not out.exists():
        (out/"src").mkdir(parents=True)
        for name in ("Cargo.toml", "Cargo.lock"):
            shutil.copyfile(BASE/name, out/name)
    require(not (out/"src/bin").exists() and not (out/"src/lib.rs").exists(),
            "use a fresh scratch path without other Cargo targets")
    for name in ("Cargo.toml", "Cargo.lock"):
        require((out/name).read_bytes() == (BASE/name).read_bytes(), name)
    source = (HERE/"digest.rs").read_bytes()
    print("RE-009 #3923 node #115", SHA)
    print(CMD)
    t, node = Target(), h.Node()
    first, paths = build(out, source)
    row = inspect(t, node, first, paths)
    second, paths = build(out, source)
    require(first.body == second.body and row == inspect(t, node, second, paths), "build drift")
    print("two builds 0x41c5140..0x41c540a", row["comparison"])
    print("indexed census 1, CFI and LSDA match, callers", [hex(s) for s in row["callers"]])
    for r in row["bindings"]:
        print(hex(r["offset"]), r.get("slot", "direct"), r["node"], r["symbol"])
    print("rejected truncation, extension, entry, branch, zero and 13 field mutations")
    for key, info in row["helpers"].items():
        print("helper", key, info)
    print("uncalled drop", row["uncalled_drop"]["source_body_sha256"], row["uncalled_drop"]["comparison"])
    print("source", sha(source), "object body", sha(first.body), "target body", row["target_body_sha256"])
    control(out, node)
    data = h.dump(dict(target_sha256=SHA, probe_sha256=sha(source),
                       lock_sha256=sha((BASE/"Cargo.lock").read_bytes()), records=[row]))
    files = {"records.json": data, "body.bin": first.body}
    pins = {str((HERE/k).relative_to(ROOT)): sha(v) for k, v in files.items()}
    evidence, body = pins
    window = dict(id="node115-fp-abci-root-digest-41c5140", component="abci",
                  target="node115", start=START, end=END,
                  label="ABCI root tree serialization, error fallback and BLAKE3 digest (0x41c5140)",
                  source_kind="Independent Rust 1.95.0 recursive enum and BLAKE3 probe",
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
        upsert_windows([window], shard="research/byte-windows/fp-abci.json", evidence=pins)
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
