#!/usr/bin/env python3
"""Check EpochState and both ValidatorState MessagePack writers in unlinked Rust objects."""
import argparse
import io
import json
import os
from pathlib import Path
import runpy
import shutil
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
shared = runpy.run_path(str(HERE.parent / "RE-008-i3928-staking-rmp-low/verify.py"))
SHA, FLAGS = shared["SHA"], shared["FLAGS"]
require, sha, compare = shared["require"], shared["sha"], shared["compare"]
VENDOR = "src/node-runtime/vendor/rmp-serde-1.3.0"
ENCODE = "ff514bfd211e4cf9c7341fbface3735ceca4b7e46de9ff6df7ff92064d8eef83"
# FDE start/end, parent FDE, call site, expected collect_seq, stock differences.
PLAN = {
    "state": (0x2C79870, 0x2C79A77, 0x2264450, 0x22647C2, 0x225E030, [180, 181]),
    "validator": (0x276C9D0, 0x276CC24, 0x2241E30, 0x22421E8, 0x22367F0, [115, 116]),
    "epoch": (0x276C110, 0x276C32F, 0x2200E40, 0x22011C2, 0x2241E30, [121, 122]),
}
CALLS = {k: shared["CALLS"][k] for k in (
    "write_map_len", "write_array_len", "write_str", "write_uint", "serialize_newtype_struct")}


CALLS["collect_str"] = 0x227E960


def prepare(path):
    path.mkdir()
    for file in ("Cargo.lock", "Cargo.toml"):
        shutil.copy(HERE / file, path)
    shutil.copytree(HERE / "src", path / "src")
    shutil.copytree(ROOT / VENDOR, path / "rmp-serde")
    manifest = path / "Cargo.toml"
    manifest.write_text(manifest.read_text().replace("../../../" + VENDOR, "rmp-serde"))
    encoder = path / "rmp-serde/src/encode.rs"
    require(sha(encoder.read_bytes()) == ENCODE, "rmp-serde source changed")
    source = encoder.read_text()
    pos = source.index("SerializeStruct for Compound")
    before = "if self.se.config.is_named {"
    after = "if u8::from(self.se.config.is_named) == 1 {"
    encoder.write_text(source[:pos] + source[pos:].replace(before, after, 1))


def build(path, out, rename=False):
    cmd = ["cargo", "+1.95.0", "rustc", "--offline", "--locked", "--release"]
    if rename:
        cmd.append("--features=counterexample")
    subprocess.run(cmd + ["--"] + FLAGS, cwd=path, check=True,
                   env={**os.environ, "CARGO_TARGET_DIR": str(out)})
    lib = out / "release/libstaking_validator_rmp.rlib"
    compiled, sequences, impls = {}, {}, {}
    for member in subprocess.check_output(["ar", "t", lib], text=True).splitlines():
        if not member.endswith(".o"):
            continue
        obj = ELFFile(io.BytesIO(subprocess.check_output(["ar", "p", lib, member])))
        for sec in obj.iter_sections():
            if sec.name.startswith(".text.") and "EpochValidator$GT$9serialize" in sec.name:
                impls[sec.name[6:]] = (obj, sec)
            for name in PLAN:
                if sec.name.startswith(f".text._ZN21staking_validator_rmp{len(name)}{name}17h"):
                    require(name not in compiled, "duplicate writer")
                    compiled[name] = shared["extract"](obj, sec)
            if sec.name.startswith(".rela.text.") and "11collect_seq17h" in sec.name:
                table = obj.get_section_by_name(".symtab")
                symbols = [table.get_symbol(r["r_info_sym"]).name for r in sec.iter_relocations()]
                sequences[sec.name[len(".rela.text."):]] = symbols
    require(compiled.keys() == PLAN.keys(), "missing writer")
    # The public validator entry now tail-calls its shared serde implementation.
    thunk, refs = compiled["validator"]
    ref, = refs
    require(thunk == b"\xe9" + bytes(4) and ref["offset"] == 1 and ref["kind"] == 4,
            "validator forwarding call")
    writer = ref["symbol"]
    compiled["validator"] = shared["extract"](*impls[writer])
    for name, (_, rows) in compiled.items():
        seq, = [r for r in rows if "11collect_seq17h" in r["symbol"]]
        callees = sequences[seq["symbol"]]
        require((writer in callees) == (name == "epoch"), "wrong validator writer")
        require(any("EpochDelegation$GT$9serialize" in sym for sym in callees)
                == (name == "state"), "swapped sequence types")
    return compiled


def target():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(sha(data) == SHA, "wrong target")
    elf = ELFFile(io.BytesIO(data))
    text = elf.get_section_by_name(".text")
    delta = text["sh_addr"] - text["sh_offset"]
    end = {f["start"]: f["end"] for f in shared["eh_frame_records"](data)[1]}

    def call(owner, site, dest):
        require(owner <= site and site+5 <= end[owner] and dest in end, "call bounds")
        require(data[site-delta] == 0xe8 and
                site+5+struct.unpack_from("<i", data, site-delta+1)[0] == dest, "call target")

    for a, b, parent, site, _, _ in PLAN.values():
        require(end[a] == b < 0x3000000, "writer extent")
        call(parent, site, a)
    call(0x2241E30, 0x2242110, 0x2297870)
    call(0x2241E30, 0x22421E8, PLAN["validator"][0])
    require(data[0x2297967-delta:0x2297974-delta] ==
            bytes.fromhex("be42000000 b920000000 4531c0"), "validator key lengths or trim")
    # The two delegation sequences write a 20-byte hex key. Only the first writes EpochDelegation.
    call(0x225E030, 0x225E310, 0x2297F40)
    call(0x225E030, 0x225E3E8, 0x2C78880)
    call(0x22367F0, 0x2236AC1, 0x2297F40)
    call(0x22367F0, 0x2236AD8, 0x22944D0)
    call(0x22944D0, 0x22945A5, CALLS["write_uint"])
    require(data[0x229802B-delta:0x2298038-delta] ==
            bytes.fromhex("be2a000000 b914000000 4531c0"), "hex lengths or trim")
    roles = {a: k for k, a in CALLS.items()}
    # The registry labels collect_str generically. Verify its date, T, time and string path.
    roles[CALLS["collect_str"]] = "serde library helper"
    slots = {addr: add for addr, typ, add in struct.iter_unpack(
        "<QQq", elf.get_section_by_name(".rela.dyn").data()) if typ == 8}
    for site, dest in [(0x227E9B9, 0x1628BC0), (0x227E9E9, 0x162A760),
                       (0x2297974, 0x2EABB50), (0x2298038, 0x2EABB50)]:
        slot = site+6+struct.unpack_from("<i", data, site-delta+2)[0]
        require(data[site-delta:site-delta+2] == b"\xff\x15" and slots[slot] == dest,
                "GOT destination")
    require(data[0x227E9D1-delta:0x227E9D9-delta] == bytes.fromhex("be54000000 ff5020")
            and slots[0x642C218] == 0x21F3630, "timestamp separator")
    call(0x227E960, 0x227EA08, CALLS["write_str"])
    roles.update({0x22367F0: "collect_seq", 0x22944D0: "serialize_element",
                  0x2C78880: "EpochDelegation"})
    evidence = {}
    for shard in ("dep-vendored-crates-01", "dep-vendored-crates-05", "fp-action-wire", "fp-staking", "fp-dex-registry"):
        path = ROOT / f"research/byte-windows/{shard}.json"
        for w in json.loads(path.read_text())["windows"]:
            a = w["start"]
            if a in roles and w["target"] == "node115":
                require(end[a] == w["end"] and roles[a] in w["label"] and
                        sha(data[a-delta:end[a]-delta]) == w["target_body_sha256"], roles[a])
                evidence[a] = w["id"]
    require(evidence.keys() == roles.keys(), "missing callee")
    require(end[0x225E030] == 0x225E5DB and end[0x2241E30] == 0x22423DB, "sequence extents")
    evidence[0x2241E30] = "key via 0x2297870, value via validator in this packet"
    evidence[0x225E030] = "key via 0x2297f40, value via " + evidence[0x2C78880]
    ro = elf.get_section_by_name(".rodata")
    return data, delta, ro["sh_addr"], ro.data(), evidence


def bind(a, captured, rows, base, ro, evidence, mapping, seq):
    for row in rows:
        off, sym = row["offset"], row["symbol"]
        dest = a+off+4+struct.unpack_from("<i", captured, off)[0]
        if row["kind"] == 2:
            i = dest - base
            value = row["literal"].encode("ascii")
            require(i >= 0 and ro[i:i+len(value)] == value, "literal mismatch")
        else:
            calls = dict(CALLS, collect_seq=seq)
            role, = [k for k in calls if k+"17h" in sym]
            require(row["kind"] == 4 and dest == calls[role], "wrong callee")
            row.update(callee=dest, witness=evidence[dest])
        require(mapping.setdefault(sym, dest) == dest and len(set(mapping.values())) == len(mapping),
                "non-bijective symbol map")
        row["destination"] = dest


def verify(compiled, negative, stock):
    data, delta, base, ro, evidence = target()
    records, mapping, blob = [], {}, bytearray()
    for name, (a, b, caller, site, seq, differences) in PLAN.items():
        captured = data[a-delta:b-delta]
        body, rows = compiled[name]
        stats = compare(body, captured, rows)
        require(stats["relocation_qualified"], "non-relocation difference")
        bind(a, captured, rows, base, ro, evidence, mapping, seq)
        require(not compare(bytes([body[0]^1])+body[1:], captured, rows)["relocation_qualified"],
                "changed opcode accepted")
        for r in rows:
            bad = bytearray(captured)
            bad[r["offset"]] ^= 1
            try:
                bind(a, bad, [r.copy()], base, ro, evidence, {}, seq)
            except ValueError:
                continue
            raise ValueError("changed destination accepted")
        other, rels = negative[name]
        require(other == body, "renamed code changed")
        try:
            bind(a, captured, rels, base, ro, evidence, {}, seq)
        except ValueError as exc:
            require(str(exc) == "literal mismatch", str(exc))
        else:
            raise ValueError("renamed literal accepted")
        original, original_rows = stock[name]
        baseline = compare(original, captured, original_rows)
        require(baseline["non_relocation_difference_offsets"] == differences, "stock control")
        records.append(dict(name=name, start=a, end=b, caller=caller, call_site=site,
                            source_offset=len(blob), source_body_sha256=sha(body),
                            target_body_sha256=sha(captured), relocations=rows,
                            stock_sha256=sha(original), stock=baseline, **stats))
        blob.extend(body)
        print(f"{name} {a:#x}..{b:#x} raw {stats['raw_equal_bytes']}/{len(body)}, "
              f"{stats['non_relocation_bytes']} non-relocation bytes equal, "
              f"{len(rows)} bindings, stock differs at {differences}, "
              "opcode, each destination and renamed key rejected")
    return dict(target_sha256=SHA, rustc="1.95.0", flags=FLAGS, records=records), blob


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    print(HERE.name, SHA, flush=True)
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as d:
        out = Path(d)
        source = out / "crate"
        prepare(source)
        compiled = build(source, out / "a")
        if args.rebuild:
            require(compiled == build(source, out / "b"), "different clean builds")
            print("Two clean builds agree including relocation symbols and literals")
        records, blob = verify(compiled, build(source, out / "a", True), build(HERE, out / "a"))
    for name, payload in [("records.json", (json.dumps(records, indent=2, sort_keys=True)+"\n").encode()),
                          ("bodies.bin", blob)]:
        path = HERE / name
        if args.write:
            path.write_bytes(payload)
        require(path.read_bytes() == payload, name + " drift")


if __name__ == "__main__":
    main()
