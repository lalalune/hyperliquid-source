#!/usr/bin/env python3
"""Compare node 115 staking user state and delegation writers with unlinked Rust sections."""
import argparse
import io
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
shared = runpy.run_path(str(ROOT / "research/work-items/RE-008-i3928-staking-rmp-low/verify.py"))
SHA, FLAGS = shared["SHA"], shared["FLAGS"]
require, sha, compare = shared["require"], shared["sha"], shared["compare"]
# Leaf extent, caller FDE and call instruction, outer FDE and call instruction.
PLAN = {
    "delegation": (0x2C791D0, 0x2C7931C, 0x224EE80, 0x224F238, 0x220DA70, 0x220E1CB),
    "user": (0x2C7A9D0, 0x2C7AB2A, 0x223AE10, 0x223B192, 0x2CE8BB0, 0x2CE8CC9),
}
CALLS = {k: shared["CALLS"][k] for k in (
    "write_map_len", "write_array_len", "write_str", "write_uint")}
CALLS["serialize_newtype_struct"] = 0x226F130


def build(out, control=False):
    cmd = ["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked"]
    if control:
        cmd.append("--features=counterexample")
    subprocess.run(cmd + ["--"] + FLAGS, cwd=HERE, check=True,
                   env={**os.environ, "CARGO_TARGET_DIR": str(out)})
    lib = out / "release/libstaking_times.rlib"
    compiled = {}
    for member in subprocess.check_output(["ar", "t", lib], text=True).splitlines():
        if not member.endswith(".o"):
            continue
        obj = ELFFile(io.BytesIO(subprocess.check_output(["ar", "p", lib, member])))
        for sec in obj.iter_sections():
            for name in PLAN:
                if sec.name.startswith(f".text._ZN13staking_times{len(name)}{name}17h"):
                    require(name not in compiled, "duplicate section")
                    compiled[name] = shared["extract"](obj, sec)
    require(compiled.keys() == PLAN.keys(), "missing section")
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

    for a, b, parent, site, owner, outer in PLAN.values():
        require(end[a] == b < 0x3000000, "writer extent")
        call(parent, site, a)
        call(owner, outer, parent)
    call(0x2CE7870, 0x2CE79FD, 0x220DA70)
    call(0x2CEA160, 0x2CEA377, 0x2CE7870)
    call(0x2CEA160, 0x2CEA50A, 0x2CE8BB0)
    # The four-byte Time name bypasses the ten-byte extension specialization.
    call(0x226F130, 0x226F171, 0x227E960)
    call(0x227E960, 0x227EA08, CALLS["write_str"])
    slots = {addr: add for addr, typ, add in struct.iter_unpack(
        "<QQq", elf.get_section_by_name(".rela.dyn").data()) if typ == 8}
    for site, dest in [(0x227E9B9, 0x1628BC0), (0x227E9E9, 0x162A760)]:
        slot = site+6+struct.unpack_from("<i", data, site-delta+2)[0]
        require(data[site-delta:site-delta+2] == b"\xff\x15" and slots[slot] == dest,
                "date/time formatter")
    require(data[0x227E9D1-delta:0x227E9D9-delta] == bytes.fromhex("be54000000 ff5020")
            and slots[0x642C218] == 0x21F3630, "timestamp separator")
    roles = {a: k for k, a in CALLS.items()}
    roles[0x227E960] = "collect_str"
    generic = ROOT / "research/work-items/RE-007-node115-dex-registry-identity-batch-5/records.json"
    records = json.loads(generic.read_text())
    require(records["target_sha256"] == SHA, "helper target")
    helpers = {r["start"]: r for r in records["records"]}
    evidence = {}
    for shard in ("dep-vendored-crates-01", "dep-vendored-crates-05", "fp-dex-registry"):
        path = ROOT / f"research/byte-windows/{shard}.json"
        for w in json.loads(path.read_text())["windows"]:
            a = w["start"]
            if a in roles and w["target"] == "node115":
                label = w["label"]
                if a in (0x226F130, 0x227E960):
                    require(helpers[a]["target_body_sha256"] == w["target_body_sha256"],
                            "helper digest")
                    label = helpers[a]["symbol"]
                require(end[a] == w["end"] and roles[a] in label and
                        sha(data[a-delta:end[a]-delta]) == w["target_body_sha256"], roles[a])
                evidence[a] = w["id"]
    require(evidence.keys() == roles.keys(), "missing callee")
    ro = elf.get_section_by_name(".rodata")
    return data, delta, ro["sh_addr"], ro.data(), evidence


def bind(a, captured, rows, base, ro, evidence, mapping):
    for row in rows:
        off, sym = row["offset"], row["symbol"]
        dest = a+off+4+struct.unpack_from("<i", captured, off)[0]
        if row["kind"] == 2:
            i = dest - base
            value = row["literal"].encode("ascii")
            require(i >= 0 and ro[i:i+len(value)] == value, "literal mismatch")
        else:
            role, = [k for k in CALLS if k+"17h" in sym]
            require(row["kind"] == 4 and dest == CALLS[role], "wrong callee")
            row.update(callee=dest, witness=evidence[dest])
        require(mapping.setdefault(sym, dest) == dest and len(set(mapping.values())) == len(mapping),
                "non-bijective symbol map")
        row["destination"] = dest


def verify(compiled, negative):
    data, delta, base, ro, evidence = target()
    records, mapping, blob = [], {}, bytearray()
    for name, (a, b, caller, site, owner, outer) in PLAN.items():
        captured = data[a-delta:b-delta]
        body, rows = compiled[name]
        stats = compare(body, captured, rows)
        require(stats["relocation_qualified"], "non-relocation difference")
        bind(a, captured, rows, base, ro, evidence, mapping)
        require(not compare(bytes([body[0]^1])+body[1:], captured, rows)["relocation_qualified"],
                "changed opcode accepted")
        for r in rows:
            bad = bytearray(captured)
            bad[r["offset"]] ^= 1
            try:
                bind(a, bad, [r.copy()], base, ro, evidence, {})
            except ValueError:
                continue
            raise ValueError("changed destination accepted")
        other, rels = negative[name]
        control = "renamed key"
        require(other == body, "renamed code changed")
        try:
            bind(a, captured, rels, base, ro, evidence, {})
        except ValueError as exc:
            require(str(exc) == "literal mismatch", str(exc))
        else:
            raise ValueError("renamed literal accepted")
        records.append(dict(name=name, start=a, end=b, caller=caller, call_site=site,
                            source_offset=len(blob), source_body_sha256=sha(body),
                            target_body_sha256=sha(captured), relocations=rows,
                            owner=owner, outer_site=outer, negative=control, **stats))
        blob.extend(body)
        print(f"{name} {a:#x}..{b:#x} raw {stats['raw_equal_bytes']}/{len(body)}, "
              f"{stats['non_relocation_bytes']} non-relocation bytes equal, "
              f"{len(rows)} bindings, "
              f"opcode, each destination and {control} rejected")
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
        compiled = build(out / "a")
        if args.rebuild:
            require(compiled == build(out / "b"), "different clean builds")
            print("Two clean builds agree including relocation symbols and literals")
        records, blob = verify(compiled, build(out / "a", True))
    for name, payload in [("records.json", (json.dumps(records, indent=2, sort_keys=True)+"\n").encode()),
                          ("bodies.bin", blob)]:
        path = HERE / name
        if args.write:
            path.write_bytes(payload)
        require(path.read_bytes() == payload, name + " drift")


if __name__ == "__main__":
    main()
