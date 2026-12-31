#!/usr/bin/env python3
"""Compare node 115 staking row encoders with unlinked Rust sections."""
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
    "withdrawal": (0x27716F0, 0x277183C, 0x2240620, 0x2240D46, 0x2771E90, 0x2771FEB),
    "total": (0x2771AB0, 0x2771BC7, 0x222D060, 0x222D3E2, 0x2771E90, 0x27720F5),
    "stake": (0x276F240, 0x276F354, 0x22569B0, 0x2256D68, 0x276FDD0, 0x276FFC3),
    "vote": (0x241CFB0, 0x241D123, 0x222BF30, 0x222C2E8, 0x2D56840, 0x2D56910),
    "votes": (0x2D56840, 0x2D5691E, 0x241D7D0, 0x241D947, 0x21FBC60, 0x21FBF64),
    "quorum": (0x2459170, 0x2459201, 0x241D7D0, 0x241D996, 0x21FBC60, 0x21FBF64),
}
CALLS = {k: shared["CALLS"][k] for k in (
    "write_map_len", "write_array_len", "write_str", "write_uint", "serialize_newtype_struct")}


def build(out, control=False):
    cmd = ["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked"]
    if control:
        cmd.append("--features=counterexample")
    subprocess.run(cmd + ["--"] + FLAGS, cwd=HERE, check=True,
                   env={**os.environ, "CARGO_TARGET_DIR": str(out)})
    lib = out / "release/libstaking_rows.rlib"
    compiled, sections = {}, {}
    for member in subprocess.check_output(["ar", "t", lib], text=True).splitlines():
        if not member.endswith(".o"):
            continue
        obj = ELFFile(io.BytesIO(subprocess.check_output(["ar", "p", lib, member])))
        for sec in obj.iter_sections():
            if sec.name.startswith(".text."):
                sections[sec.name[6:]] = (obj, sec)
            for name in PLAN:
                if sec.name.startswith(f".text._ZN12staking_rows{len(name)}{name}17h"):
                    require(name not in compiled, "duplicate section")
                    compiled[name] = shared["extract"](obj, sec)
    require(compiled.keys() == PLAN.keys(), "missing section")
    # Public functions forward to the shared, monomorphized serde implementations.
    for name, kind in (("vote", "staking_rows..Vote$GT$"), ("votes", "staking_validator_rmp..L1Map$")):
        thunk, rows = compiled[name]
        ref, = rows
        require(thunk == b"\xe9" + bytes(4) and ref["offset"] == 1 and ref["kind"] == 4
                and kind in ref["symbol"] and "9serialize17h" in ref["symbol"], "forwarding edge")
        compiled[name] = shared["extract"](*sections[ref["symbol"]])
        if name == "vote":
            writer = ref["symbol"]

    def refs(symbol):
        obj, sec = sections[symbol]
        table = obj.get_section_by_name(".symtab")
        result = []
        for r in obj.get_section_by_name(".rela" + sec.name).iter_relocations():
            sym = table.get_symbol(r["r_info_sym"])
            result.append(sym.name or obj.get_section(sym["st_shndx"]).name.removeprefix(".text."))
        return result

    seq, = compiled["votes"][1]
    require("11collect_seq17h" in seq["symbol"], "unexpected map serializer")
    visit, = {sym for sym in refs(seq["symbol"]) if "12try_for_each4call" in sym}
    calls = refs(visit)
    require(writer in calls and any("staking_hex6encode17h" in c for c in calls),
            "sequence does not reach the checked Vote writer and hex formatter")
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
    require(data[0x229802B-delta:0x2298038-delta] ==
            bytes.fromhex("be2a000000 b914000000 4531c0"), "voter hex lengths or trim")
    require(data[0x2298038-delta:0x229803A-delta] == b"\xff\x15" and
            0x229803E+struct.unpack_from("<i", data, 0x229803A-delta)[0] == shared["SLOT"],
            "voter GOT")
    call(0x222BF30, 0x222C210, 0x2297F40)
    for site in (0x22410CE, 0x224116F):
        call(0x2240620, site, PLAN["withdrawal"][0])
    # Address uses the untrimmed 20-byte hex formatter on the non-extension path.
    require(data[0x2277BC0-delta:0x2277BD2-delta] ==
            bytes.fromhex("be2a000000 b914000000 4c89c2 4531c0 ff15"), "hex length or trim")
    slot = 0x2277BD6 + struct.unpack_from("<i", data, 0x2277BD2-delta)[0]
    slots = [(typ, add) for addr, typ, add in struct.iter_unpack(
        "<QQq", elf.get_section_by_name(".rela.dyn").data()) if addr == slot]
    require(slot == shared["SLOT"] and slots == [(8, shared["CALLS"]["to_hex_raw"])], "hex GOT")
    call(0x2277B70, 0x2277BDC, CALLS["write_str"])
    roles = {a: k for k, a in CALLS.items()}
    roles[shared["CALLS"]["to_hex_raw"]] = "to_hex_raw"
    evidence = {}
    for shard in ("dep-vendored-crates-01", "dep-vendored-crates-05", "fp-action-wire"):
        path = ROOT / f"research/byte-windows/{shard}.json"
        for w in json.loads(path.read_text())["windows"]:
            a = w["start"]
            if a in roles and w["target"] == "node115":
                require(end[a] == w["end"] and roles[a] in w["label"] and
                        sha(data[a-delta:end[a]-delta]) == w["target_body_sha256"], roles[a])
                evidence[a] = w["id"]
    require(evidence.keys() == roles.keys(), "missing callee")
    require(end[0x222BF30] == 0x222C4DB, "vote sequence extent")
    evidence[0x222BF30] = "collect_seq: hex key via 0x2297f40, Vote via 0x241cfb0"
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
            calls = dict(CALLS, collect_seq=0x222BF30)
            role, = [k for k in calls if k+"17h" in sym]
            require(row["kind"] == 4 and dest == calls[role], "wrong callee")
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
        if name == "votes":
            require(len(other) == 233 and len(body) == 222, "32-byte voter failed to change stride code")
            control = f"32-byte voter ({len(other)} B)"
        else:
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
