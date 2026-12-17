#!/usr/bin/env python3
"""Compare unlinked Rust sections with five low-VA node 115 FDEs."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# start, end, caller FDE, call
PLAN = {"link": (0x25D96A0, 0x25D980B, 0x22120D0, 0x2212442),
        "signer": (0x2C7B0B0, 0x2C7B1DF, 0x221ED40, 0x221F0C2),
        "profile_signer": (0x282FC30, 0x282FC9B, 0x2770170, 0x2770374),
        "profile": (0x2770170, 0x27703E6, 0x2266970, 0x2266CF2),
        "delegation": (0x2C78880, 0x2C789D9, 0x225E030, 0x225E3E8)}
CALLS = {"serialize_bool": 0x226A240, "Ipv4Addr": 0x25BD680,
         "profile_signer": PLAN["profile_signer"][0], "serialize_struct_variant": 0x2278880, "serialize_newtype_struct": 0x2277B70,
         "write_map_len": 0x25E7670, "write_array_len": 0x25E7940,
         "write_str": 0x25E8750, "write_uint": 0x25E9C70, "to_hex_raw": 0x2EABB50}
SLOT = 0x64E4D08
FLAGS = ["-Crelocation-model=pie", "-Cllvm-args=-import-instr-limit=45"]


def require(ok, why):
    if not ok:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def extract(obj, section):
    table = obj.get_section_by_name(".symtab")
    body = section.data()
    rows = []
    for r in obj.get_section_by_name(".rela" + section.name).iter_relocations():
        off, kind = r["r_offset"], r["r_info_type"]
        sym = table.get_symbol(r["r_info_sym"])
        require(kind in (2, 4, 9) and r["r_addend"] == -4 and body[off:off+4] == bytes(4),
                "unexpected relocation")
        row = dict(offset=off, width=4, kind=kind, addend=-4)
        if kind == 2:
            pool = obj.get_section(sym["st_shndx"])
            require(pool.name.startswith(".rodata") and body[off-2] == 0x8d, "literal LEA")
            start = sym["st_value"]
            size = sym["st_size"] or pool.data_size
            value = pool.data()[start:start+size]
            require(len(value) == size > 0, "truncated literal")
            row.update(symbol=sym.name or pool.name, literal=value.decode("ascii"))
        else:
            require(body[off-1] in (0xe8, 0xe9) if kind == 4 else body[off-2:off] == b"\xff\x15",
                    "unexpected call instruction")
            row["symbol"] = sym.name or obj.get_section(sym["st_shndx"]).name
        rows.append(row)
    return body, rows


def build(out, control=False):
    cmd = ["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked"]
    if control:
        cmd.append("--features=counterexample")
    subprocess.run(cmd + ["--"] + FLAGS, cwd=HERE, check=True,
                   env={**os.environ, "CARGO_TARGET_DIR": str(out)})
    lib = out / "release/libstaking_rmp_low.rlib"
    result = {}
    for member in subprocess.check_output(["ar", "t", lib], text=True).splitlines():
        if not member.endswith(".o"):
            continue
        obj = ELFFile(io.BytesIO(subprocess.check_output(["ar", "p", lib, member])))
        for sec in obj.iter_sections():
            for name in PLAN:
                if sec.name.startswith(f".text._ZN15staking_rmp_low{len(name)}{name}17h"):
                    require(name not in result, "duplicate section")
                    result[name] = extract(obj, sec)
    require(result.keys() == PLAN.keys(), "missing section")
    return result


def target():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(sha(data) == SHA, "node 115 digest")
    elf = ELFFile(io.BytesIO(data))
    text = elf.get_section_by_name(".text")
    delta = text["sh_addr"] - text["sh_offset"]
    end = {f["start"]: f["end"] for f in eh_frame_records(data)[1]}
    for a, b, parent, site in PLAN.values():
        require(end[a] == b and parent <= site < site+5 <= end[parent] and b < 0x3000000,
                "FDE extent")
        require(data[site-delta] == 0xe8 and
                site+5+struct.unpack_from("<i", data, site-delta+1)[0] == a, "caller")
    rela = elf.get_section_by_name(".rela.dyn").data()
    slots = [(typ, add) for addr, typ, add in struct.iter_unpack("<QQq", rela) if addr == SLOT]
    require(slots == [(8, CALLS["to_hex_raw"])], "hex GOT")
    witnesses = {}
    for shard in ("dep-vendored-crates-01", "dep-vendored-crates-05", "fp-action-wire"):
        path = ROOT / f"research/byte-windows/{shard}.json"
        for w in json.loads(path.read_text())["windows"]:
            a = w["start"]
            if a in CALLS.values() and w["target"] == "node115":
                require(end[a] == w["end"] and
                        sha(data[a-delta:end[a]-delta]) == w["target_body_sha256"], "callee")
                witnesses[a] = w
    # The registry abbreviates the IPv4 symbol. Check the original full name.
    census = ROOT / "research/work-items/RE-002-node115-thinlto-wave3-census/census.json"
    ip, = [r for r in json.loads(census.read_text())["records"] if r["start"] == CALLS["Ipv4Addr"]]
    require(ip["target_body_sha256"] == witnesses[ip["start"]]["target_body_sha256"],
            "wrong IPv4 witness")
    witnesses[ip["start"]]["label"] = ip["symbol"]
    witnesses[CALLS["profile_signer"]] = dict(id="profile_signer in this packet", label="profile_signer")
    for role, a in CALLS.items():
        require(role in witnesses[a]["label"], role)
    ro = elf.get_section_by_name(".rodata")
    return data, delta, ro["sh_addr"], ro.data(), witnesses


def bind(a, captured, rows, ro_addr, ro, witnesses, mapping):
    for row in rows:
        off, sym = row["offset"], row["symbol"]
        dest = a+off+4+struct.unpack_from("<i", captured, off)[0]
        if row["kind"] == 2:
            i = dest - ro_addr
            value = row["literal"].encode("ascii")
            require(i >= 0 and ro[i:i+len(value)] == value, "literal mismatch")
        else:
            if row["kind"] == 9:
                require("staking_hex6encode17h" in sym and dest == SLOT, "formatter slot")
                role = "to_hex_raw"
            else:
                roles = [k for k in CALLS if k+"17h" in sym]
                if "ip_addr..Ipv4Addr$GT$9serialize17h" in sym:
                    roles.append("Ipv4Addr")
                require(len(roles) == 1 and dest == CALLS[roles[0]], "wrong callee")
                role = roles[0]
            row.update(callee=CALLS[role], witness=witnesses[CALLS[role]]["id"])
        require(mapping.setdefault(sym, dest) == dest and len(set(mapping.values())) == len(mapping),
                "non-bijective symbol map")
        row["destination"] = dest


def verify(compiled, negative):
    data, delta, base, ro, witnesses = target()
    records, mapping, blob = [], {}, bytearray()
    for name, (a, b, caller, site) in PLAN.items():
        captured = data[a-delta:b-delta]
        body, rows = compiled[name]
        stats = compare(body, captured, rows)
        require(stats["relocation_qualified"], "non-relocation difference")
        bind(a, captured, rows, base, ro, witnesses, mapping)
        require(not compare(bytes([body[0]^1])+body[1:], captured, rows)["relocation_qualified"],
                "changed opcode accepted")
        for r in rows:
            bad = bytearray(captured)
            bad[r["offset"]] ^= 1
            try:
                bind(a, bad, [r.copy()], base, ro, witnesses, {})
            except ValueError:
                continue
            raise ValueError("changed destination accepted")
        other, rels = negative[name]
        if name != "signer":
            require(other == body, "expected same code for renamed literal")
            try:
                bind(a, captured, rels, base, ro, witnesses, {})
            except ValueError as exc:
                require(str(exc) == "literal mismatch", str(exc))
            else:
                raise ValueError("renamed literal accepted")
        else:
            require(len(other) == 306 and len(body) == 303, "plain round control")
        records.append(dict(name=name, start=a, end=b, caller=caller, call_site=site,
                            source_offset=len(blob), source_body_sha256=sha(body),
                            target_body_sha256=sha(captured), relocations=rows,
                            negative_bytes=len(other), **stats))
        blob.extend(body)
        print(f"{name} {a:#x}..{b:#x} raw {stats['raw_equal_bytes']}/{len(body)}, "
              f"{stats['non_relocation_bytes']} non-relocation bytes equal, "
              f"{len(rows)} bindings, opcode and all destination mutations rejected")
    print("Rejected same-code requested, Signer, node_IP and C literals and 306-byte u64 variant")
    return dict(target_sha256=SHA, rustc="1.95.0", flags=FLAGS, records=records), blob


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true", help="repeat in a second clean target")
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
    for name, payload in [("records.json", (json.dumps(records, indent=2)+"\n").encode()),
                          ("bodies.bin", blob)]:
        path = HERE / name
        if args.write:
            path.write_bytes(payload)
        require(path.read_bytes() == payload, name + " drift")


if __name__ == "__main__":
    main()
