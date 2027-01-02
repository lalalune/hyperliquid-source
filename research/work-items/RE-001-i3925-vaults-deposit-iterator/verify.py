#!/usr/bin/env python3
"""RE-001 #3925. Rebuild both iterator projections and the held-out B-tree helper."""
import argparse
import io
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("Run without -O")

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = str(HERE.relative_to(ROOT))
sys.path.insert(0, str(ROOT / "tools"))
import vaults_registry_i3925 as registry
from byte_progress import compare

V = runpy.run_path(str(HERE.parent / "RE-001-i3925-vaults-vault-rmp-serialize/verify.py"))
read = V["va_bytes"]
sha = V["sha"]
SPOT, DROP, NEXT = 0x3C6D040, 0x44E46E0, 0x3905690
SD, UNWRAP = 0x64DF4A0, 0x64DF830
LOC = (0x646EBC0, 0x646EC38)
# Fixed sizes and bindings, ordered by compiler relocation offset.
PLAN = {
    SPOT: ("deposit_iter4spot", 180, []),
    DROP: ("drop_in_place$LT$deposit_iter..Amounts$GT$", 90, [SD, NEXT]),
    NEXT: ("10dying_next", 938, [SD] * 4 + [LOC[0], UNWRAP, LOC[1], UNWRAP]),
}
CALLS = {
    0x44AD030: (2468, {0x44AD759: SPOT}),
    0x44AD9E0: (2367, {0x44ADF28: NEXT, 0x44AE116: NEXT, 0x44AE30A: DROP}),
    DROP: (90, {0x44E4726: NEXT}),
}


def location(obj, name):
    """Follow the object Location.file relocation into the actual source path."""
    elf = ELFFile(io.BytesIO(obj))
    data = elf.get_section_by_name(name).data()
    if not (len(data) == 24 and data[:8] == bytes(8)):
        raise AssertionError()
    rel = elf.get_section_by_name(".rela" + name)
    r, = rel.iter_relocations()
    if not (r["r_offset"] == 0 and r["r_info_type"] == 1):
        raise AssertionError()
    sym = elf.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"])
    strings = elf.get_section(sym["st_shndx"])
    if not (strings.name.startswith(".rodata")):
        raise AssertionError()
    offset = sym["st_value"] + r["r_addend"]
    n, line, column = struct.unpack_from("<QII", data, 8)
    path = strings.data()[offset:offset+n]
    if not (len(path) == n and path.endswith(b"/btree/navigate.rs")):
        raise AssertionError()
    return [path.decode(), line, column]


def extract(target):
    result = {}
    for path in target.glob("x86_64-unknown-linux-gnu/release/deps/deposit_iter-*.deposit_iter.*.rcgu.o"):
        obj = path.read_bytes()
        for symbol, body, rels in V["object_relocated_functions"](obj):
            for start, (needle, size, bindings) in PLAN.items():
                if needle not in symbol:
                    continue
                if not (start not in result and len(body) == size and len(rels) == len(bindings)):
                    raise AssertionError()
                for r, dest in zip(rels, bindings):
                    off = r["offset"]
                    if not (body[off:off+4] == bytes(4) and r["addend"] == -4):
                        raise AssertionError()
                    if dest in LOC:
                        if not (r["kind"] == 2):
                            raise AssertionError()
                        r["location"] = location(obj, r["symbol"])
                    elif dest == NEXT:
                        if not (r["kind"] == 4):
                            raise AssertionError()
                    else:
                        if not (r["kind"] == 9):
                            raise AssertionError()
                        if dest == SD:
                            if not (r["symbol"] == "_rjem_sdallocx"):
                                raise AssertionError()
                        else:
                            if not (dest == UNWRAP and r["symbol"].endswith("6option13unwrap_failed")):
                                raise AssertionError()
                result[start] = symbol, body, rels
    if not (result.keys() == PLAN.keys()):
        raise AssertionError()
    if not (result[DROP][2][1]["symbol"] == result[NEXT][0]):
        raise AssertionError()
    return result


def build():
    with tempfile.TemporaryDirectory() as tmp:
        env = dict(os.environ, CARGO_HOME=tmp + "/cargo", CARGO_TARGET_DIR=tmp,
                   RUSTFLAGS="-C save-temps")
        cmd = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
               "--target", "x86_64-unknown-linux-gnu", "--manifest-path", "harness/Cargo.toml"]
        print("fresh target and Cargo home:", *cmd, flush=True)
        run = subprocess.run(cmd, cwd=HERE, env=env, capture_output=True, text=True)
        if run.returncode:
            print(run.stderr, file=sys.stderr)
            run.check_returncode()
        return extract(Path(tmp))


def target_checks(data, built):
    fdes = {}
    for row in V["fde_extents"](data)[1]:
        a = row["start"]
        if a in PLAN or a in CALLS:
            if not (a not in fdes and row["section"] == ".text"):
                raise AssertionError()
            fdes[a] = row["end"] - a
    for start, (_, size, _) in PLAN.items():
        if not (fdes[start] == size):
            raise AssertionError()
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for start, (size, calls) in CALLS.items():
        if not (fdes[start] == size):
            raise AssertionError()
        insns = list(decoder.disasm_lite(read(data, start, size), start))
        if not (insns[-1][0] + insns[-1][1] == start + size):
            raise AssertionError()
        edges = {pc: int(arg, 16) for pc, n, op, arg in insns
                 if op == "call" and n == 5 and int(arg, 16) in PLAN}
        if not (edges == calls):
            raise AssertionError()
        print(hex(start), "pinned calls", [(hex(k), hex(v)) for k, v in edges.items()])

    elf = ELFFile(io.BytesIO(data))
    got = elf.get_section_by_name(".got")
    for slot in (SD, UNWRAP):
        off = slot - got["sh_addr"]
        if not (off % 8 == 0 and 0 <= off <= got["sh_size"] - 8):
            raise AssertionError()
    dyn = elf.get_section_by_name(".rela.dyn").data()
    pointers = {}
    for slot, info, addend in struct.iter_unpack("<QQq", dyn):
        if slot in (SD, UNWRAP, *LOC):
            if not (info == 8 and slot not in pointers):
                raise AssertionError()
            pointers[slot] = addend
    if not (pointers == {SD: 0x635DE30, UNWRAP: 0x1680C10, LOC[0]: 0x43A956, LOC[1]: 0x43A956}):
        raise AssertionError()
    for r, slot in zip(built[NEXT][2], PLAN[NEXT][2]):
        if slot in LOC:
            n, line, col = struct.unpack("<QII", read(data, slot + 8, 16))
            if not (r["location"] == [read(data, pointers[slot], n).decode(), line, col]):
                raise AssertionError()
    print("R_X86_64_RELATIVE", {hex(k): hex(v) for k, v in pointers.items()})


def destinations(start, target, rels):
    return [start + r["offset"] + 4 + struct.unpack_from("<i", target, r["offset"])[0]
            for r in rels]


def packet(data, built):
    target_checks(data, built)
    records, blob = [], b""
    for start, (_, size, expected) in PLAN.items():
        symbol, body, rels = built[start]
        target = read(data, start, size)
        comparison = compare(body, target, rels)
        if not (comparison["relocation_qualified"]):
            raise AssertionError()
        if not (destinations(start, target, rels) == expected):
            raise AssertionError()
        # Perturb every byte. Even changes hidden by legitimate RELA masks must fail.
        rejected = 0
        for i in range(size):
            corrupt = bytearray(target)
            corrupt[i] ^= 1
            if (not compare(body, corrupt, rels)["relocation_qualified"]
                    or destinations(start, corrupt, rels) != expected):
                rejected += 1
        if not (rejected == size):
            raise AssertionError()
        print(hex(start), size, "bytes, raw equal", comparison["raw_equal_bytes"],
              "destinations", list(map(hex, expected)), "mutations rejected", rejected)
        records.append(dict(start=start, end=start+size, symbol=symbol, source_offset=len(blob),
                            source_body_sha256=sha(body), target_body_sha256=sha(target),
                            relocations=rels, destinations=list(map(hex, expected)),
                            comparison=comparison, rejected_mutations=rejected,
                            held_out=start == NEXT))
        blob += body
    return blob, dict(packet=REL, target_sha256=sha(data), records=records)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    data = V["load_target"]()
    print(REL, sha(data), "capstone", capstone.__version__)
    built = build()
    if not (built == build()):
        raise AssertionError("clean builds differ")
    blob, doc = packet(data, built)
    for name, payload in [("records.json", (json.dumps(doc, indent=2)+"\n").encode()),
                          ("bodies.bin", blob)]:
        path = HERE / name
        if args.write:
            path.write_bytes(payload)
        if not (path.read_bytes() == payload):
            raise AssertionError(name)
    print("Two clean builds agree with packet")
    if not args.write:
        windows = registry.load()["windows"]
        for rec in doc["records"][:2]:
            w, = [w for w in windows if w["target"] == "node115"
                  and w["start"] < rec["end"] and rec["start"] < w["end"]]
            if not ((w["start"], w["end"]) == (rec["start"], rec["end"])):
                raise AssertionError()
            if not (w["source"]["body_sha256"] == rec["source_body_sha256"]):
                raise AssertionError()
            if not (w["component"] == "foundation"):
                raise AssertionError()
            if not (w.get("dependency") == ("rust-core" if rec["start"] == DROP else None)):
                raise AssertionError()
        print("Registry has one exact window per new extent")


if __name__ == "__main__":
    main()
