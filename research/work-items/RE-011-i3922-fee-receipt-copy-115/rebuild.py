"""RE-011 #3922. Pinned fee-history receipt and nested log comparisons. MIT."""
import argparse
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
STORE = HERE.parent / "RE-011-i3922-request-store-115"
sys.path.insert(0, str(STORE))
from rebuild import (PROBE, SHA, dependencies, digest, dynamic, encode, extract, frame_decode,
                     loads_evidence, raw, reject, require, unwind, verify_body)

DOC, BLOB = HERE / "records.json", HERE / "bodies.bin"
SOURCE = HERE / "collect.rs"
OUTER, LOGS = 0x234ae90, 0x23217f0
DROP_ROWS, DROP_LOGS, DROP_LOG = 0x2315060, 0x2310540, 0x2309a30
ROLES = {OUTER: "13receipt_clone", LOGS: "Clone$GT$5clone",
         DROP_ROWS: "drop_in_place$LT$alloc..vec..Vec$LT$collect..Output$GT$",
         DROP_LOGS: "drop_in_place$LT$alloc..vec..Vec$LT$collect..Log$GT$",
         DROP_LOG: "drop_in_place$LT$collect..Log$GT$"}
PROFILE = {OUTER: 3, LOGS: 1, DROP_ROWS: 3, DROP_LOGS: 3, DROP_LOG: 3}
GOT = {"_rjem_malloc": (0x64df480, 0x6355830), "_rjem_mallocx": (0x64df590, 0x63577f0),
       "_rjem_sdallocx": (0x64df4a0, 0x635de30), "handle_error": (0x64df498, 0x141e264),
       "panic_in_cleanup": (0x64df4c0, 0x1680cab), "memcpy": (0x64df508, "memcpy")}
SITE = 0x2a20d44
POLL = 0x2a1fd20


def roots(t):
    dynamic(t, ".rela.dyn", 0x64df508, 6, "memcpy")
    dynamic(t, ".rela.plt", 0x64ee178, 7, "_Unwind_Resume")
    require(raw(t, ".plt", 0x63f0a50, 6) == b"\xff\x25" + struct.pack("<i", 0x64ee178 - 0x63f0a56),
            "unwind PLT")
    for slot, va in GOT.values():
        if isinstance(va, int):
            require(int(t.slots[slot], 16) == va, "allocator or panic GOT")
    require(int(t.slots[0x6445590 + 24], 16) == POLL and POLL < SITE < t.fdes[POLL]["end"] - 5,
            "fee poll vtable")
    setup = raw(t, ".text", 0x2a20d0f, SITE-0x2a20d0f)
    require(setup.hex() == "48b80000000000000080493985a80000000f84ecfdffff498bb780030000498b8788030000"
            "488d0480488d14c6488dbc24a8010000", "percentile gate and 40-byte range")
    call = raw(t, ".text", SITE, 5)
    require(call == b"\xe8" + struct.pack("<i", OUTER - SITE - 5), "receipt call")
    return dict(poll=t.fdes[POLL], site=SITE, destination=OUTER, setup=setup.hex(), call=call.hex())


def symbol_role(name):
    return next((a for a, role in ROLES.items() if role in name), None)


def build(deps, units, tests=False):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        path = Path(tmp)
        (path / "collect.rs").write_bytes(SOURCE.read_bytes())
        flags = ["rustc", "+1.95.0", "--edition=2021", "-O", "-Coverflow-checks=yes",
                 f"-Ccodegen-units={units}", "-L", f"dependency={deps}"]
        for dep in ("tikv_jemallocator", "bytes"):
            lib, = sorted(deps.glob(f"lib{dep}-*.rlib"))
            flags += ["--extern", f"{dep}={lib}"]
        if tests:
            subprocess.run([*flags, "--test", "collect.rs", "-o", "tests"], cwd=path, check=True)
            subprocess.run(["./tests", "--test-threads=1"], cwd=path, check=True)
        subprocess.run([*flags, "-Csave-temps", "-Clinker=true", "-Clto=thin", "collect.rs"],
                       cwd=path, check=True)
        found = {}
        for obj in sorted(path.glob("collect.collect*.rcgu.o")):
            for key, body in extract(obj.read_bytes(), symbol_role).items():
                require(key not in found, "multiple emitted bodies")
                found[key] = body
        require(set(found) == set(ROLES), "function set")
        return found


def fields_for(code, refs, names):
    result = []
    for ref in refs:
        sym = ref["symbol"]
        off = ref["offset"]
        require(ref["addend"] == -4 and code[off:off+4] == bytes(4), "field contents")
        role = symbol_role(sym)
        if role is not None:
            # LLVM's local promotion suffix varies with the number of CGUs.
            require(sym.split(".llvm.")[0] == names[role].split(".llvm.")[0], "callee symbol")
            va, dest, kind = role, role, 4
        elif sym == "_Unwind_Resume":
            va, dest, kind = 0x63f0a50, sym, 4
        else:
            (va, dest), = [v for k, v in GOT.items()
                           if (k == sym if k.startswith("_rjem_") else k in sym)]
            kind = 9
        require(ref["kind"] == kind, "relocation kind")
        result.append(dict(ref, reference=va, destination=dest))
    return result


def proof(t, functions, alternates):
    rows, blob = [], bytearray()
    names = {addr: val[0] for addr, val in functions.items()}
    for addr, role in ROLES.items():
        name, code, refs, frame = functions[addr]
        require(role in name, "function role")
        fields = fields_for(code, refs, names)
        row = verify_body(t, addr, code, fields, frame)
        if addr == OUTER:
            require(row["matches"] == [OUTER] and len(fields) == 8, "unique receipt clone")
        rows.append(dict(row, symbol=name, units=PROFILE[addr], source_offset=len(blob)))
        blob.extend(code)
    for addr in (OUTER, LOGS):
        alt = alternates[hex(addr)]
        other = bytes.fromhex(alt["code"])
        target = t.body(addr, t.fdes[addr]["end"]-addr)
        require(alt["units"] != PROFILE[addr] and alt["size"] == len(other), "other build")
        reject(other, target, alt["fields"])
    inputs = {p.name: digest(p.read_bytes()) for p in
              (SOURCE, STORE / "rebuild.py", PROBE / "lib.rs", PROBE / "Cargo.toml", PROBE / "Cargo.lock")}
    doc = dict(packet=HERE.name, component="evm-rpc", dependency="rust-alloc", issue=3922,
               compiler="rustc 1.95.0 (59807616e 2026-04-14)", target_sha256=SHA,
               new_starts=[OUTER], inputs=inputs, caller=roots(t), records=rows, alternates=alternates)
    return encode(doc), bytes(blob)


def reproduce(t, deps, tests=False):
    runs = {n: build(deps, n, tests and n == 3) for n in (1, 3)}
    alternates = {}
    for addr, other in ((OUTER, 1), (LOGS, 3)):
        name, code, refs, _ = runs[other][addr]
        alternates[hex(addr)] = dict(units=other, code=code.hex(), size=len(code), fields=refs, symbol=name)
    return proof(t, {a: runs[n][a] for a, n in PROFILE.items()}, alternates)


def replay(t):
    doc, data = loads_evidence(DOC.read_bytes()), BLOB.read_bytes()
    functions = {}
    for row in doc["records"]:
        start, at = row["start"], row["source_offset"]
        refs = [{k: v for k, v in f.items() if k not in ("reference", "destination")}
                for f in row["relocations"]]
        functions[start] = (row["symbol"], data[at:at+row["end"]-start], refs,
                            frame_decode(row["source_frame"]))
    require(proof(t, functions, doc["alternates"]) == (DOC.read_bytes(), data), "packet drift")
    return doc


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    t = unwind.load_target()
    require(digest(t.data) == SHA, "target digest")
    print(HERE.name, "Linux x86-64 node #115", SHA, flush=True)
    if args.rebuild or args.write:
        version = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
        print(version, flush=True)
        require(version == "rustc 1.95.0 (59807616e 2026-04-14)", "rustc pin")
        (ROOT / "work").mkdir(exist_ok=True)
        deps = dependencies(ROOT / "work/i3922-fee-receipts-115")
        doc, data = reproduce(t, deps, tests=True)
        require((doc, data) == reproduce(t, deps), "second run")
        print("two fresh compilations per profile agree", digest(data))
        if args.write:
            DOC.write_bytes(doc)
            BLOB.write_bytes(data)
        require((doc, data) == (DOC.read_bytes(), BLOB.read_bytes()), "rebuild drift")
    doc = replay(t)
    for row in doc["records"]:
        stats = row["comparison"]
        print("new" if row["start"] == OUTER else "prior", hex(row["start"]), hex(row["end"]),
              row["units"], "CGU", stats["bytes"], "bytes", stats["raw_equal_bytes"], "raw equal",
              stats["equal_non_relocation_bytes"], "equal outside", len(row["relocations"]),
              "fields", row["unwind"], "unwind,", len(row["matches"]), "of", row["equal_length"])
    print("rejected short extent, opcode, each omitted field and each shifted reference")
    print("alternate body lengths rejected", {a: v["size"] for a, v in doc["alternates"].items()})


if __name__ == "__main__":
    main()
