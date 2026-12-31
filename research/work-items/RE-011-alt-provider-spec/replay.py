"""Reconstruct the #115 provider update using the constructor as a held-out linker witness."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = HERE.parent / "RE-011-i3918-precompile-routing"
M = runpy.run_path(str(HERE.parent / "RE-008-alt-staking-field-placement/replay.py"))
V, check, sha = M["V"], M["check"], M["sha"]
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
REPORT = str((HERE / "linked-comparison.json").relative_to(ROOT))
CODE = str((HERE / "linked.bin").relative_to(ROOT))
CHANGE, ADDRESSES, CTOR = 0x3879900, 0x38be4a0, 0x38be800
SYMBOLS = {CHANGE: "change_spec", ADDRESSES: "evm_read_precompile_addresses_set",
           CTOR: "evm_read_precompile_provider_ctor"}


def compile_probe(deps):
    deps = deps.resolve()
    jemalloc, = deps.glob("libtikv_jemallocator-*.rlib")
    version = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
    check(version == V["RUSTC_VERSION"], "rustc")
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as build:
        out = Path(build)
        src = out / "probe.rs"
        src.write_bytes((BASE / "provider.rs").read_bytes() + (HERE / "change.rs").read_bytes())
        cmd = ["rustc", "+1.95.0", "--edition=2021", "--crate-name=evm", "-Copt-level=3",
               "-Coverflow-checks=yes", "-Ccodegen-units=16", "-L", f"dependency={deps}",
               "--extern", f"tikv_jemallocator={jemalloc}", str(src)]
        subprocess.run(cmd + ["--test", "-o", str(out / "test")], check=True)
        subprocess.run([str(out / "test")], check=True)
        subprocess.run(cmd + ["--crate-type=rlib", "--emit=obj", "--out-dir", build], check=True)
        functions = {}
        for path in out.glob("*.o"):
            obj = V["Object"](path.read_bytes())
            for sym in obj.symbols:
                if sym["type"] != 2:
                    continue
                for a, name in SYMBOLS.items():
                    if name + "17h" not in sym["name"]:
                        continue
                    idx = sym["shndx"]
                    code = obj.body(obj.sections[idx])
                    check(a not in functions and sym["value"] == 0 and sym["size"] == len(code), "STT_FUNC")
                    fields = []
                    for j in sorted(obj.relocations[idx], key=lambda j:j["offset"]):
                        s = obj.symbols[j["symbol"]]
                        symbol = s["name"] or obj.sections[s["shndx"]]["name"]
                        check(not s["value"] and symbol, "symbol base")
                        fields.append(dict(offset=j["offset"], kind=j["kind"], addend=j["addend"],
                                           symbol=symbol, width=4))
                    functions[a] = dict(code=code.hex(), fields=fields)
    check(functions.keys() == SYMBOLS.keys(), "missing function")
    return functions


def bindings(target, witness):
    body = bytes.fromhex(witness["code"])
    native = target.read(CTOR, len(body))
    check(M["compare"](body, native, witness["fields"])["relocation_qualified"], "constructor")
    references = defaultdict(set)
    for f in witness["fields"]:
        o = f["offset"]
        disp, = struct.unpack_from("<i", native, o)
        references[f["symbol"]].add(CTOR+o+disp-f["addend"])
    check(all(len(s) == 1 for s in references.values()), "conflicting constructor bindings")
    values = {name: next(iter(s)) for name, s in references.items()}
    table, = [p for sym, p in values.items() if "READ_PRECOMPILE_ENTRIES" in sym]
    spec, = [p for sym, p in values.items() if "SPEC_TO_PRECOMPILE" in sym]
    check(target.read(spec, 15) == bytes([0,0,0,0,1,1,2,3,3,3,3,4,5,6,6]), "spec mapping")
    for n, value in enumerate([0, 19, *range(1, 19), 20]):
        at = table + n*32
        check(target.read(at, 20) == (0x800+value).to_bytes(20, "big"), "address order")
        target.fde_extent(target.relative[at+24])
    # The constructor never replaces an existing allocation. Its drop-free
    # path has no sdallocx slot. Recheck two disjoint visitor witnesses.
    serde = runpy.run_path(str(HERE.parent / "RE-008-alt-serde-bytes/replay.py"))
    slots = serde["runtime"](target, serde["inputs"]())
    values["_rjem_sdallocx"] = slots[1]
    check(slots[3] == values["_Unwind_Resume"], "unwind mismatch")
    return values


def place(start, fn, values):
    body = bytearray.fromhex(fn["code"])
    for f in fn["fields"]:
        o = f["offset"]
        check(f["kind"] in (2, 4, 9) and body[o:o+4] == bytes(4), "compiler operand")
        struct.pack_into("<i", body, o, values[f["symbol"]] + f["addend"] - start - o)
    return body


def replay(write=False, deps=None):
    image = (ROOT / V["TARGET_REL"]).read_bytes()
    check(sha(image) == DIGEST, "wrong target")
    target = V["Target"](image)
    compiler = HERE / "compiler.json"
    if deps:
        fresh = compile_probe(deps)
        if write:
            check(fresh == compile_probe(deps), "two-build drift")
            compiler.write_text(json.dumps(fresh, separators=(",", ":"), sort_keys=True)+"\n")
    functions = {int(k):v for k,v in json.loads(compiler.read_bytes()).items()}
    if deps:
        check(functions == fresh, "rebuild drift")
    original = json.loads((BASE / "records.json").read_bytes())["records"]
    for r in original:
        a = r["start"]
        if a in (CTOR, ADDRESSES):
            check(target.fde_extent(a) == (a, r["end"]), "peer FDE")
            check(sha(bytes.fromhex(functions[a]["code"])) == r["source_body_sha256"], "peer code")
            check(sha(target.read(a, r["length"])) == r["target_body_sha256"], "peer image")
    values = bindings(target, functions[CTOR])
    linked, results = bytearray(), []
    registry = json.loads(M["REGISTRY"].read_bytes()) if write else V["byte_progress"].load_registry(ROOT)
    windows = registry["windows"]
    for a in (CHANGE, ADDRESSES):
        fn = functions[a]
        body = place(a, fn, values)
        end = a + len(body)
        check(target.fde_extent(a) == (a, end), "FDE")
        native = target.read(a, len(body))
        check(body == native, f"raw mismatch at {a:#x}")
        before = M["compare"](bytes.fromhex(fn["code"]), native, fn["fields"])
        for f in fn["fields"]:
            shifted = dict(values)
            shifted[f["symbol"]] += 8
            check(place(a, fn, shifted) != native, "shift")
        mutated = body.copy()
        mutated[0] ^= 1
        check(mutated != native, "opcode")
        src = dict(path=CODE, encoding="binary", offset=len(linked), body_sha256=sha(body))
        i = next((i for i,w in enumerate(windows) if w["start"] == a), len(windows))
        current = windows[i] if i < len(windows) else None
        if a == ADDRESSES:
            old = current["prior_candidate"] if current["evidence"] == REPORT else current
            check(old["source"]["body_sha256"] == sha(bytes.fromhex(fn["code"])), "prior candidate")
            new = dict(old, prior_candidate=old, source=src, evidence=REPORT, relocations=None)
        else:
            new = dict(id="node115-fp-alt-evm-change-spec-3879900",
                       label="HyperEVM provider spec change and address replacement (0x3879900)",
                       component="evm", target="node115", start=a, end=end, target_body_sha256=sha(native),
                       source=src, source_kind="first-party clean-room rebuild",
                       boundary_basis="Complete #115 FDE and rustc 1.95.0 STT_FUNC. Constructor and disjoint allocator witnesses.",
                       evidence=REPORT, relocations=None)
        if write:
            if current is None:
                windows.append(new)
            else:
                check(a == ADDRESSES or current == new, "occupied interval")
                windows[i] = new
        else:
            check(current == new, "registry drift")
        results.append(dict(id=new["id"], start=a, end=end, source=src, fields=len(fn["fields"]),
                            before_differences=before["raw_difference_offsets"]))
        linked.extend(body)
    report = dict(target_sha256=DIGEST, bindings=values, records=results)
    for path, data in [(REPORT, (json.dumps(report, indent=2, sort_keys=True)+"\n").encode()), (CODE, linked)]:
        if write:
            (ROOT / path).write_bytes(data)
            registry["evidence_sha256"][path] = sha(data)
        else:
            check((ROOT / path).read_bytes() == data and registry["evidence_sha256"][path] == sha(data), path)
    if write:
        M["REGISTRY"].write_text(json.dumps(registry, separators=(",", ":"), ensure_ascii=False, sort_keys=True)+"\n")
    print(HERE.name, DIGEST)
    for r in results:
        print(hex(r["start"]), r["end"]-r["start"], "exact bytes,", r["fields"], "fields, gain",
              len(r["before_differences"]), "shift and opcode controls passed")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--deps", type=Path)
    args = parser.parse_args()
    replay(args.write, args.deps)
