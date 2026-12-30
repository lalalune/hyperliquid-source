"""RE-002 #11389. Rebuild the traced worker Tokio spawn and both scheduler branches."""
import argparse
from collections import defaultdict
from io import BytesIO
import json
from pathlib import Path
import runpy
import struct
import subprocess
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
CSE = HERE.parent / "RE-002-node115-tokio-spawn-cse"
p = SimpleNamespace(**runpy.run_path(str(CSE / "rebuild.py")))
check, digest, root = p.check, p.digest, p.ROOT
WORKER = HERE.parent / "RE-001-node115-foundation-worker"
VA = 0x15C9D40
SOURCE = root / "src/node115-base/src"
PINS = {
    WORKER / "Cargo.lock": "fbaf9f8be27243e5d4f213618ddb52b17338dfeb89b1731e578a7624ab4cd7ca",
    WORKER / "Cargo.toml": "8b5134d8e77e7815125f32b3661f9c57f8e091f88a0006865caf8bb6e691af31",
    WORKER / "driver.rs": "d9b2de3bf0c1ec30dfdb0e1063bb3f70b6beb0101e1063f1ab9d8a73bd0c0bec",
    WORKER / "main.rs": "3c7f787f2e1948275954fb9b4be21710bd6be1f1ea9bf0eb24022c54dc4abb1e",
    WORKER / "build.sh": "0dc32e0363633c1cd1e1fbdb576ef8be7d322ccb0933197e1a9593f808bd90ac",
    SOURCE / "worker.rs": "0468c1c3983fe6fec36a6b3fd1436cf6e36f8686ca0c610258d62c1102324250",
    SOURCE / "scheduled.rs": "d4eaff06311268f20274110301e863e9875ea0c822996edfc54d23aa481629ed",
    SOURCE / "supervision.rs": "80c06fe63bf386ee1eaa3581a7a80fe6852542ae450f7e9ede975ccb4d589a5d",
    SOURCE / "build_mode.rs": "ffec73d46e0ac8e6cde9933f716efbc429eaf4cf17b81760577e1d457f818e44",
}


def inputs(build, tmp):
    for path, pin in PINS.items():
        check(digest(path.read_bytes()) == pin, path.name + " drift")
    check(digest((build / "harness/Cargo.lock").read_bytes()) ==
          "46f3a0b453e2e1c3cfffc28d50585cb8a8a05bae8252c4e56529fe02e68291c3", "P01 lock")
    subprocess.run(["cargo", "+1.95.0", "build", "--manifest-path", WORKER / "Cargo.toml", "--release",
                    "--offline", "--locked", "-j1", "--target-dir", tmp], check=True, cwd=root)
    return build / "target/release/deps", tmp / "release/deps"


def compile_worker(inputs, tmp, count):
    tokio, worker = inputs
    script = (WORKER / "build.sh").read_text(encoding="utf-8")
    check(script.count("codegen-units=16") == 1, "driver options")
    script = script.replace("codegen-units=16", "codegen-units=" + str(count))
    subprocess.run(["bash", "-s", "--", tmp, tokio, tokio, worker], input=script, text=True, cwd=root, check=True)
    objs = sorted(tmp.glob("watch.sched.*.rcgu.o"))
    modules = [(obj, entries) for obj in objs if (entries := p.sections(obj))]
    (obj, entries), = modules
    main, = [s for s in entries if len(entries[s][0]) == 872]
    data, fields = entries[main]
    check(len(entries) == 7 and len(fields) == 27, "traced spawn and peers")
    rebuilds = []
    if count == 16:
        bc = obj.with_suffix(".thin-lto-after-pm.bc")
        for method in ("early-cse", "gvn"):
            subprocess.run(["opt", "-passes=" + method, bc, "-o", tmp / "stage.bc"], check=True)
            subprocess.run(["llc", "-O3", "-filetype=obj", "-trap-unreachable", "-no-trap-after-noreturn",
                            "-x86-relax-relocations=false", "-relocation-model=pic", "-function-sections",
                            "-data-sections", "-o", tmp / "comparison.o", tmp / "stage.bc"], check=True)
            rebuilds.append(p.sections(tmp / "comparison.o"))
        check(rebuilds[0] == rebuilds[1] and rebuilds[0][main] == entries[main], "pass agreement")
    functions = defaultdict(list)
    wanted = {name for _, name in fields}
    for path in objs:
        elf = ELFFile(BytesIO(path.read_bytes()))
        rel = {s["sh_info"]: s for s in elf.iter_sections() if s["sh_type"] == "SHT_RELA"}
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            i = sym["st_shndx"]
            name = sym.name.split(".llvm.")[0]
            if name not in wanted or not isinstance(i, int) or sym["st_info"]["type"] != "STT_FUNC":
                continue
            body = elf.get_section(i).data()
            check(sym["st_size"] == len(body) and sym["st_value"] == 0, "helper extent")
            refs = []
            if i in rel:
                for f in rel[i].iter_relocations():
                    refs.append(dict(offset=f["r_offset"], width=4, kind=f["r_info_type"], addend=f["r_addend"]))
            functions[name].append((body, refs))
    return main, data, fields, functions, rebuilds


def chain(starts, code, got):
    edges = [
        (VA, 0x15C9FA1, b"\xe8", 0x1601430),
        (0x1601430, 0x16014C1, b"\x48\x8d\x05", 0x6402D20),
        (0x15E3540, 0x15E3540, b"\xe9", 0x147CF10),
        (0x147CF10, 0x147CFC8, b"\xe8", 0x15FE660),
        (0x15FE660, 0x15FE6F4, b"\xe8", 0x14FC040),
    ]
    check(got[0x6402D20] == 0x15E3540 and 0x14FC040 in starts, "poll thunk")
    rows = []
    for start, site, op, dest in edges:
        y = code(start)
        i = site - start
        check(y[i:i+len(op)] == op, "instruction")
        value = struct.unpack_from("<i", y, i+len(op))[0]
        check(site + len(op) + 4 + value == dest, "worker path")
        rows.append(dict(start=hex(start), instruction=hex(site), dest=hex(dest)))
    return dict(edges=rows, table=hex(0x6402D20), poll_thunk=hex(got[0x6402D20]))


def verify_calls(count, fields, target, starts, got, functions, code):
    references = []
    totals = defaultdict(int)
    main_call = {
        0x15BC3F0: "tracing..instrument..Instrumented",
        0x15C33C0: "Arc",
        0x15B6CC0: "eager7destroy",
        0x1601430: "bind_new_task",
        0x15E6140: "current_thread6Handle5spawn",
        0x15BE640: "with_current",
        0x15BD8F0: "spawn_inner",
    }
    shared = {
        0x64E16C0: "NEXT_ID", 0x64E16C8: "TryCurrentError", 0x64DF6B8: "panic_fmt",
        0x64E0510: "register", 0x64E1090: "panic_already_mutably_borrowed",
        0x64DF4C0: "panic_in_cleanup", 0x63F0A50: "_Unwind_Resume",
        0x43B857: "anon.", 0x6400078: "anon.", 0x6400060: "anon.", 0x6400A18: "anon.",
    }
    for f, name in fields:
        n, kind = f["offset"], f["kind"]
        value = struct.unpack_from("<i", target, n)[0]
        row = dict(offset=n, symbol=name)
        if kind == 22:
            check("context7CONTEXT" in name and value == -0x1130, "TLS")
            row.update(tp_offset=value)
        else:
            addr = VA + n + 4 + value
            dest = got[addr] if kind == 9 else addr
            row.update(reference=hex(addr), destination=hex(dest))
            if dest in main_call:
                check(main_call[dest] in name and dest in starts, "worker callee")
                if dest == 0x15C33C0:
                    check(addr == 0x64DFE10 and kind == 9, "Arc slot")
                candidates = functions[name]
                check(len({digest(b) for b, _ in candidates}) == 1, "ambiguous helper")
                b, relocs = candidates[0]
                row.update(compiler_bytes=len(b), target_bytes=starts[dest] - dest, compiler_sha256=digest(b))
                if len(b) == row["target_bytes"]:
                    for other, rs in candidates:
                        result = p.compare(other, code(dest), rs)
                        check(result["relocation_qualified"], "worker helper differs")
                    row.update(comparison=result)
                    totals["callee"] += 1
                else:
                    check((count, dest, len(b)) in [(16, 0x1601430, 299), (12, 0x15E6140, 269)],
                          "unexpected callee mismatch")
                    totals["extent"] += 1
            else:
                check(shared[addr] in name, "shared link")
                if kind == 9 and addr != 0x64E16C0:
                    check(dest in starts, "GOT function")
        references.append(row)
    check(totals == dict(callee=10, extent=1), "worker references")
    return references


def corroborate(entries, code):
    published = json.loads((CSE / "records.json").read_bytes())
    known = {r["start"]: r["source_body_sha256"] for r in published["records"]}
    cases = {
        0x15CA0B0: "worker..outer",
        0x15CAED0: "worker..outer",
        0x15CA2D0: "worker..outer",
        0x15CA570: "supervision..crasher",
    }
    observations = []
    for addr, role in cases.items():
        items = []
        for name, (body, fields) in entries.items():
            if digest(body) != known[addr]:
                continue
            check(any(role in sym for _, sym in fields), "peer role")
            comparison = p.compare(body, code(addr), [f for f, _ in fields])
            check(comparison["relocation_qualified"], "peer differs")
            items.append(name)
        check(len(items) == (2 if addr in (0x15CA0B0, 0x15CAED0) else 1), "worker copies")
        observations.append(dict(address=hex(addr), compiler_sha256=known[addr], role=role, candidates=items))
    return observations


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("build", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = (root / "artifacts/node/115/hl-node").read_bytes()
    check(digest(image) == p.TARGET, "node identity")
    elf = ELFFile(BytesIO(image))
    text = elf.get_section_by_name(".text")
    bias = text["sh_addr"] - text["sh_offset"]
    _, frames, _ = p.fde_extents(image)
    starts = {f["start"]: f["end"] for f in frames if f["section"] == ".text"}
    got, locations = p.bindings(elf)

    def code(a):
        return image[a-bias:starts[a]-bias]

    target = code(VA)
    check(len(target) == 872, "traced worker extent")
    variants = {}
    with TemporaryDirectory() as temp:
        deps = inputs(args.build.resolve(), Path(temp) / "worker")
        for count in (16, 12):
            with TemporaryDirectory(dir=temp) as folder:
                name, body, fields, functions, optimized = compile_worker(deps, Path(folder), count)
            rels = [f for f, _ in fields]
            comparison = p.compare(body, target, rels)
            check(comparison["relocation_qualified"] and comparison["raw_equal_bytes"] == 763 and
                  comparison["non_relocation_bytes"] == 761, "worker body")
            references = verify_calls(count, fields, target, starts, got, functions, code)
            if count == 16:
                data = body
                layout = rels
                peers = corroborate(optimized[0], code)
            else:
                check(data == body and layout == rels, "profile drift")
            variants[str(count)] = dict(symbol=name, references=references)
            print(count, "codegen units, 763/872 direct, 761/761 literals, 10 worker references qualify")
            for row in references:
                if row.get("offset") in (610, 632):
                    print("scheduler", row["destination"], row["compiler_bytes"], "vs", row["target_bytes"])
    p.verify_mutations(data, target, layout)
    print("Rejected 761 literal flips, 27 omissions, 3 TLS instruction flips")
    print("Reproduced both sampler sections, traced monitor and crash watcher with early-cse and gvn")
    row = dict(id="node115-tokio-traced-worker-15c9d40", start=VA, end=starts[VA], source_offset=0,
               source_body_sha256=digest(data), target_body_sha256=digest(target), comparison=comparison,
               variants=variants, relocations=layout)
    doc = dict(target_sha256=p.TARGET, records=[row], locations=locations, chain=chain(starts, code, got),
               peer_checks=peers)
    for name, raw in (("bodies.bin", data), ("records.json", json.dumps(doc, indent=2, sort_keys=True).encode()+b"\n")):
        path = HERE / name
        if args.write:
            path.write_bytes(raw)
        check(path.read_bytes() == raw, name + " changed")
        print(digest(raw), name)


if __name__ == "__main__":
    main()
