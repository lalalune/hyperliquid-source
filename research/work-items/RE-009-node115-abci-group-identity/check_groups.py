"""Rebuild the owned ABCI group probes and bind their external operands to node #115."""
import argparse
from collections import Counter, deque
import json
import os
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-evm-filter-identity"))
from proof import ROOT, Target, compare, functions, mutations, operands, require, sha
from check import build
from links import edges, imports, location

# Alternate import thresholds expose different parts of the same generic pipeline.
PROFILES = {
    "capture": ("inspect", 11, 250),
    "live": ("outer", 256, 65),
    "owned": ("outer", 4, 250),
    "mixed": ("outer", 6, 180),
}


def compile_probes(out):
    build(out, "live")
    deps = out / "release/deps"
    cmd = ["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes",
           "-Clto=thin", "-L", f"dependency={deps}", "--crate-name", "batch_probe"]
    for lib in ("tikv_jemallocator", "rayon"):
        path, = deps.glob(f"lib{lib}-*.rlib")
        cmd.extend(["--extern", f"{lib}={path}"])
    for name, (cfg, units, limit) in PROFILES.items():
        dest = out / name
        dest.mkdir(exist_ok=True)
        for obj in dest.glob("batch_probe.batch_probe.*.rcgu.o"):
            obj.unlink()
        flags = ["--cfg", cfg, f"-Ccodegen-units={units}", f"-Cllvm-args=-import-instr-limit={limit}"]
        print(name, *flags, flush=True)
        subprocess.run([*cmd, *flags, "-Csave-temps", "--out-dir", dest, HERE / "batch.rs"],
                       cwd=ROOT, check=True)
    tests = out / "group-tests"
    subprocess.run([*cmd, "--cfg", "outer", "--test", HERE / "batch.rs", "-o", tests],
                   cwd=ROOT, check=True)
    subprocess.run([tests], env={**os.environ, "RAYON_NUM_THREADS": "3"}, check=True)


# The prefixes select local STT_FUNC symbols. Whole symbols and their bytes are
# checked in the transcript. Multiple sites may use one specialization.
GROUPS = (
    ("drop_written_rows", "owned", "f5f04d91", (0x233c100, 0x5b6d0b0,)),
    ("drain_rows", "owned", "ffd6408a", (0x29e1f30,)),
    ("drop_owned_iterator", "owned", "3cfa6083", (0x29e2460,)),
    ("drop_zip", "owned", "482f9fda", (0x29eab00, 0x5b1a720,)),
    ("row_producer", "mixed", "87008556", (0x2a195b0,)),
    ("zip_callback", "owned", "cb80e7f4", (0x2a6d9d0,)),
    ("drop_pending_map", "live", "d128fda6", (0x2c9fb70, 0x563ab60,)),
    ("collect_rows", "live", "611fa8a2", (0x2ccda40,)),
    ("epoch_guard", "owned", "fb337ef7", (0x4e50e40,)),
    ("row_thread_local", "live", "a82b523d", (0x4f0a550, 0x4f0cec0,)),
    ("thread_local", "live", "81a63afe", (0x4f0aae0, 0x4f0ccc0,)),
    ("drop_join", "owned", "19d69519", (0x4f31e60, 0x562d1a0, 0x5a471b0,)),
    ("drop_local_job", "owned", "270d646a", (0x4f32230,)),
    ("drop_paired_results", "owned", "477b4096", (0x4f34780, 0x5a51b90,)),
    ("run_job", "owned", "85dab868", (0x5445b60, 0x5447a50,)),
    ("take_local_result", "owned", "0179743e", (0x54485f0,)),
    ("take_cross_result", "owned", "4e649e58", (0x54488b0,)),
    ("take_worker_result", "owned", "e4d30f4f", (0x5448a20,)),
    ("map_group", "capture", "60484f37", (0x5618890, 0x5618990,)),
    ("drop_job_closure", "owned", "ccc30f9f", (0x562f590,)),
    ("drop_result_cell", "owned", "e7b71a8f", (0x5630410, 0x5a4ab60,)),
    ("drop_job_result", "owned", "352313be", (0x563a660,)),
    ("drain_guard", "live", "eab4e9c6", (0x57dda70,)),
    ("split_zip", "owned", "9f94c420", (0x58601d0,)),
    ("cross_worker", "owned", "74febe09", (0x59e92b0, 0x59eafa0,)),
    ("row_cross_worker", "owned", "74fad54e", (0x59e9b50, 0x59ebd20,)),
    ("drop_worker_job", "owned", "14efd5b9", (0x5a43b80,)),
    ("drop_row_join", "owned", "04b409d0", (0x5a46380,)),
    ("drop_cross_job", "owned", "6584ee4f", (0x5a4a260,)),
    ("drain_rows", "live", "ffd6408a", (0x5b0d1a0,)),
    ("drop_drain_producer", "owned", "cb2418b1", (0x5b0e6b0,)),
    ("drop_group_producer", "owned", "28943948", (0x5b17c70,)),
    ("drop_map_iterator", "owned", "c1c343bb", (0x5b19220,)),
    ("drop_partial_rows", "owned", "fba191f8", (0x5b192d0,)),
    ("drop_enumerate", "owned", "40fad0ff", (0x5b194d0,)),
    ("drop_partial_groups", "owned", "792fb276", (0x5b1aa00,)),
    ("drop_group_iterator", "owned", "64b09b11", (0x5b1b760,)),
    ("drop_zip_iterator", "owned", "9afe6aea", (0x5b1f380,)),
    ("drop_row_range", "owned", "567462dd", (0x5b54f40,)),
    ("drop_group_range", "owned", "1e84da86", (0x5b54fd0,)),
    ("row_producer", "owned", "87008556", (0x5b5c2d0, 0x5b5c380,)),
    ("drop_written_groups", "owned", "512282b9", (0x5b6d220,)),
)


def select(out):
    found = {}
    for profile in PROFILES:
        keys = {"17h"+prefix for _, name, prefix, _ in GROUPS if profile == name}
        for path in sorted((out / profile).glob("batch_probe.batch_probe.*.rcgu.o")):
            data = path.read_bytes()
            if not any(k.encode() in data for k in keys):
                continue
            for name, body, fields in functions(data, keys):
                key, = [k for k in keys if k in name]
                id_ = (profile, key[3:])
                item = (name, body, fields)
                if id_ in found:
                    prev = found[id_]
                    require(prev[1] == body and [r for r,_,_ in prev[2]] == [r for r,_,_ in fields],
                            f"ambiguous compiler copies {id_}")
                else:
                    found[id_] = item
    require(set(found) == {(profile, prefix) for _, profile, prefix, _ in GROUPS},
            f"missing object {[(p,k) for _,p,k,_ in GROUPS if (p,k) not in found]}")
    return found


def dynamic_names(t):
    # The helper covers .rela.plt. Resolve the two GLOB_DAT references separately.
    result = imports(t)
    def data(name):
        section, = [s for s in t.sections if s["name"] == name]
        return t.read(section["address"], section["size"])
    sym, names = data(".dynsym"), data(".dynstr")
    for slot, info, _ in struct.iter_unpack("<QQq", data(".rela.dyn")):
        if info & 0xffffffff == 6:
            index = struct.unpack_from("<I", sym, (info >> 32) * 24)[0]
            result[slot] = names[index:names.index(0, index)].decode()
    return result


def paths(t, sites):
    # Traverse only these concrete batch callers, bridges, worker transfers
    # and their measured descendants. Include address-taken jobs as LEAs.
    roots = [0x229b760, 0x5b38500, 0x5b3a2d0]
    via = {0x564bc00, 0x564b740, 0x5b5c380, 0x5b5c2d0, 0x57c3bc0, 0x57c3a60,
           0x2a6da20, 0x5820980, 0x59ef4b0, 0x59ef1d0, 0x59e4830, 0x59de110,
           0x5b3c230, 0x5b35f80, 0x58601d0, 0x4e2d200, 0x565fd90, 0x5665f80,
           0x565f380, 0x5669e80, 0x59ee070, 0x59eeb70}
    routes = {r: [] for r in roots}
    pending = deque(roots)
    while pending:
        a = pending.popleft()
        b = t.body(a)
        for i, addr in operands(t.disassemble(a,b), a, a+len(b)).values():
            if addr in routes or addr not in sites | via:
                continue
            require(i.mnemonic in ("call", "lea", "jmp"), hex(i.address))
            routes[addr] = routes[a]+[dict(caller=a, instruction=i.address, mnemonic=i.mnemonic,
                                           destination=addr, caller_sha256=sha(b))]
            pending.append(addr)
    require(sites <= routes.keys(), f"unreachable sites {list(map(hex,sites-routes.keys()))}")
    return routes


def link(t, names, va, r, sym, insn, addr):
    off = r["offset"]
    pc = insn.address + insn.size
    require(pc == va+off-r["addend"], hex(pc))
    dest = t.relative.get(addr, addr)
    entry = dict(offset=off, source_symbol=sym, instruction=insn.address, mnemonic=insn.mnemonic,
                 effective_va=addr)
    loc = location(t, addr) if insn.mnemonic == "lea" else None
    if loc:
        entry["location"] = loc
        if va in (0x5618890, 0x5618990):
            require(loc == "state.rs:340:21" and addr == 0x64aa260, "length assertion")
    elif addr in names:
        require(names[addr] == sym, f"import {sym}")
        entry["import"] = sym
    elif dest in t.fdes:
        entry.update(resolved_va=dest, destination_fde_sha256=sha(t.body(dest)))
    else:
        require(t.section(addr)["name"] == ".rodata", hex(addr))
        literals = (b"mid > len", b"assertion failed: vec.capacity() - start >= len",
                    b"\texpected \xc0\x17 total writes, but got \xc0\0",
                    b"internal error: entered unreachable code")
        literal, = [s for s in literals if t.read(addr, len(s)) == s]
        entry["literal_hex"] = literal.hex()
    return entry


def audit(t, out):
    sources = select(out)
    names = dynamic_names(t)
    sites = {va for _,_,_,addresses in GROUPS for va in addresses}
    routes = paths(t, sites)
    blob, rows, stats = bytearray(), [], Counter()
    for role, profile, prefix, addresses in GROUPS:
        name, body, fields = sources[profile, prefix]
        relocs = [r for r,_,_ in fields]
        start = len(blob)
        blob.extend(body)
        for va in addresses:
            native = t.body(va)
            end = va + len(native)
            decoded = operands(t.disassemble(va, native), va, end)
            diff = compare(body, native, relocs)
            require(len(body)==len(native) and diff["relocation_qualified"], f"{va:#x} bytes")
            require(list(decoded)==[r["offset"] for r in relocs], f"{va:#x} fields")
            mutations(t, va, body, native, relocs)
            links = [link(t, names, va, r, sym, *decoded[r["offset"]]) for r,sym,_ in fields]
            rows.append(dict(start=va, end=end, fde=t.fdes[va]["fde"], role=role,
                             profile=profile, symbol=name, target_body_sha256=sha(native),
                             source_offset=start, source_length=len(body), source_body_sha256=sha(body),
                             relocations=relocs, comparison=diff, links=links, route=routes[va]))
            stats.update(windows=1, size=len(body), equal=diff["raw_equal_bytes"], fields=len(fields),
                         raw=int(diff["raw_equal"]))
            print(hex(va), role, len(body), "raw equal", diff["raw_equal_bytes"], "fields", len(fields))
    require(len(rows)==len(sites), "duplicate")
    print("aggregate", dict(stats))
    return bytes(blob), dict(target_sha256=sha(t.data), records=rows)



def linked_candidates(t, out, rows, blob):
    """Follow the caller's *specific* local symbol, including misses."""
    indexed = {r["start"]: r for r in rows}
    trials = []
    for caller, callee, extent in (
        (0x2a195b0, 0x29e2460, 226),
        (0x4f0aae0, 0x4f31e60, 64),
        (0x4f0ccc0, 0x4f31e60, 64),
        (0x5618890, 0x564bc00, 445),
        (0x5618990, 0x564b740, 445),
    ):
        row = indexed[caller]
        symbol, = {x["source_symbol"] for x in row["links"] if x.get("resolved_va") == callee}
        found = []
        for path in sorted((out / row["profile"]).glob("batch_probe.batch_probe.*.rcgu.o")):
            data = path.read_bytes()
            if symbol.encode() in data:
                found.extend(item for item in functions(data, [symbol]) if item[0] == symbol)
        (_, source, fields), = found
        relocs = [r for r, _, _ in fields]
        native = t.body(callee)
        require(len(source) == extent, "changed linked candidate")
        record = dict(caller=caller, callee=callee, source_symbol=symbol,
                      source_hex=source.hex(), source_bytes=len(source), target_bytes=len(native),
                      target_sha256=sha(native), relocations=relocs)
        if callee == 0x29e2460:
            other = indexed[callee]
            start = other["source_offset"]
            require(source == blob[start:start+len(source)] and relocs == other["relocations"],
                    "iterator cleanup alias")
            record["comparison"] = compare(source, native, relocs)
            require(record["comparison"]["relocation_qualified"], "iterator cleanup")
        else:
            require(len(native) != extent, "reassess unequal candidate")
            record["comparison"] = "unequal extent"
        trials.append(record)
        print("caller symbol", hex(caller), hex(callee), len(source), len(native))
    return dict(target_sha256=sha(t.data), trials=trials)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--reuse", action="store_true", help="read previously compiled objects")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    out = args.out.resolve()
    require(out.is_relative_to((ROOT / "work").resolve()), "use an ignored work/ subdirectory")
    t = Target()
    if not args.reuse:
        compile_probes(out)
    bodies, result = audit(t, out)
    linked = linked_candidates(t, out, result["records"], bodies)
    outputs = {"bodies.bin": bodies}
    for key, record in [("compiled.json", result), ("linked.json", linked)]:
        outputs[key] = (json.dumps(record, indent=2)+"\n").encode()
    for filename, data in outputs.items():
        path = HERE / filename
        if args.write:
            path.write_bytes(data)
        require(data == path.read_bytes(), filename)
        print(sha(data), filename)


if __name__ == "__main__":
    main()
