"""Rebuild both query drops and bind them through their separate #115 poll callers."""
import argparse
import copy
import importlib.util
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile

def _strict_object_pairs_268_0134(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("service_drop", HERE.parent / "RE-015-i3921-info-api-service-drop-115/verify.py")
service = importlib.util.module_from_spec(spec)
spec.loader.exec_module(service)
poll, require, sha = service.poll, service.require, service.sha
ROOT = service.ROOT
# Batch, poll FDE, call displacement offset, embedded query.
DROPS = {
    0x29EBD90: (6, 0x2969340, 1362, "compute_small_vault_summaries"),
    0x2AA8B30: (8, 0x2A6A7E0, 60, "outcome_meta_compute"),
}
TRAITS = ROOT / "src/node-runtime/vendor/num-traits-0.2.19/src/lib.rs"
CHRONO = ROOT / "src/node115-base/vendor/chrono-0.4.38/src/lib.rs"
SYMBOLS = ["_rjem_sdallocx", "_rjem_sdallocx", "_Unwind_Resume"]
ADDRESSES = [0x64DF4A0, 0x64DF4A0, 0x63F0A50]


def batch(number):
    return HERE.parent / f"RE-015-node115-info-api-identity-batch-{number}"


def sources():
    files = [TRAITS, CHRONO]
    for b in (6, 8):
        files.extend((batch(b) / "harness").glob("*/src/*.rs"))
    return {**service.sources(), **{str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in sorted(files)}}


def pc(code, start, offset):
    return start + offset + 4 + struct.unpack_from("<i", code, offset)[0]


def witnesses(node):
    frames = poll.batch10.eh_frame_records(node.data)[1]
    pads = {f["start"]: poll.batch10.call_sites(node.read(f["lsda"], 256)) for f in frames if f["start"] in DROPS}
    parents = {}
    for start, (b, caller, offset, method) in DROPS.items():
        doc = json.loads((batch(b) / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_268_0134)
        row, = doc["records"]
        require(doc["target"] == service.TARGET and row["start"] == caller and row["end"] == node.fdes[caller],
                "poll identity")
        target = node.read(caller, row["end"] - caller)
        source = (batch(b) / "bodies.bin").read_bytes()
        require(sha(source) == row["source_body_sha256"] and sha(target) == row["target_sha256"], "poll digests")
        require(poll.compare(source, target, row["relocations"])["relocation_qualified"], "poll comparison")
        require(target[offset-1] == 0xe8 and pc(target, caller, offset) == start, "poll cleanup edge")
        parents[start] = row
    return parents, pads


def compile_batch(tmp, deps, b):
    src = batch(b) / "harness"
    allocator, = deps.glob("libtikv_jemallocator-*.rlib")
    rustc = ["rustc", "+1.95.0", "-C", "opt-level=3", "-C", "overflow-checks=yes", "-L", "dependency=."]
    if b == 6:
        rustc += ["-C", "codegen-units=16"]

    def lib(name, path, *flags, edition="2021"):
        subprocess.run(rustc + ["--edition", edition, "--crate-name", name, "--crate-type=rlib",
                                "-C", "linker-plugin-lto", *flags, path], cwd=tmp, check=True)

    if b == 6:
        lib("num_traits", TRAITS, "--cfg", "has_total_cmp")
        lib("chrono", CHRONO, "--extern", "num_traits=libnum_traits.rlib", "--cfg", 'feature="now"',
            "--cfg", 'feature="std"', "--cfg", 'feature="alloc"')
        lib("myinner", src / "myinner/src/lib.rs", "--extern", "chrono=libchrono.rlib")
    else:
        lib("myinner", src / "myinner/src/lib.rs")
    lib("mylib", src / "mylib/src/lib.rs", "--extern", "myinner=libmyinner.rlib", edition="2024" if b == 8 else "2021")
    subprocess.run(rustc + ["--edition", "2021", "-C", "lto=thin", "-C", "save-temps", "-L", f"dependency={deps}",
                            "--extern", f"tikv_jemallocator={allocator}", "--extern", "mylib=libmylib.rlib",
                            src / "mybin/src/main.rs"], cwd=tmp, check=True)


def extract(tmp, parent, offset, method):
    drops, edges = [], []
    for path in tmp.glob("main.mylib*.o"):
        raw = path.read_bytes()
        if not raw.startswith(b"\x7fELF"):
            continue
        for names, code, fields in poll.object_functions(raw):
            symbol = names[0]
            if re.fullmatch(poll.batch9.task(method), symbol):
                drops.append((raw, symbol, bytes(code), fields))
            if sha(code) == parent["source_body_sha256"]:
                require(fields == [(r["offset"], r["kind"], r["addend"]) for r in parent["relocations"]],
                        "poll object relocations")
                idx = fields.index((offset, 4, -4))
                edges.append(poll.batch9.relocation_symbols(raw, symbol, {})[idx].removeprefix(".text."))
    drop, = drops
    require(edges == [poll.batch9.numbered(drop[1], {})], "poll object names child")
    return drop


def generate(node, tmp, witness):
    directory = ROOT / "work/target/info-api-service-drop"
    poll.build(directory)
    records, blob = [], b""
    for start, (b, caller, offset, method) in DROPS.items():
        out = tmp / str(b)
        out.mkdir()
        compile_batch(out, directory / "release/deps", b)
        parent = witness[0][start]
        raw, name, body, fields = extract(out, parent, offset, method)
        target = node.read(start, node.fdes[start] - start)
        relocs = [dict(offset=o, kind=k, addend=a, width=4) for o, k, a in fields]
        lsda = poll.batch10.Object(raw).section(".gcc_except_table." + name)[1]
        records.append(dict(id=f"node115-i3929-hse-{start:x}", start=start, end=node.fdes[start],
                            symbol=poll.batch9.numbered(name, {}), source_offset=len(blob),
                            caller=caller, call=caller + offset - 1, poll_sha256=parent["source_body_sha256"],
                            source_body_sha256=sha(body), target_sha256=sha(target), relocations=relocs,
                            relocation_symbols=poll.batch9.relocation_symbols(raw, name, {}),
                            destinations=[pc(target, start, o) for o, _, _ in fields],
                            call_sites=poll.batch10.call_sites(lsda), comparison=poll.compare(body, target, relocs)))
        blob += body
    return dict(work_item=HERE.name, component="info-api", target=service.TARGET, sources=sources(),
                rustc=subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip(), records=records), blob


def check(doc, blob, node, witness):
    parents, pads = witness
    require(doc["target"] == service.TARGET and doc["sources"] == sources(), "source or target digest")
    require([r["start"] for r in doc["records"]] == list(DROPS) and len(blob) == 276, "two drops")
    for i, row in enumerate(doc["records"]):
        start = row["start"]
        b, caller, offset, method = DROPS[start]
        parent = parents[start]
        idx = parent["relocations"].index(dict(offset=offset, kind=4, addend=-4, width=4))
        symbol = parent["relocation_symbols"][idx].removeprefix(".text.")
        require(row["caller"] == caller and row["call"] == caller + offset - 1 and
                row["poll_sha256"] == parent["source_body_sha256"] and row["symbol"] == symbol
                and ".." + method + ".." in symbol, "poll binding")
        require(row["end"] == node.fdes[start] == start + 138 and row["source_offset"] == i * 138, "extent")
        body, target = blob[i*138:(i+1)*138], node.read(start, 138)
        require(sha(body) == row["source_body_sha256"] and sha(target) == row["target_sha256"], "body digest")
        relocs = row["relocations"]
        require(relocs == [dict(offset=o, kind=k, addend=-4, width=4) for o, k in [(75, 9), (126, 9), (134, 4)]],
                "relocation fields")
        result = poll.compare(body, target, relocs)
        require(result["relocation_qualified"] and result == row["comparison"], "comparison")
        require(row["relocation_symbols"] == SYMBOLS and [pc(target, start, r["offset"]) for r in relocs]
                == row["destinations"] == ADDRESSES, "callee map")
        require(row["call_sites"] == pads[start], "pads")


def controls(doc, blob, node, witness):
    other = doc["records"][1]
    for label, change in (
        ("wrong extent", lambda r: r.update(end=r["end"] - 1)),
        ("identical code, other symbol", lambda r: r.update(symbol=other["symbol"])),
        ("identical code, other poll", lambda r: r.update(caller=other["caller"], call=other["call"])),
        ("wrong allocator", lambda r: r["relocation_symbols"].__setitem__(1, "_Unwind_Resume")),
        ("wrong slot", lambda r: r["destinations"].__setitem__(0, 0x64DF508)),
        ("lost landing pad", lambda r: r["call_sites"][0].__setitem__(2, 0)),
        ("shifted mask", lambda r: r["relocations"][0].update(offset=76)),
        ("changed state field", None),
    ):
        bad, data = copy.deepcopy(doc), blob
        row = bad["records"][0]
        if change:
            change(row)
        else:
            data = blob[:7] + bytes([blob[7] ^ 1]) + blob[8:]
            row["source_body_sha256"] = sha(data[:138])
        try:
            check(bad, data, node, witness)
        except ValueError:
            print("rejected", label)
        else:
            raise AssertionError(label)
def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--generate", action="store_true")
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    node = poll.Node()
    witness = witnesses(node)
    print(HERE.name, poll.SHA)
    records, binary = HERE / "records.json", HERE / "bodies.bin"
    if args.generate or args.rebuild:
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
            rebuilt = generate(node, Path(tmp), witness)
        check(*rebuilt, node, witness)
        if args.generate:
            records.write_text(json.dumps(rebuilt[0], indent=2) + "\n")
            binary.write_bytes(rebuilt[1])
    doc, body = json.loads(records.read_text(), object_pairs_hook=_strict_object_pairs_268_0134), binary.read_bytes()
    check(doc, body, node, witness)
    if args.rebuild:
        require(rebuilt == (doc, body), "rebuild differs")
        print("rebuild identical", doc["rustc"])
    if args.self_test:
        controls(doc, body, node, witness)
    for row in doc["records"]:
        print(hex(row["start"]), row["symbol"], row["comparison"])
    print("PASS 2 FDEs, 276 B, 252 raw-equal, 24 relocation bytes, 0 other differences")


if __name__ == "__main__":
    main()
