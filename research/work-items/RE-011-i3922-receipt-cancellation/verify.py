"""RE-011 #3922. Recompile both receipt cancellations and trace the handler tables."""
import argparse
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PREFIX = HERE.parent / "RE-011-node115-evm-rpc-identity-batch-7"
sys.path.insert(0, str(PREFIX))
from verify import batch6, call_sites, references, digest, require, SHA, DEPS, ELFFile

BASE = PREFIX.with_name(PREFIX.name[:-1] + "5") / "harness.rs"
SRC = ROOT / "src/evm-rpc/src"
MODULES = [SRC / f"{m}.rs" for m in ("block_query", "block_read", "transaction")]
NUMBER = ROOT / "src/node115-block-number-text/src/lib.rs"
ROUTES = DEPS / "records.json"
INPUTS = [BASE, *MODULES, NUMBER, ROUTES, HERE / "receipt.rs", PREFIX / "verify.py",
          Path(batch6.__file__)]
# Method, Rust future, request poll LEA, drop, handler, pending states, read, store.
SPECS = [
    ("eth_getBlockReceipts", "block_receipts", 0x2d0d7ce, 0x29eb2f0, 0x2a238e0,
     [0x1f8, 0x1f1, 0x1d9], 0x108, 0x38),
    ("eth_getTransactionReceipt", "transaction_receipt", 0x2d09c8a, 0x29eb610, 0x2a26d40,
     [0x1f8, 0x1e0, 0x1c0], 0xc8, 0x30),
]
DEST = {"drop_in_place$LT$model..read..": 0x29e6c90, "model..Store$u20$as": 0x29e4c10,
        "_Unwind_Resume": 0x63f0a50, "panic_in_cleanup": 0x64df4c0}


def build():
    flags = ["rustc", "+1.95.0", "--edition=2021", "-O"]
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        path = Path(tmp)
        for src in MODULES:
            (path / src.name).write_bytes(src.read_bytes())
        # Keep the original calls live so shared read cleanup stays out of line.
        base = BASE.read_text(encoding="utf-8").replace("fn main()", "fn baseline()")
        (path / "model.rs").write_text(base + (HERE / "receipt.rs").read_text(encoding="utf-8"), encoding="utf-8")
        subprocess.run([*flags, "--crate-name=node115_block_number_text", "--crate-type=rlib",
                        NUMBER], cwd=path, check=True)
        subprocess.run([*flags, "-C", "overflow-checks=yes", "-C", "codegen-units=1",
                        "--extern", "node115_block_number_text=libnode115_block_number_text.rlib",
                        "--emit=obj", "model.rs"], cwd=path, check=True)
        return (path / "model.o").read_bytes()


def target():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(data) == SHA, "wrong target")
    fdes = {f["start"]: f for f in batch6.eh_frame_records(data)[1]}
    secs = {s["name"]: s for s in batch6.sections(data)}

    def read(va, length, section=".text"):
        sec = secs[section]
        delta = va - sec["address"]
        require(0 <= delta <= sec["size"] - length, f"{va:#x} outside {section}")
        pos = sec["offset"] + delta
        return data[pos:pos + length]

    dyn = secs[".rela.dyn"]
    ptr = {a: v for a, kind, v in struct.iter_unpack(
        "<QQq", read(dyn["address"], dyn["size"], ".rela.dyn")) if kind == 8}
    prior = json.loads(ROUTES.read_bytes())
    require(prior["target_sha256"] == SHA, "route digest")
    routes = {r["method"]: r for r in prior["routes"] if r["tag"]}
    return read, fdes, ptr, routes


def trace(read, fdes, ptr, route, lea):
    poll = ptr[int(route["future"], 16) + 24]
    require(poll == int(route["poll"], 16) and poll <= lea <= fdes[poll]["end"] - 7,
            "request poll")
    rex, op, modrm, delta = struct.unpack("<BBBi", read(lea, 7))
    require(rex in (0x48, 0x4c) and op == 0x8d and modrm & 0xc7 == 5, "not RIP LEA")
    vt = lea + 7 + delta
    size, align = struct.unpack("<QQ", read(vt + 8, 16, ".data.rel.ro"))
    drop, handler = ptr[vt], ptr[vt + 24]
    require(drop in fdes and handler in fdes, "missing handler FDE")
    return dict(poll=poll, lea=lea, table=vt, size=size, align=align, drop=drop, handler=handler)


def check(start, code, body, refs):
    rels, forward, reverse = [], {}, {}
    for off, kind, add, sym in refs:
        require(add == -4 and kind in (4, 9) and code[off:off+4] == bytes(4), "object field")
        dest = start + off - add + struct.unpack_from("<i", body, off)[0]
        expected = [v for k, v in DEST.items() if k in sym]
        require(expected == [dest] and forward.setdefault(sym, dest) == dest
                and reverse.setdefault(dest, sym) == sym, "wrong destination")
        rels.append(dict(offset=off, width=4, type=kind, addend=add, symbol=sym, target=hex(dest)))
    require(len(rels) == 5 and set(reverse) == set(DEST.values()), "missing reference")
    return rels, batch6.measure(code, body, rels)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rebuild", action="store_true", help="rebuild (also the default)")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    version = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    print(HERE.name, SHA, version)
    obj = build()
    elf = ELFFile(io.BytesIO(obj))
    funcs = list(batch6.object_functions(obj))
    read, fdes, ptr, routes = target()
    records, bodies = [], bytearray()
    for method, handler, lea, start, poll, states, child, store in SPECS:
        route = trace(read, fdes, ptr, routes[method], lea)
        require((route["drop"], route["handler"], route["size"], route["align"]) ==
                (start, poll, 512, 8), "handler table mismatch")
        (names, code, _), = [f for f in funcs if "drop_in_place" in f[0][0]
                             and f"Server..{handler}.." in f[0][0]]
        name = names[0]
        end = fdes[start]["end"]
        body = read(start, end - start)
        refs = references(obj, name)
        rels, result = check(start, code, body, refs)
        require([struct.unpack_from("<IB", body, i) for i in (6, 18, 27)] ==
                [(s, 3) for s in states], "pending states")
        require(struct.unpack_from("<I", body, 37)[0] == child and
                body[49] == body[79] == store, "cleanup fields")
        lsda = elf.get_section_by_name(".gcc_except_table." + name).data()
        require(lsda == read(fdes[start]["lsda"], len(lsda), ".gcc_except_table"), "LSDA")
        other = SPECS[1-len(records)][3]
        for label, candidate, target_body, masks in [
            ("state", code[:10]+bytes([code[10]^1])+code[11:], body, refs),
            ("short", code[:-1], body, refs), ("missing", code, body, refs[1:]),
            ("wrong callee", code, body, [(*refs[0][:3], refs[1][3]), *refs[1:]]),
            ("other receipt", code, read(other, len(body)), refs)]:
            try:
                check(other if label == "other receipt" else start, candidate, target_body, masks)
            except ValueError as error:
                print(method, label, "rejected", error)
            else:
                raise ValueError(f"{label} accepted")
        records.append(dict(method=method, symbol=name, start=start, end=end, fde=fdes[start],
                            route=route, state_offsets=states, read_offset=child, store_offset=store,
                            lsda_hex=lsda.hex(), call_sites=call_sites(lsda, 0), relocations=rels,
                            source_offset=len(bodies), source_body_sha256=digest(code),
                            target_body_sha256=digest(body), comparison=result))
        bodies.extend(code)
        print(method, hex(start), len(code), "raw", result["raw_equal_bytes"], "LSDA", len(lsda))
    totals = batch6.summarize([r["comparison"] for r in records])
    print(totals)
    doc = dict(packet=HERE.name, component="evm-rpc", issue=3922, target_sha256=SHA,
               compiler=version, inputs={str(p.relative_to(ROOT)): digest(p.read_bytes())
                                         for p in INPUTS}, totals=totals, records=records)
    for name, value in [("records.json", (json.dumps(doc, indent=2) + "\n").encode()),
                        ("bodies.bin", bodies)]:
        if args.write:
            (HERE / name).write_bytes(value)
        else:
            require((HERE / name).read_bytes() == value, f"rebuild drift: {name}")


if __name__ == "__main__":
    main()
