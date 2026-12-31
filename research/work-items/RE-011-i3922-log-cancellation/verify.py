"""RE-011 #3922. Rebuild logs cleanup and bound the Slice C dispatch census."""
import argparse
import importlib.util
import io
import json
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone as cs
from capstone.x86_const import X86_OP_MEM, X86_REG_RIP

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PREV = HERE.parent / "RE-011-i3922-receipt-cancellation/verify.py"
spec = importlib.util.spec_from_file_location("receipt", PREV)
receipt = importlib.util.module_from_spec(spec)
spec.loader.exec_module(receipt)
require, digest = receipt.require, receipt.digest
CLOSURE = HERE.parent / "RE-011-node115-evm-rpc-closure/records.json"
SOURCE = HERE / "logs.rs"
START = 0x29eab90
DEST = {"logs..Scan$": 0x29e8830, "logs..Filter$": 0x29ee290, "logs..Store$": 0x29e4c10,
        "_Unwind_Resume": 0x63f0a50, "panic_in_cleanup": 0x64df4c0}


def census(read, fdes, ptr, routes):
    """Deduplicate complete FDEs. Vtable membership alone does not assign authorship."""
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    decoder.detail = True
    entries = {}
    paths = {}

    def add(va, role, method=None):
        require(0x2000000 <= va < 0x2a00000 or va >= 0x2b00000, "outside slice")
        end = fdes[va]["end"]
        body = read(va, end-va)
        row = entries.setdefault(va, dict(start=va, end=end, sha256=digest(body), roles=[]))
        row["roles"].append(dict(role=role, method=method))
        return body

    prior = json.loads(CLOSURE.read_bytes())
    require(prior["target"]["sha256"] == receipt.SHA, "closure target")
    for row in prior["referencing_fdes"]:
        va = int(row["start"], 16)
        if 0x2000000 <= va < 0x2a00000 or va >= 0x2b00000:
            require(len(add(va, "prior location reference")) == row["size"], "location FDE")
    for r in json.loads(receipt.ROUTES.read_bytes())["routes"]:
        method = r["method"]
        desc = int(r["descriptor"], 16)
        require(ptr[desc+32] == ptr[desc+40], "Fn vs FnMut")
        for slot, role in [(24, "once"), (40, "callback")]:
            va = ptr[desc+slot]
            require(va == int(r[role], 16), "descriptor slot")
            add(va, role, method)
        if not r["tag"]:
            continue
        poll = ptr[int(r["future"], 16)+24]
        body = add(poll, "request poll", method)
        insns = list(decoder.disasm(body, poll))
        require(sum(i.size for i in insns) == len(body), "incomplete poll disassembly")
        candidates = []
        for i in insns:
            if i.mnemonic != "lea" or i.operands[1].type != X86_OP_MEM:
                continue
            if i.operands[1].mem.base != X86_REG_RIP:
                continue
            vt = i.address + i.size + i.disp
            if ptr.get(vt) in fdes and ptr.get(vt+24) in fdes:
                candidates.append(receipt.trace(read, fdes, ptr, routes[method], i.address))
        route, = candidates
        paths[method] = route
        add(route["drop"], "handler drop", method)
    require(len(paths) == len(routes) == 15, "async methods")
    require(len({r["drop"] for r in paths.values()}) == 15, "shared drop")
    return dict(handler_tables=paths, fdes=[entries[k] for k in sorted(entries)])


def build(variant=False):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        path = Path(tmp)
        flags = ["--cfg", "short_scan"] if variant else []
        subprocess.run(["rustc", "+1.95.0", "--edition=2021", "-O", "-C", "overflow-checks=yes",
                        "-C", "codegen-units=1", "--emit=obj", *flags, SOURCE], cwd=path, check=True)
        obj = (path / "logs.o").read_bytes()
    (names, code, _), = [f for f in receipt.batch6.object_functions(obj)
                         if "drop_in_place" in f[0][0] and "Server..logs.." in f[0][0]]
    name = names[0]
    elf = receipt.ELFFile(io.BytesIO(obj))
    lsda = elf.get_section_by_name(".gcc_except_table." + name).data()
    return name, code, receipt.references(obj, name), lsda


def compare(code, body, refs):
    rels, forward, reverse = [], {}, {}
    for off, kind, add, sym in refs:
        require(add == -4 and kind in (4, 9) and code[off:off+4] == bytes(4), "object field")
        dest = START + off - add + struct.unpack_from("<i", body, off)[0]
        require([v for k, v in DEST.items() if k in sym] == [dest], "wrong callee")
        require(forward.setdefault(sym, dest) == dest and reverse.setdefault(dest, sym) == sym,
                "non-bijective reference")
        rels.append(dict(offset=off, width=4, type=kind, addend=add, symbol=sym, target=hex(dest)))
    require(len(rels) == 7 and set(reverse) == set(DEST.values()), "missing reference")
    return rels, receipt.batch6.measure(code, body, rels)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rebuild", action="store_true", help="rebuild (also the default)")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    version = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    print(HERE.name, receipt.SHA, version, "Capstone", cs.__version__)
    (ROOT / "work").mkdir(exist_ok=True)
    name, code, refs, lsda = build()
    read, fdes, ptr, routes = receipt.target()
    inventory = census(read, fdes, ptr, routes)
    method = "eth_getLogs"
    route = inventory["handler_tables"][method]
    require((route["drop"], route["handler"], route["size"], route["align"]) ==
            (START, 0x2a2cb70, 1944, 8), "handler table mismatch")
    end = fdes[START]["end"]
    body = read(START, end - START)
    rels, result = compare(code, body, refs)
    require(lsda == read(fdes[START]["lsda"], len(lsda), ".gcc_except_table"), "LSDA")
    print(method, hex(START), result, "LSDA", len(lsda))
    _, short_scan, other_refs, _ = build(True)
    for label, candidate, masks in [
        ("smaller scan", short_scan, other_refs), ("state", code[:20]+bytes([2])+code[21:], refs),
        ("short", code[:-1], refs), ("missing", code, refs[1:]),
        ("wrong callee", code, [(*refs[0][:3], refs[1][3]), *refs[1:]])]:
        try:
            compare(candidate, body, masks)
        except ValueError as error:
            print(label, "rejected", error)
        else:
            raise ValueError(f"{label} accepted")
    record = dict(method=method, symbol=name, start=START, end=end, fde=fdes[START],
                  lsda_hex=lsda.hex(), call_sites=receipt.call_sites(lsda, 0), relocations=rels,
                  source_offset=0, source_body_sha256=digest(code), target_body_sha256=digest(body),
                  comparison=result)
    inputs = [SOURCE, CLOSURE, PREV, receipt.ROUTES, receipt.PREFIX / "verify.py",
              Path(receipt.batch6.__file__)]
    doc = dict(packet=HERE.name, component="evm-rpc", issue=3922, target_sha256=receipt.SHA,
               compiler=version, inputs={str(p.relative_to(ROOT)): digest(p.read_bytes())
                                         for p in inputs}, records=[record], census=inventory)
    for file, value in [("records.json", (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode()),
                        ("bodies.bin", code)]:
        if args.write:
            (HERE / file).write_bytes(value)
        else:
            require((HERE / file).read_bytes() == value, f"rebuild drift: {file}")
    registry = json.loads((ROOT / "research/byte-windows/fp-evm-rpc.json").read_bytes())
    matched = {(r["start"], r["end"], r["target_body_sha256"]) for r in registry["windows"]}
    rows = inventory["fdes"]
    missing = [r for r in rows if (r["start"], r["end"], r["sha256"]) not in matched]
    for label, group in [("candidates", rows), ("absent from shard", missing)]:
        print(label, len(group), "FDEs", sum(r["end"]-r["start"] for r in group), "bytes")


if __name__ == "__main__":
    main()
