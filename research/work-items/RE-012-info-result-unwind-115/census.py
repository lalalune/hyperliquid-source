"""Static RE-012 comparison of five info result cleanup families."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "RE-012-info-query-cleanup-115"
Q = runpy.run_path(str(BASE / "census.py"))
Image, sha, require = Q["Image"], Q["sha"], Q["require"]
from byte_progress import compare

WINDOW_PREFIX = "node115-info-result-unwind-"
# First address per family is registered. The next two are cross-checks.
CASES = [
    ("frontendOpenOrders", "13_usize", 0x230AF10, (0x29E2370, 0x29E6B50, 0x29E9EC0)),
    ("subAccounts2", "26_usize", 0x230F6B0, (0x29E6120, 0x29E9310, 0x29EB7B0)),
    ("subAccounts", "41_usize", 0x2329000, (0x29E5FB0, 0x29E91E0, 0x29EB6C0)),
    ("clearinghouseState", "..State", None, (0x29E3570, 0x29E7130, 0x29EA370)),
    ("openOrders", "..Open", None, (0x29E3600, 0x29E71C0, 0x29EA400)),
]
ERROR = 0x29EC3C0


def read_objects(build):
    """Preserve section-symbol references as well as named externals."""
    result = {}
    for p in (build / "release/deps").glob("query_results-*.query_results.*.rcgu.o"):
        elf = ELFFile(io.BytesIO(p.read_bytes()))
        for s in elf.get_section_by_name(".symtab").iter_symbols():
            if s["st_info"]["type"] != "STT_FUNC" or not s["st_size"]:
                continue
            sec = elf.get_section(s["st_shndx"])
            if not sec.name.startswith(".text."):
                continue
            require(s.name not in result and s["st_value"] == 0 and s["st_size"] == sec["sh_size"],
                    "clean build and complete symbol sections required")
            fields = []
            rel = elf.get_section_by_name(".rela" + sec.name)
            if rel:
                for r in rel.iter_relocations():
                    sym = elf.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"])
                    name = sym.name or elf.get_section(sym["st_shndx"]).name.removeprefix(".text.")
                    fields.append(dict(offset=r["r_offset"], kind=r["r_info_type"], width=4,
                                       addend=r["r_addend"], symbol=name))
            result[s.name] = sec.data(), fields
    return result


def resolve(name, row):
    if name == "_rjem_sdallocx":
        return 9, 0x64DF4A0
    if "panic_in_cleanup" in name:
        return 9, 0x64DF4C0
    if name == "_Unwind_Resume":
        return 4, 0x63F0A50
    if "drop_in_place$LT$myinner..error..ActionError" in name:
        return 4, ERROR
    require(row and ("query_results..Nested" in name or "alloc..vec..Vec" in name), name)
    return 4, row


def place(code, fields, va, destinations):
    out = bytearray(code)
    for f, dest in zip(fields, destinations, strict=True):
        off = f["offset"]
        require(code[off:off+4] == bytes(4) and f["addend"] == -4, "unexpected relocation")
        struct.pack_into("<i", out, off, dest + f["addend"] - (va + off))
    return bytes(out)


def census(build):
    node = Image(Q["NODE"])
    model = Image(build / "release/query_results")
    syms = ELFFile(io.BytesIO(model.data)).get_section_by_name(".symtab")
    linked = {s.name: s["st_value"] for s in syms.iter_symbols()}
    objs = read_objects(build)
    query = json.loads((HERE.parent / "RE-015-node115-info-api-query-map/query-map.json").read_text())
    require(query["target_sha256"] == Q["SHA"], "query-map target")
    records, blob, helpers = [], bytearray(), {}
    for name, marker, row, group in CASES:
        arm, = [a for a in query["arms"] if a["name"] == name]
        closure, = arm["inner"][0]["wrappers"][0]["closures"]
        caller = int(closure["fde"], 16)
        calls = {va: [] for va in group}
        for ins in node.instructions(caller):
            if ins.mnemonic == "call" and ins.operands[0].type == Q["capstone"].CS_OP_IMM:
                dest = Q["direct"](ins)
                if dest in calls:
                    calls[dest].append(hex(ins.address))
        require(all(calls.values()), "missing closure xref")
        symbol, = [s for s in objs if "drop_in_place$LT$core..result..Result" in s
                   and marker in s and "ActionError" in s]
        code, fields = objs[symbol]
        src = linked[symbol]
        require(len(code) == len(model.code(src)), "model symbol size")
        targets = []
        for f in fields:
            k, target = resolve(f["symbol"], row)
            require(f["kind"] == k, "relocation type")
            targets.append(target)
            if target in (ERROR, row):
                probe = objs[f["symbol"]][0]
                helpers[hex(target)] = dict(symbol=f["symbol"], compiler_size=len(probe),
                                            compiler_sha256=sha(probe), frame=node.frame(target),
                                            node_sha256=sha(node.code(target)))
        require(targets.count(ERROR) == 1 and (row is None or row in targets), "cleanup roles")
        bodies = []
        for va in group:
            captured = node.code(va)
            node.instructions(va)
            raw = compare(code, captured, fields)
            candidate = place(code, fields, va, targets)
            require(candidate == captured, f"placement {va:#x}")
            require(candidate != node.read(va+1, len(code), ".text"), "shift accepted")
            for i in range(len(fields)):
                wrong = targets.copy()
                wrong[i] += 1
                require(place(code, fields, va, wrong) != captured, "wrong destination accepted")
            for i in range(len(code)):
                changed = bytearray(candidate)
                changed[i] ^= 1
                require(changed != captured, "corruption accepted")
            cfi = node.cfi(va)
            require(cfi.rstrip(b"\0") == model.cfi(src).rstrip(b"\0"), f"CFI {va:#x}")
            sites, table = node.sites(va)
            require((sites, table) == model.sites(src), f"LSDA {va:#x}")
            bodies.append(dict(frame=node.frame(va), calls=calls[va], target_sha256=sha(captured),
                               linked_sha256=sha(candidate), unplaced=raw, cfi_hex=cfi.hex(),
                               sites=sites, table_hex=table))
        records.append(dict(name=name, closure=hex(caller), symbol=symbol, compiler_hex=code.hex(),
                            fields=fields, destinations=[hex(t) for t in targets],
                            compiler_cfi=model.cfi(src).hex(), offset=len(blob), instances=bodies))
        blob.extend(place(code, fields, group[0], targets))
    sources = [HERE / s for s in ("Cargo.lock", "Cargo.toml", "src/main.rs")]
    sources += [BASE / "census.py", HERE.parent / "RE-015-node115-info-api-identity-batch-11/harness/myinner/src/error.rs"]
    doc = dict(target_sha256=Q["SHA"], records=records, excluded_helpers=helpers,
               sources={str(p.relative_to(Q["ROOT"])): sha(p.read_bytes()) for p in sources})
    return json.dumps(doc, indent=2, sort_keys=True) + "\n", bytes(blob)


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(Q["ROOT"]).as_posix()
    evidence, source = path + "/census.json", path + "/bodies.bin"
    windows = []
    for r in records:
        first = r["instances"][0]
        f = first["frame"]
        windows.append(dict(id=WINDOW_PREFIX + format(f["start"], "x"), component="info-api",
                            label=r["name"] + " result cleanup", target="node115",
                            start=f["start"], end=f["end"], target_body_sha256=first["target_sha256"],
                            evidence=evidence, source_kind="first-party clean-room rebuild",
                            boundary_basis="Complete #115 FDE, closure calls, rustc 1.95.0 symbol, CFI and LSDA",
                            source=dict(path=source, encoding="binary", offset=r["offset"],
                                        body_sha256=first["linked_sha256"])))
    return dict(windows=windows, evidence_sha256={source: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("build", type=Path)
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    report, bodies = census(args.build)
    for name, content in [("census.json", report.encode()), ("bodies.bin", bodies)]:
        if args.write:
            (HERE / name).write_bytes(content)
        require((HERE / name).read_bytes() == content, "replay drift: " + name)
        print(name, sha(content))
    print("node115", Q["SHA"])
    doc = json.loads(report)
    for r in doc["records"]:
        x = r["instances"][0]
        print(r["name"], hex(x["frame"]["start"]), x["unplaced"]["raw_equal_bytes"],
              "equal before placement,", x["unplaced"]["bytes"], "after,", len(r["fields"]), "fields")
    for va, h in doc["excluded_helpers"].items():
        print("excluded", va, "compiler", h["compiler_size"], "node", h["frame"]["end"]-int(va,16))
    print("5 windows,", len(bodies), "bytes. 10 peer instances excluded.")
