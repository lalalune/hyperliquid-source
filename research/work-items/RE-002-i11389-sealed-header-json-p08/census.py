#!/usr/bin/env python3
"""Compare the sealed-header JSON writer 0x2336090 of #115 with the harness build (3 codegen units).

census.py --write OUT [OUT2]   read OUT/all3 (and OUT2/all3, which must give the same body), write bodies.bin, census.json
census.py --control OUT N      print the comparison for OUT/allN (negative controls, nothing written)
census.py --register           write the window to research/byte-windows/fp-evm-sealed-header-p08.json
census.py                      verify census.json and bodies.bin against #115
"""
from hashlib import sha256
import io
import json
from pathlib import Path
import sys

from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, require  # noqa: E402

NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x2336090, 0x2336266
PATTERN = "SealedHeader$GT$9serialize"
SERDE_JSON_SER = b"/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/ser.rs"
SHARD = "research/byte-windows/fp-evm-sealed-header-p08.json"
WID = "node115-i11389-evm-sealed-header-json-2336090"
# Expected destination in #115 of each called symbol (read from the disassembly, see README).
CALLS = dict(
    serialize_key=0x26077C0, alloy_primitives4bits5serde=0x298C400, alloy_consensus5block6header=0x22DB3B0,
    end_object=0x232B070, do_reserve_and_handle=0x231E050)


def digest(b):
    return sha256(b).hexdigest()


def node():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(data) == NODE, "target digest")
    e = ELFFile(io.BytesIO(data))
    segs = [(s["p_vaddr"], s["p_offset"], s["p_filesz"]) for s in e.iter_segments() if s["p_type"] == "PT_LOAD"]

    dyn = dict((r["r_offset"], r["r_addend"]) for r in e.get_section_by_name(".rela.dyn").iter_relocations())

    def rd(va, n):
        if n is None:
            return dyn.get(va)
        for v, o, f in segs:
            if v <= va and va + n <= v + f:
                return data[o + va - v:o + va - v + n]
        raise SystemExit(f"unmapped {va:x}")
    return rd


def built(build):
    """The one SealedHeader::serialize body of the build with its relocations and their referenced bytes."""
    found = []
    for path in sorted((Path(build) / "release/deps").glob("*.o")):
        raw = path.read_bytes()
        if raw[:4] != b"\x7fELF":
            continue
        el = ELFFile(io.BytesIO(raw))
        symtab = el.get_section_by_name(".symtab")
        for s in symtab.iter_symbols():
            if s["st_info"]["type"] != "STT_FUNC" or not s["st_size"] or PATTERN not in s.name:
                continue
            lo, hi = s["st_value"], s["st_value"] + s["st_size"]
            body = el.get_section(s["st_shndx"]).data()[lo:hi]
            rels = []
            for rs in el.iter_sections():
                if not isinstance(rs, RelocationSection) or rs["sh_info"] != s["st_shndx"]:
                    continue
                for r in rs.iter_relocations():
                    if lo <= r["r_offset"] < hi:
                        t = symtab.get_symbol(r["r_info_sym"])
                        lit = None
                        if t["st_info"]["type"] == "STT_OBJECT" and t["st_shndx"] != "SHN_UNDEF":
                            ds = el.get_section(t["st_shndx"])
                            if ds["sh_type"] == "SHT_PROGBITS":
                                lit = ds.data()[t["st_value"]:t["st_value"] + t["st_size"]].hex()
                        rels.append(dict(offset=r["r_offset"] - lo, width=4, kind=r["r_info_type"],
                                         addend=r["r_addend"], symbol=t.name, literal=lit))
            found.append((path.name, s.name, body, sorted(rels, key=lambda r: r["offset"])))
    require(len(found) == 1, f"expected one {PATTERN} body, found {len(found)}")
    return found[0]


def destinations(rd, rels):
    """Destination in #115 of every relocation field: P + disp - addend."""
    out = []
    for r in rels:
        p = START + r["offset"]
        out.append(p + int.from_bytes(rd(p, 4), "little", signed=True) - r["addend"])
    return out


def check(rd, body, rels):
    target = rd(START, END - START)
    res = compare(body, target, [dict(offset=r["offset"], width=4, kind=r["kind"], addend=r["addend"]) for r in rels])
    dest = destinations(rd, rels)
    by_symbol = dict()
    for r, d in zip(rels, dest):
        by_symbol.setdefault(r["symbol"], set()).add(d)
    one_each = all(len(v) == 1 for v in by_symbol.values())
    distinct = len(set(min(v) for v in by_symbol.values())) == len(by_symbol)
    calls = dict()
    for r, d in zip(rels, dest):
        for k, want in CALLS.items():
            if k in r["symbol"]:
                calls[k] = [hex(d), d == want]
    literals = []
    for r, d in zip(rels, dest):
        if r["literal"]:
            src = bytes.fromhex(r["literal"])
            n = len(src)
            if n == 24 and src[:8] == bytes(8):
                # core::panic::Location: the path pointer is a data relocation; compare length, line, column and path.
                ptr, ln = rd(d, None), int.from_bytes(src[8:16], "little")
                literals.append(dict(symbol=r["symbol"], bytes=n, location=True, path=rd(ptr, ln).decode(),
                                     equal=rd(d, 24)[8:] == src[8:] and rd(ptr, ln) == SERDE_JSON_SER))
            else:
                literals.append(dict(symbol=r["symbol"], bytes=n, equal=rd(d, n).hex() == r["literal"]))
    return dict(bytes=len(body), relocation_qualified=res["relocation_qualified"], raw_equal_bytes=res["raw_equal_bytes"],
                fields=len(rels), one_destination_per_symbol=one_each, distinct_symbols_distinct_destinations=distinct,
                calls=calls, literals=literals)


def main(argv):
    rd = node()
    if argv[:1] == ["--control"]:
        obj, symbol, body, rels = built(Path(argv[1]) / f"all{argv[2]}")
        print(f"control all{argv[2]}:", len(body), "bytes (target", END - START, "bytes)")
        if len(body) == END - START:
            print(json.dumps(check(rd, body, rels)))
        return
    if argv[:1] == ["--write"]:
        runs = [built(Path(b) / "all3") for b in argv[1:]]
        require(all(r[2] == runs[0][2] and r[3] == runs[0][3] for r in runs), "builds differ")
        obj, symbol, body, rels = runs[0]
        require(len(body) == END - START, f"body is {len(body)} bytes, target {END - START}")
        res = check(rd, body, rels)
        (HERE / "bodies.bin").write_bytes(body)
        doc = dict(target_sha256=NODE, build="all3", records=[dict(
            id=WID, start=START, end=END, symbol=symbol, source_offset=0, source_body_sha256=digest(body),
            target_body_sha256=digest(rd(START, END - START)), raw_equal_bytes=res["raw_equal_bytes"],
            relocations=[dict(offset=r["offset"], width=4, kind=r["kind"], addend=r["addend"]) for r in rels],
            relocation_symbols=[r["symbol"] for r in rels], literals=[r["literal"] for r in rels], check=res)])
        (HERE / "census.json").write_text(json.dumps(doc, indent=1) + "\n")
        print(len(runs), "identical builds")
    doc = json.loads((HERE / "census.json").read_bytes())
    res = verify(rd, doc, (HERE / "bodies.bin").read_bytes())
    r = doc["records"][0]
    print("verified", hex(r["start"]), r["end"] - r["start"], "raw_equal", res["raw_equal_bytes"], "fields", res["fields"])
    print(json.dumps(res))
    if argv[:1] == ["--register"]:
        (ROOT / SHARD).write_text(json.dumps(dict(schema_version=1, windows=[window(doc)]), separators=(",", ":")) + "\n")
        print("wrote", SHARD)


def verify(rd, doc, body):
    """Fresh comparison of the stored body; raises ValueError unless it qualifies and equals the stored check."""
    r = doc["records"][0]
    require(digest(body) == r["source_body_sha256"], "bodies.bin digest")
    rels = [dict(rr, symbol=s, literal=l) for rr, s, l in zip(r["relocations"], r["relocation_symbols"], r["literals"])]
    res = check(rd, body, rels)
    require(res == r["check"], "stored check differs from a fresh comparison")
    require(res["relocation_qualified"] and res["one_destination_per_symbol"] and res["distinct_symbols_distinct_destinations"]
            and all(ok for _, ok in res["calls"].values()) and all(x["equal"] for x in res["literals"]), "qualification")
    return res


def window(doc):
    r = doc["records"][0]
    return dict(
        id=WID, label="evm sealed header JSON writer: derived Serialize for SealedHeader { hash: B256, header: "
        "alloy_consensus::Header } with serde_json PrettyFormatter into Vec<u8> (model name; caller 0x22eb100)",
        component="evm", target="node115", start=START, end=END, target_body_sha256=r["target_body_sha256"],
        source=dict(path=f"{REL}/bodies.bin", encoding="binary", offset=0, length=END - START,
                    body_sha256=r["source_body_sha256"]),
        source_kind="rustc 1.95.0 ThinLTO build (3 codegen units) of a derived serde struct over vendored alloy 2.1.1 and serde_json",
        boundary_basis="Complete .eh_frame .text FDE and complete compiler function",
        evidence=f"{REL}/census.json",
        relocations=dict(path=f"{REL}/census.json", pointer=["records", 0, "relocations"]))


if __name__ == "__main__":
    main(sys.argv[1:])
