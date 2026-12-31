"""RE-009 #3923. Recompile the #115 history entry drops without executing any binary."""
import argparse
import json
from pathlib import Path
import struct
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "RE-009-node115-abci-round-outcome-map"
sys.path.insert(0, str(BASE))
import record as r
from record import ROOT, compare, require, sha

ENTRY = "drop_in_place$LT$entry..Entry$GT$17h"
ROWS = "drop_in_place$LT$entry..Rows$GT$17h"
TREE = "btree..map..BTreeMap$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h"
DRAIN = "10dying_next17h"
DROPS = (0x2782C30, 0x2DFF370)
CALLS = {
    0x2754C70: {0x2754DC0: DROPS[0], 0x2754DFF: DROPS[0], 0x2754E39: 0x2779400},
    0x2DD0070: {0x2DD0331: DROPS[1]},
    0x2DBE650: {0x2DBEB27: DROPS[1]},
}


def unit(folder, token, length=None):
    result, = [u for u in r.functions(folder, token) if length is None or len(u[2]) == length]
    return result


def unwind(t, start, obj, name, lsda_size=32, fde_nops=0):
    """Compare CIE/FDE after resolving their address fields and compare the complete LSDA."""
    eh = obj.read(obj.section(".eh_frame"))
    strings = obj.read(obj.links(obj.symtab)[0])
    refs = {}
    for p, info, add in struct.iter_unpack("<QQq", obj.read(obj.section(".rela.eh_frame"))):
        off, _, _, idx, _, _ = obj.symbols[info >> 32]
        refs[p] = (info & 0xffffffff, add, strings[off:strings.index(0, off)].decode()
                   if off else obj.secs[idx]["name"])
    pc, = [p for p, val in refs.items() if val == (2, 0, ".text." + name)]
    f = pc - 8
    c = f + 4 - struct.unpack_from("<I", eh, f + 4)[0]
    require(refs[c + 19] == (2, 0, "DW.ref.rust_eh_personality"), "personality relocation")
    require(refs[f + 17] == (2, 0, ".gcc_except_table." + name), "LSDA relocation")
    row = t.fdes[start]
    cie, fde, lsda = (row[k] for k in ("cie", "fde", "lsda"))
    def relative(at):
        return at + struct.unpack("<i", t.read(at, 4))[0]
    slot = relative(cie + 19)
    require(slot == 0x64EFA28 and t.relative[slot] == 0x5CAD7B0, "personality")
    require(fde + 4 - int.from_bytes(t.read(fde + 4, 4), "little") == cie
            and relative(fde + 8) == start and relative(fde + 17) == lsda, "target frame")
    def frame(offset, va, excluded):
        n = 4 + struct.unpack_from("<I", eh, offset)[0]
        src = eh[offset:offset+n]
        pad = fde_nops if va == fde else 0
        dst = t.read(va, n - pad)
        # An object FDE can end in extra DW_CFA_nop bytes. Check both
        # length fields and retain both records, including the padding.
        require(len(src) == n and int.from_bytes(dst[:4], "little") + 4 == n - pad
                and src[n-pad:] == bytes(pad), hex(va))
        require(all(x == y or i in excluded
                    for i, (x, y) in enumerate(zip(src[4:], dst[4:]), 4)), hex(va))
        return dict(va=hex(va), source=src.hex(), target=dst.hex())
    table = obj.read(obj.section(".gcc_except_table." + name))
    require(len(table) == lsda_size and table == t.read(lsda, len(table)), "LSDA")
    return dict(cie=frame(c, cie, range(19, 23)), fde=frame(f, fde, {*range(4, 12), *range(17, 21)}),
                lsda=hex(lsda), lsda_bytes=table.hex(), personality_slot=hex(slot),
                personality=hex(t.relative[slot]))


def audit(out, write):
    t = r.Target()
    print("RE-009 #3923 node #115", sha(t.data))
    plt, glob = r.imports(t), r.globs(t)
    src = HERE / "entry.rs"
    first, second, small = (out / d for d in ("first", "second", "two"))
    for dest in (first, second, small):
        r.build(src, dest, r.THIN if dest != small else ["-Ccodegen-units=2", "-Clto=thin"])
    entry = unit(first, ENTRY)
    require(entry[1:] == unit(second, ENTRY)[1:], "two-build difference")
    rows = unit(first, ROWS)
    addr, members = unit(first, TREE, 849), unit(first, TREE, 139)
    drain = unit(first, DRAIN)
    # Exact symbol equality distinguishes the two BTreeMap specializations.
    r.CODE = {0x246E590: ((addr[1],), True), 0x246E3A0: ((members[1],), False),
              0x2447F90: ((drain[1],), False)}
    xrefs = {}
    for a, sites in CALLS.items():
        for ins in t.disassemble(a, t.body(a)):
            if ins.address in sites:
                require(ins.mnemonic == "call" and ins.operands[0].imm == sites[ins.address], "xref")
                xrefs[hex(ins.address)] = [hex(a), ins.bytes.hex(), hex(sites[ins.address])]
    require(len(xrefs) == sum(map(len, CALLS.values())), "missing xref")
    print("verified calls", xrefs)
    def measure(a, u, match=True):
        obj, sym, body, fields = u
        native = t.body(a)
        require(len(body) == len(native), hex(a))
        rel = [f for f, _, _ in fields]
        metrics = compare(body, native, rel)
        require(metrics["relocation_qualified"] == match, hex(a))
        links = r.bind(t, plt, glob, a, native, obj, fields)
        if match:
            r.mutations(t, a, body, native, rel)
        print(hex(a), len(body), "bytes, raw", metrics["raw_equal_bytes"], "outside RELA",
              metrics["equal_non_relocation_bytes"], "/", metrics["non_relocation_bytes"],
              "fields", len(links))
        return dict(start=a, end=a+len(native), symbol=sym, source_offset=0,
                    source_length=len(body), source_body_sha256=sha(body), target_body_sha256=sha(native),
                    relocations=rel, links=links, comparison=metrics)
    records = []
    for a in DROPS:
        row = measure(a, entry)
        row["unwind"] = unwind(t, a, *entry[:2])
        records.append(row)
    require(records[0]["links"] != records[1]["links"] and
            [l["effective_va"] for l in records[0]["links"]] ==
            [l["effective_va"] for l in records[1]["links"]], "copies")
    print("two builds identical, both CFI programs and 32-byte LSDAs equal")
    helpers = [measure(0x2779400, rows), measure(0x246E3A0, members),
               measure(0x2447F90, unit(small, DRAIN)), measure(0x246E590, addr, False)]
    # A u64/u64 tree passes the parent. Reject it one level deeper.
    wrong = out / "entry.rs"
    wrong.write_text(src.read_text().replace("../RE-009-node115-abci-round-outcome-map",
                                             BASE.as_posix()).replace("Key = Address", "Key = u64")
                     .replace("Payload = ()", "Payload = u64"))
    r.build(wrong, out / "wrong", r.THIN)
    def score(folder, token, va):
        _, _, b, fields = unit(folder, token)
        return compare(b, t.body(va), [f for f, _, _ in fields])
    parent = score(out / "wrong", ENTRY, DROPS[0])
    require(parent["relocation_qualified"], "control should pass outer drop")
    r.build(wrong, out / "wrong2", ["-Ccodegen-units=2", "-Clto=thin"])
    child = score(out / "wrong2", DRAIN, 0x2447F90)
    require(not child["relocation_qualified"], "wrong rows accepted")
    print("u64/u64 control passes outer drop but fails drain:", child["equal_non_relocation_bytes"],
          "/", child["non_relocation_bytes"])
    print("opcode and destination corruption detected for all qualifying comparisons")
    data = dict(target_sha256=sha(t.data), xrefs=xrefs, records=records, helpers=helpers,
                wrong_tree=dict(parent=parent, drain=child))
    for name, payload in (("bodies.bin", entry[2]), ("compiled.json", (json.dumps(data, indent=2, sort_keys=True)+"\n").encode())):
        path = HERE / name
        if write:
            path.write_bytes(payload)
        require(path.read_bytes() == payload, name)
        print(name, sha(payload))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    (ROOT / "work").mkdir(exist_ok=True)
    with TemporaryDirectory(dir=ROOT / "work") as folder:
        audit(Path(folder), args.write)
