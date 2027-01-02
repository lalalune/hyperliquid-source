"""RE-004 #3908. Static comparison for the node #115 two-record scale operation."""
import io
import json
from hashlib import sha256
from pathlib import Path
import runpy
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")
HERE = Path(__file__).resolve().parent
base = runpy.run_path("research/work-items/RE-004-spot-product-115/verify.py")
u, d, objects, compare = (base[k] for k in ("u", "d", "objlib", "compare"))
START, DROP, FREE = 0x50ea210, 0x50eed70, 0x64df4a0
UNWRAP, BOUNDS, RESUME = 0x64df830, 0x64df620, 0x63f0a50
LOC_U, LOC_B = 0x64768d8, 0x6492f08
TABLE = 0x7cab68
POOLS = [0x451210, 0x450170, TABLE]
DEST = POOLS + [FREE]*2
DEST = DEST*2 + [LOC_U, UNWRAP]*2 + [LOC_B, BOUNDS]*2 + [DROP, DROP, RESUME]
SYMBOLS = {UNWRAP: "option13unwrap_failed", BOUNDS: "panicking18panic_bounds_check",
           FREE: "_rjem_sdallocx", RESUME: "_Unwind_Resume"}


def dependencies(f):
    rel = f.image.relative()
    for got, va in [(FREE, 0x635de30), (UNWRAP, 0x1680c10), (BOUNDS, 0x1680cbf)]:
        assert rel[got] == va
        print(hex(got), "RELATIVE", hex(va))
    for loc, line, column in [(LOC_U, 119, 33), (LOC_B, 590, 25)]:
        assert rel[loc] == 0x432b6f and f.read(rel[loc], 19) == b"l1/src/spot_meta.rs"
        assert struct.unpack("<QII", f.read(loc+8, 16)) == (19, line, column)
        print(hex(loc), "l1/src/spot_meta.rs", line, column)
    stub = f.read(RESUME, 6)
    assert stub[:2] == b"\xff\x25" and RESUME+6+struct.unpack_from("<i", stub, 2)[0] == 0x64ee178
    elf = ELFFile(io.BytesIO(f.image.blob))
    plt = elf.get_section_by_name(".rela.plt")
    entry, = [r for r in plt.iter_relocations() if r["r_offset"] == 0x64ee178]
    assert entry["r_info_type"] == 7 and entry["r_addend"] == 0
    assert elf.get_section(plt["sh_link"]).get_symbol(entry["r_info_sym"]).name == "_Unwind_Resume"
    caller = 0x51fa7a0
    assert f.get(caller)["size"] == 2915
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    ins = {a: (m, op) for a, _, m, op in cs.disasm_lite(f.read(caller, 2915), caller)}
    assert ins[0x51fa8cb] == ("lea", "rdi, [rsp + 0x708]")
    assert ins[0x51fa8d3] == ("lea", "rdx, [rsp + 0x40]")
    assert ins[0x51fa8de] == ("call", hex(START))
    print("caller", hex(caller), "0x51fa8de", *ins[0x51fa8de])
    values = struct.unpack("<256d", f.read(TABLE, 2048))
    value = 1.0
    for v in values:
        assert v == value
        value *= 10.0
    bad = sum(v != float(f"1e{i}") for i, v in enumerate(values))
    assert bad == 195
    print("table", hex(TABLE), "256 products, decimal parsing differs at", bad)


def location(obj, section):
    _, length, line, col = struct.unpack("<QQII", obj.data[section])
    (pos, kind, _, index, start, add), = objects.relocations(obj, section)
    assert (pos, kind) == (0, 1)
    if start + add < 0 or start + add + length > len(obj.data[obj.sections[index]["name"]]):
        raise ValueError('Location path outside section')
    path = obj.data[obj.sections[index]["name"]][start+add:start+add+length].decode()
    assert path == "l1/src/spot_meta.rs"
    return [path, line, col]


def extract(directory, f):
    rows = {}
    for path in directory.glob("libscale.scale.*.o"):
        obj = objects.Object(path.read_bytes())
        for sym, body, _, cie, cfi, lsda in u.object_frames(obj, {855, 95}):
            if sym == "convert":
                va, dest = START, DEST
            elif "drop_in_place" in sym and "scale..Rec$GT$" in sym:
                va, dest = DROP, [FREE]*2
            else:
                continue
            assert va not in rows
            rels, data = [], {}
            fields = objects.relocations(obj, ".text."+sym)
            for addr, (p, k, label, index, off, add) in zip(dest, fields, strict=True):
                assert add == -4 and body[p:p+4] == bytes(4)
                if addr in POOLS:
                    assert k == 2
                    n = 2048 if addr == TABLE else 16
                    src = obj.data[obj.sections[index]["name"]][off:off+n]
                    assert src == f.read(addr, n)
                    data[hex(addr)] = dict(size=n, sha256=sha256(src).hexdigest())
                elif addr in (LOC_U, LOC_B):
                    assert k == 2 and off == 0
                    src = location(obj, obj.sections[index]["name"])
                    text = (Path(__file__).parent / src[0]).read_text().splitlines()[src[1]-1]
                    assert (".unwrap()" if addr == LOC_U else "pairs     [i]") in text
                    want = ["l1/src/spot_meta.rs", 119, 33] if addr == LOC_U else ["l1/src/spot_meta.rs", 590, 25]
                    data[hex(addr)] = dict(source_location=src, target_location_equal=src == want)
                elif addr == DROP:
                    assert k == 4 and off == 0 and label == obj.sections[index]["name"]
                    data["cleanup"] = label
                else:
                    assert k == (4 if addr == RESUME else 9) and label.endswith(SYMBOLS[addr])
                rels.append(dict(offset=p, width=4, kind=k, symbol=label, addend=add))
            rows[va] = dict(symbol=sym, body=body.hex(), relocations=rels, destinations=dest,
                            cie=cie.hex(), cfi=cfi.hex(), lsda=lsda and lsda.hex(), data=data)
    assert rows[START]["data"]["cleanup"] == ".text."+rows[DROP]["symbol"]
    return rows


def placed(row, start):
    out = bytearray.fromhex(row["body"])
    for field, addr in zip(row["relocations"], row["destinations"], strict=True):
        p = field["offset"]
        struct.pack_into("<i", out, p, addr+field["addend"]-start-p)
    return out


def report(directory):
    f = u.Frames(d.read_target(d.NODE.read_bytes()))
    dependencies(f)
    rows = extract(directory/"first", f)
    assert rows == extract(directory/"second", f)
    for a, n, raw, padding in [(START, 855, 775, 4), (DROP, 95, 87, 0)]:
        row = rows[a]
        native = f.get(a)
        body, target = bytes.fromhex(row["body"]), f.read(a, n)
        assert native["size"] == len(body) == n
        lsda = row["lsda"] and bytes.fromhex(row["lsda"])
        assert u.compare(native, f.read, bytes.fromhex(row["cie"]), bytes.fromhex(row["cfi"]), lsda) == padding
        result = compare(body, target, row["relocations"])
        assert result["raw_equal_bytes"] == raw and result["relocation_qualified"]
        resolved = placed(row, a)
        assert resolved == target and placed(row, a+1) != target
        masked = 0
        for i in range(n):
            corrupt = bytearray(target)
            corrupt[i] ^= 1
            if compare(body, corrupt, row["relocations"])["relocation_qualified"]:
                masked += 1
                assert resolved != corrupt
        assert masked == len(row["relocations"])*4
        print(hex(a), "FDE", hex(native["fde"]), "raw", raw, "placed", n,
              "CFI extra nops", padding, "LSDA", hex(native["lsda"] or 0),
              "mutations rejected", n, "including masked", masked)
        row.update(start=a, end=a+n, fde=native["fde"], lsda_va=native["lsda"],
                   cfi_extra_nops=padding, source_body_sha256=sha256(body).hexdigest(),
                   target_body_sha256=sha256(target).hexdigest(), comparison=result)
    rows[START]["source_offset"] = 0
    return bytes.fromhex(rows[START]["body"]), dict(target_sha256=d.SHA, records=[rows[START]], cleanup=rows[DROP])


if __name__ == "__main__":
    print("RE-004 #115", d.SHA)
    blob, doc = report(Path(sys.argv[1]))
    for name, content in (("bodies.bin", blob), ("records.json", (json.dumps(doc, indent=2)+"\n").encode())):
        if sys.argv[2:] == ["--write"]:
            (HERE / name).write_bytes(content)
        assert (HERE / name).read_bytes() == content
        print(name, sha256(content).hexdigest())
