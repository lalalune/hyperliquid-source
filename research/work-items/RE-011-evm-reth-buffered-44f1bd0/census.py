"""RE-011 #3918. Buffered signed transaction envelope, MIT."""
import argparse
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
sys.path.insert(0, str(HERE.parent / "RE-011-evm-tx-collect-1768fe0"))
import census as tx

check = tx.check
START = 0x44F1BD0
TABLE = 0x7D0254
HARNESS = HERE.parent / "RE-011-i3918-evm-vec-envelope-2336410"
env = runpy.run_path(str(HARNESS / "verify.py"))
dispatch = env["dispatch"]
CALLS = dict(signature=0x3D42D10, reserve=0x43BD910, legacy=0x44ECC50, tx2930=0x44EDC30,
             tx1559=0x44ED5B0, tx4844=0x44EE010, tx7702=0x44EE730)
SITES = [0x44F1D68, 0x44F1F40, 0x44F1E58, 0x44F1ECC, 0x44F1DE0]


def measure(image, source):
    elf = dispatch.build(source)
    body, rels = dispatch.extract(elf, "envelope")
    obj = dict(hex=body.hex(), relocations=rels)
    c = tx.q.compare(image, START, obj)
    check(not c["unmasked_unequal_offsets"], "unmasked text")
    check(c["masked_bytes"] == 112 and len(rels) == 28, "mask")
    check(c["each_symbol_one_destination"] and c["distinct_symbols_distinct_destinations"], "bindings")
    check(c["data_literals_checked"] == c["data_literals_unequal"] == 2, "unplaced table")
    calls, tables = {}, set()
    for r in rels:
        sym = r["object_symbol"]
        dest, = c["symbol_to_target"][sym]
        check(r["width"] == 4 and r["addend"] == -4, "operand")
        if r["kind"] == 2:
            check(dest == hex(TABLE) and r["data"] == bytes(20).hex(), "table reference")
            tables.add(sym)
            continue
        site = START + r["offset"] - 1
        check(r["kind"] == 4 and image.read(site, 1) == b"\xe8", "direct call")
        if "RawVecInner" in sym and "do_reserve_and_handle" in sym:
            role = "reserve"
        else:
            role, = [k for k in CALLS if f"_ZN2tx{len(k)}{k}17h" in sym]
        check(dest == hex(CALLS[role]), "call binding")
        calls[hex(site)] = role
    check(len(calls) == 26 and calls["0x44f1c77"] == "signature" and
          list(calls.values()).count("reserve") == 20, "signature and reserve")
    table, = tables
    symbol = table.removeprefix(".rodata.")
    raw = image.read(TABLE, 20)
    labels = []
    for i, ((off, kind, sec, addend), name, site) in enumerate(zip(
            tx.relocations(elf, table), env["TAGS"], SITES, strict=True)):
        check(off == 4*i and kind == 2 and sec.name == ".text." + symbol, "table relocation")
        label = TABLE + struct.unpack_from("<i", raw, off)[0]
        check(START <= label == START + addend - off < site and calls[hex(site)] == name, "table label")
        labels.append(dict(tag=i, role=name, label=hex(label), site=hex(site), addend=addend))
    f = image.extent(START)
    callers = tx.v.callers(image, START)
    check("0x419360b" in callers, "collector")
    r = dict(start=START, end=f["end"], symbol=symbol, length=len(body), source_offset=0,
             source_body_sha256=tx.sha(body), comparison=c, relocations=rels,
             unwind=tx.unwind(elf, symbol, image, f), callers=callers, calls=calls,
             helpers={k: image.extent(a) for k, a in CALLS.items()},
             jump_table=dict(address=hex(TABLE), raw=raw.hex(), labels=labels))
    return dict(target_sha256=tx.v.TARGET_SHA, source_sha256=tx.sha(source.encode()), records=[r]), body


def probe_payloads(image):
    for packet in ["price-2331e60", "dynamic-23326f0"]:
        path = HERE.parent / ("RE-011-i3918-evm-vec-" + packet)
        obj = dispatch.build((path / "tx.rs").read_text(encoding="utf-8"))
        for row in json.loads((path / "records.json").read_bytes())["records"]:
            name = row["name"]
            start = CALLS[name]
            body, _ = dispatch.extract(obj, name)
            size = image.extent(start)["end"] - start
            check(size != len(body), "revisit payload")
            print("uncredited payload trial", hex(start), name, "built", len(body),
                  "target", size, "source sha256", tx.sha(body))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = tx.v.Image(tx.v.TARGET.read_bytes())
    print("RE-011 #3918 node #115", tx.v.TARGET_SHA)
    source = (HARNESS / "tx.rs").read_text(encoding="utf-8")
    result, body = measure(image, source)
    check(measure(image, source) == (result, body), "two builds")
    check(body == (HARNESS / "bodies.bin").read_bytes(), "same object as family A")
    r, = result["records"]
    c = r["comparison"]
    print("Two builds", hex(START), hex(r["end"]), c["raw_equal_bytes"], "/", len(body),
          "raw equal, masked", c["masked_bytes"], "unmasked differences", c["unmasked_unequal_offsets"])
    print("callers", r["callers"], "sites", r["calls"])
    print("table", r["jump_table"])
    for old, new, expected in [
        ("header(s, 2)", "header(s, 3)", "unmasked text"),
        ('"signature"', '"Signature"', "unmasked text"),
        ('variant(v, s, "Eip2930", tx2930),\n        Tx::Eip1559(v) => variant(v, s, "Eip1559", tx1559)',
         'variant(v, s, "Eip2930", tx1559),\n        Tx::Eip1559(v) => variant(v, s, "Eip1559", tx2930)',
         "call binding"),
    ]:
        check(old in source, "control absent")
        try:
            measure(image, source.replace(old, new))
        except ValueError as exc:
            check(str(exc) == expected, str(exc))
            print("reject", repr(new), str(exc))
        else:
            raise ValueError("accepted control")
    probe_payloads(image)
    for name, data in [("bodies.bin", body), ("census.json", (json.dumps(result, indent=2) + "\n").encode())]:
        if args.write:
            (HERE / name).write_bytes(data)
        check((HERE / name).read_bytes() == data, name + " drift")
        print(name, tx.sha(data))
