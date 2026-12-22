"""Static RE-009 comparison for 0x56183d0, the serde_json (PrettyFormatter, Vec writer) Serialize of the unit enum K.

K is the four-variant unit enum lrch, vs, hb, hbm of RE-009-node115-foundation-state-writer-inline-values, whose
probe left 0x56183d0 unmatched. This probe is that probe with two more write_value instances (String, and a Display
value written with collect_str). They give serde_json format_escaped_str_contents a second caller, so it stays out
of line and format_escaped_str is inlined into K::serialize. Helpers come from the two sibling RE-009 packets.
Nothing executes the node.
"""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-foundation-state-writer-inline-values"))
import inline
from inline import base, compare, mutations, operands, require, sha, Target

PROBE = HERE / "probe"
START = 0x56183D0
TWIN = 0x15A3AC0
TOKEN = "app..K$GT$9serialize"
STRINGS = (b"lrch", b"hbm", b"vs", b"hb")
CALLS = ("format_escaped_str_contents", "do_reserve_and_handle")


def size_of(target, va):
    return len(target.body(va))


def bind(target, start, native, fields, probe_sizes):
    decoded = operands(target.disassemble(start, native), start, start + len(native))
    require(set(decoded) == {r["offset"] for r, _, _ in fields}, "relocation offsets")
    rows, seen = [], {}
    for r, ref, data in fields:
        inst, va = decoded[r["offset"]]
        if r["kind"] == 9:
            va = target.relative[va]
        row = dict(offset=r["offset"], kind=r["kind"], instruction=hex(inst.address), source_symbol=ref,
                   destination=hex(va))
        call = [c for c in CALLS if c in ref]
        if call:
            key = call[0]
            require(seen.setdefault(key, va) == va, str(row))
            row["binding"] = key
            row["destination_bytes"] = size_of(target, va)
            row["probe_bytes"] = probe_sizes.get(ref)
            require(row["destination_bytes"] == row["probe_bytes"], str(row))
        elif data is not None:
            obj, index, pos = data
            text = [w for w in STRINGS if obj.read(index)[pos:pos + len(w)] == w and target.read(va, len(w)) == w]
            if text:
                row["rodata"] = text[0].decode()
                row["binding"] = "rodata"
            else:
                node_cases = [va + e - start for e in struct.unpack("<4i", target.read(va, 16))]
                mine = inline.table_cases(obj, index, pos)
                require(node_cases == mine, str(row))
                row["jump_table_case_offsets"] = [hex(c) for c in mine]
                row["binding"] = "jump_table"
        else:
            require(False, str(row))
        rows.append(row)
    require(len(set(seen.values())) == len(seen), "distinct callees")
    return rows


def audit(out, write):
    target = Target()
    print("node 115", sha(target.data))
    paths = base.build(out, 16, PROBE)
    found = inline.functions(paths, TOKEN)
    print("K serialize bodies", sorted((len(b), n) for n, b, _ in found))
    probe_sizes = {}
    for c in CALLS:
        for n, b, _ in inline.functions(paths, c):
            probe_sizes[n] = len(b)
    native = target.body(START)
    (name, body, fields), = [f for f in found if len(f[1]) == len(native)]
    relocs = [r for r, _, _ in fields]
    comparison = compare(body, native, relocs)
    require(comparison["relocation_qualified"], hex(START))
    mutations(target, START, body, native, relocs)
    links = bind(target, START, native, fields, probe_sizes)
    print(hex(START), len(native), {k: v for k, v in comparison.items() if not isinstance(v, list)})
    for row in links:
        print("  %4d kind %d %-28s %s %s" % (row["offset"], row["kind"], row["binding"], row["destination"],
                                             row.get("rodata", row.get("jump_table_case_offsets",
                                                                       row.get("destination_bytes", "")))))
    sites = [hex(s) for s in base.call_sites(target, START)]
    print("  call sites", sites)
    census = base.census(target, len(body), body, relocs)
    print("census", census)
    twin = dict(start=hex(TWIN), native_bytes=len(target.body(TWIN)),
                probe_bodies=sorted(len(b) for _, b, _ in found))
    print("unmatched twin", twin)
    record = dict(role="enum_json_serialize", symbol=name, start=START, end=START + len(native),
                  target_body_sha256=sha(native), source_offset=0, source_length=len(body),
                  source_body_sha256=sha(body), relocations=relocs, comparison=comparison, links=links,
                  call_sites=sites)
    result = dict(target_sha256=sha(target.data), records=[record], census=census, unmatched_twin=twin)
    for fname, data in (("bodies.bin", body), ("compiled.json", (json.dumps(result, indent=2) + "\n").encode())):
        path = HERE / fname
        if write:
            path.write_bytes(data)
        require(path.read_bytes() == data, fname)
        print(fname, sha(data))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    audit(args.out.resolve(), args.write)
