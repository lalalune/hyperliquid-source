"""RE-002 #3929. Infer Alloy dispatch tables from compiler addends before reading code."""
from pathlib import Path
import json
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, require
from elf_index import sections
from fde_extents import fde_extents

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ARCHIVE = HERE.parent / "RE-009-node115-archive-block-payloads"
REPORT = "936482febef34a13a3e563d002eabd7c5eb498a3738a66634f57e161e45d9bf1"
BODIES = "f8e9c531eac4a713118ee9314ea1014986f6387f10ed067a9ec720824d561948"


def inputs():
    report = (ARCHIVE / "records.json").read_bytes()
    source = (ARCHIVE / "rebuilt.hex").read_bytes()
    require(digest(report) == REPORT and digest(source) == BODIES, "compiler archive")
    doc = json.loads(report)
    require(doc["target_sha256"] == SHA, "archive identity")
    code = bytes.fromhex(source.decode())
    for row in doc["records"]:
        if row["type"] not in ("Header", "Withdrawal"):
            continue
        off = row["source_offset"]
        body = code[off:off+row["source_size"]]
        require(digest(body) == row["source_body_sha256"], "compiler digest")
        # Only section-relative data and compiler addends enter the plan.
        tables, literals = [], {}
        for field, ref in zip(row["relocations"], row["bindings"], strict=True):
            i = field["offset"]
            require(i == ref["offset"] and field["kind"] == 2 and body[i:i+4] == bytes(4), "PC32")
            if "jumps" in ref:
                start = ref["section_offset"]
                require(field["addend"] + 4 == start == 4*sum(map(len, tables)), "section offset")
                offsets = []
                for j, edge in enumerate(ref["jumps"]):
                    dest = edge["addend"] - 4*j
                    require(edge["offset"] == start+4*j and 0 <= dest < len(body), "case")
                    offsets.append(dest)
                tables.append(offsets)
            else:
                raw = bytes.fromhex(ref["literal_hex"])
                require(field["addend"] == -4 and len(raw) == 16, "vector")
                literals[i] = raw
        yield row["symbol"], body, row["relocations"], tables, literals


def alternative():
    packet = HERE.parent / "RE-002-node115-zforks-wave2-byte-matches"
    report = (packet / "records.json").read_bytes()
    blob = (packet / "bodies.bin").read_bytes()
    require(digest(report) == "b3f643823291f485f50fada6b8d3040aa80759934ef1a6b4316b8c290d7f3795"
            and digest(blob) == "20a6f0573c55034edf1852520f65e2d48d6efd59b377861e699575da3a92bac6",
            "wave 2 archive")
    row = json.loads(report)["records"][29]
    off = row["source_offset"]
    body = blob[off:off+row["size"]]
    require(digest(body) == row["source_body_sha256"] and row["crate"] == "alloy-consensus", "alternate")
    return row, body


def variants(symbol, body, fields, literals):
    result = [(symbol, body)]
    if literals:
        row, other = alternative()
        require(row["symbol"].split("17h")[0] == symbol.split("17h")[0] and len(body) == len(other)
                and row["relocations"] == [dict(f, width=4) for f in fields]
                and all(other[f["offset"]:f["offset"]+4] == bytes(4) for f in fields), "variant layout")
        result.append((row["symbol"], other))
    return result


def constants(ro, base, literals):
    result = {}
    for i, vector in literals.items():
        # Restrict the search to aligned vector constants.
        positions = []
        p = ro.find(vector)
        while p >= 0:
            if (base+p) % 16 == 0:
                positions.append(base+p)
            p = ro.find(vector, p+1)
        result[i] = positions
    if not result:
        return {}
    require(len(result[min(result)]) == 1, "anchor")
    anchor = result[min(result)][0]
    selected = {}
    for i, candidates in result.items():
        close = [x for x in candidates if abs(x-anchor) < 32768]
        require(len(close) == 1, "ambiguous vector")
        selected[i] = close[0]
    return selected


def table_bytes(a, base, tables):
    code = bytearray()
    for offsets in tables:
        b = base + len(code)
        code.extend(struct.pack(f"<{len(offsets)}i", *(a+x-b for x in offsets)))
    return bytes(code)


def find_tables(ro, base, starts, tables):
    require(base % 4 == 0, "table alignment")
    found = {}
    for i, (disp,) in enumerate(struct.iter_unpack("<i", ro[:len(ro)//4*4])):
        b = base + 4*i
        a = b + disp - tables[0][0]
        if a not in starts:
            continue
        if ro.startswith(table_bytes(a, b, tables), 4*i):
            require(a not in found, "ambiguous dispatch")
            found[a] = b
    return found


def place(body, fields, a, table, vectors):
    linked = bytearray(body)
    for field in fields:
        i = field["offset"]
        dest = vectors.get(i, table)
        struct.pack_into("<i", linked, i, dest + field["addend"] - a - i)
    return bytes(linked)


def replay():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(data) == SHA, "node digest")
    secs = {s["name"]: s for s in sections(data)}
    r, t = secs[".rodata"], secs[".text"]
    ro = data[r["offset"]:r["offset"]+r["size"]]
    frames = {f["start"]: f for f in fde_extents(data)[1] if f["section"] == ".text"}
    out, records = bytearray(), []
    for symbol, body, fields, tables, literals in inputs():
        starts = {a for a, f in frames.items() if f["end"]-a == len(body)}
        vectors = constants(ro, r["address"], literals)
        plans = find_tables(ro, r["address"], starts, tables)
        choices = variants(symbol, body, fields, literals)
        for a, b in sorted(plans.items()):
            attempts = [(sym, raw, place(raw, fields, a, b, vectors)) for sym, raw in choices]
            pos = t["offset"] + a - t["address"]
            target = data[pos:pos+len(body)]
            accepted = [trial for trial in attempts if trial[2] == target]
            require(len(accepted) == 1, f"nonunique placement at {a:#x}")
            selected, raw, linked = accepted[0]
            rejected = [dict(symbol=sym, linked_sha256=digest(image), comparison=compare(image, target, []))
                        for sym, _, image in attempts if sym != selected]
            before = compare(raw, target, fields)
            after = compare(linked, target, [])
            require(after["raw_equal"], f"prediction failed at {a:#x}")
            for f in fields:
                j = f["offset"]
                bad = dict(vectors)
                bad[j] = vectors.get(j, b) + 8
                require(place(raw, fields, a, b, bad) != target, "shift control")
            records.append(dict(start=a, end=a+len(body), fde=frames[a]["fde"], symbol=selected, rejected=rejected,
                                cases=list(map(len, tables)), table=b, vectors=vectors,
                                source_offset=len(out), source_body_sha256=digest(linked),
                                target_body_sha256=digest(target), compiler_sha256=digest(raw),
                                fields=fields, before=before, after=after))
            out.extend(linked)
    return bytes(out), dict(target_sha256=SHA, archive=REPORT, records=records)


if __name__ == "__main__":
    code, report = replay()
    for row in report["records"]:
        print(hex(row["start"]), hex(row["table"]), row["cases"],
              row["before"]["raw_equal_bytes"], "->", row["after"]["raw_equal_bytes"])
    for name, value in (("placed.bin", code), ("comparison.json", (json.dumps(report, indent=2, sort_keys=True)+"\n").encode())):
        path = HERE / name
        if sys.argv[1:] == ["--write"]:
            path.write_bytes(value)
        require(path.read_bytes() == value, name)
        print(digest(value), name)
