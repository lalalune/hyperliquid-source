"""Compare whole FDEs and verify the in-archive caller relationships for RE-009 #3910."""
from collections import Counter
import struct

from bindings import EDGES, PC, KEYS, TOKENS, decoded_fields, native, place
from extract import private, require

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BLOCK_SHA = "d4a13b317f86d44e5f540484576a5bc863dc258ffae32f009037473fb8bfa4b6"
RETAINED = {"route", "block", "key", "prefix", "concat", "key_drop", "journal", "io", "encode",
            "height_journal", "place_journal"}


def frame(record):
    return private.frame_from(record["unwind"])


def compare(image, label, obj):
    body = bytes.fromhex(obj["code"])
    a = PC[label]
    target = native(image, label)
    require(obj["body_sha256"] == private.digest(body) and obj["size"] == len(body), "body identity")
    require(obj["offset"] == 0 and obj["section"].startswith(".text."), "section")
    require(obj["symbols"] and obj["index"] > 0 and obj["file"].endswith(".rcgu.o"), "object identity")
    require(obj["unwind"]["range"] == len(body), f"compiled range {label}")
    mask = set()
    prev = -4
    for r in obj["relocations"]:
        off = r["offset"]
        require(prev + 4 <= off <= len(body) - 4 and r["width"] == 4 and r["kind"] in (2,4,9),
                f"malformed or overlapping fields {label}")
        require(body[off:off + 4] == bytes(4), f"nonzero RELA field {label}")
        mask.update(range(off, off + 4))
        prev = off
    raw = sum(x == y for x,y in zip(body,target))
    # Compare at the native offsets. Missing bytes are unequal and excess code
    # cannot qualify. Only compiler field positions inside the FDE are removed.
    outside = sum(x == y and i not in mask for i,(x,y) in enumerate(zip(body,target)))
    denominator = len(target) - sum(i < len(target) for i in mask)
    want = image.frame(a)
    obs = frame(obj)
    ins = list(private.MD.disasm(body, a))
    require(sum(i.size for i in ins) == len(body), f"decode {label}")
    return dict(start=hex(a), end=hex(a+len(target)), fde=hex(want["fde"]), native=len(target),
                native_sha256=private.digest(target), native_ins=len(list(private.MD.disasm(target, a))),
                compiler=len(body), compiler_sha256=obj["body_sha256"], compiler_ins=len(ins),
                rela=len(obj["relocations"]), equal_raw=raw, outside=outside, denominator=denominator,
                first_difference=next((hex(i) for i,(x,y) in enumerate(zip(body,target))
                                       if x != y and i not in mask), None),
                unwind=private.unwind.cause(obs, want), changed=private.unwind.differences(obs, want))


def graph(image, rows):
    require(rows.keys() == PC.keys(), "function set")
    require(rows["route"]["symbols"] == ["route"], "root")
    edges = []
    for src in PC:
        obj = rows[src]
        outgoing = [r for r in obj["relocations"] if "to" in r]
        require(Counter(r["to"] for r in outgoing) == EDGES.get(src, {}), f"edge multiset {src}")
        # Prove each recorded direct target exists in the native parent without
        # inferring a displacement or offset by aligning unequal bodies.
        calls = decoded_fields(native(image, src), PC[src])
        for dst, count in EDGES.get(src, {}).items():
            sites = [hex(site) for site, dest, kind in calls.values() if (kind,dest)==(4,PC[dst])]
            require(len(sites) == count, f"native references {src} {dst} {sites}")
            refs = [r for r in outgoing if r["to"] == dst]
            code = bytes.fromhex(obj["code"])
            for ref in refs:
                symbol, at = ref["symbol"], ref["offset"]
                dest = rows[dst]
                require(ref["definition"] == [dest["file"],dest["index"]], "wrong object or section")
                how = ref["resolution"]
                require(how in ("section","external") and
                        (how != "section" or obj["file"] == dest["file"]), "nonlocal section")
                require(symbol in rows[dst]["symbols"] and TOKENS[dst] in symbol,
                        f"child symbol {src} {dst}")
                require((ref["kind"],ref["addend"],ref["width"]) == (4,-4,4)
                        and at and code[at-1] == 232, "direct call")
            edges.append(dict(caller=src, child=dst, native_sites=sites,
                              compiler_offsets=[hex(r["offset"]-1) for r in refs]))
    # A shared symbol spelling does not merge STB_LOCAL definitions.
    for label in ("outer_drop", "inner_drop"):
        require(any("16BlockAndReceipts" in s for s in rows[label]["symbols"]), "row drop type")
    require(any("16BlockAndReceipts" in s and "14FallibleWriter" in s
                for s in rows["encode"]["symbols"]), "block encoder type")
    require(any("16BlockAndReceipts" in s and "Writer5writeTuyR" in s
                for s in rows["journal"]["symbols"]), "journal payload")
    require(any("16BlockAndReceipts" in s and "10serde_json" in s
                for s in rows["json"]["symbols"]), "line encoder type")
    for name, token in (("height_journal","11JournalHashuRy"), ("place_journal","5Place")):
        require(any(token in s for s in rows[name]["symbols"]), "typed journal payload")
    return edges


def data(image, rows):
    private.check_data(rows["submit"]["data"])
    def location(pc, label):
        d = rows[label]["data"]
        ref = d["file_ref"]
        require((ref["offset"], ref["kind"], ref["addend"]) == (0,1,0), "filename ABS64")
        path = d["path"].encode()
        rec = bytes.fromhex(d["location"])
        zero, length, line, col = struct.unpack("<QQII", rec)
        require((zero, length) == (0, len(path)), "compiler path length")
        offset = image._offset(".data.rel.ro", pc)
        old = image.data[offset:offset + 24]
        zero, n, row, column = struct.unpack("<QQII", old)
        require((zero,row,column) == (0,line,col), "native panic source")
        va = int(image.slots[pc], 16)
        at = image._offset(".rodata", va)
        name = image.data[at:at+n]
        expected = (label == "concat")
        require((path == name) == expected, "source path comparison")
        return dict(address=hex(pc), line=line, column=col, compiler_len=length, target_len=n,
                    target_path_sha256=private.digest(name), same_path=expected, same_record=old==rec)
    literals = rows["encode"]["data"]
    require(set(literals) == {str(k) for k in KEYS}, "field set")
    mismatches = [k for k,(_,name) in KEYS.items() if bytes.fromhex(literals[str(k)]) != name]
    def strings(row):
        wanted = {str(r["offset"]) for r in row["relocations"] if r["kind"] == 2}
        require(wanted == set(row["data"]), "JSON labels")
        return [bytes.fromhex(row["data"][k]) for k in sorted(wanted,key=int)]
    js = rows["json"]
    projected = strings(js)
    require(projected.pop() == b"}", "JSON closing brace")
    if "last" in js:
        tail = js["last"]
        code = bytes.fromhex(tail["code"])
        require(len(code) == tail["size"] and private.digest(code) == tail["body_sha256"],
                "JSON address writer")
        calls = [r for r in js["relocations"] if r["offset"] == tail["caller_offset"]]
        require(len(calls) == 1 and calls[0]["symbol"] in tail["symbols"]
                and "7address7Address" in calls[0]["symbol"], "JSON address writer call")
        projected.extend(strings(tail))
    require(projected == [bytes.fromhex(literals[str(k)]) for k in KEYS], "MessagePack and JSON labels")
    return dict(literal_errors=mismatches, json_fields=[s.decode() for s in projected],
                json_last_outlined="last" in js, concat=location(0x64BCAE8,"concat"),
                submit=location(0x64C0F18,"submit"))


def run_case(image, name, rows):
    checks = {label: compare(image,label,row) for label,row in rows.items()}
    edges = graph(image, rows)
    d = data(image, rows)
    expected = [196] if name in ("neg_label", "link_label") else []
    require(d["literal_errors"] == expected, f"literal mismatch in {name}")
    placed = {}
    for label, result in checks.items():
        if label not in RETAINED | {"submit"}:
            continue
        if result["compiler"] == result["native"] and result["outside"] == result["denominator"]:
            raw, records = place(image,label,rows[label])
            placed[label] = dict(placed_sha256=private.digest(raw), references=records)
    return dict(comparison=checks, linked=edges, data=d, placement=placed)
