"""Static #115 /info service future destructor comparison. No node execution."""
import argparse
import copy
import importlib.util
import json
from pathlib import Path
import re
import struct
import subprocess

def _strict_object_pairs_268_0134(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
HARNESS = HERE.parent / "RE-015-node115-info-api-identity-batch-11"
spec = importlib.util.spec_from_file_location("info_poll", HARNESS / "verify.py")
poll = importlib.util.module_from_spec(spec)
spec.loader.exec_module(poll)
require, sha = poll.require, poll.sha
START, END, TABLE, VTABLE = 0x29EBCA0, 0x29EBD83, 0x600A70, 0x6441E80
DROP = poll.batch9.task(r"Service\.\.handle")
TARGET = {"path": poll.NODE, "sha256": poll.SHA}
FIELDS = (17, 49, 62, 75, 88, 113, 128, 153, 184, 208, 223)


def sources():
    return {str((HARNESS / p).relative_to(ROOT)): sha((HARNESS / p).read_bytes()) for p in poll.SOURCES}


def layout(image, drop, resume):
    """Check that the two rebuilt symbols actually share a vtable."""
    names = subprocess.check_output(["nm", str(image)], text=True).splitlines()

    def address(symbol):
        matches = [int(line.split()[0], 16) for line in names if line.endswith(" " + symbol)]
        require(len(matches) == 1, "unique linked symbol")
        return matches[0]

    elf = image.read_bytes()
    sections = poll.batch9.sections(elf)
    rela = next(s for s in sections if s["name"] == ".rela.dyn")
    slots = {p: v for p, k, v in struct.iter_unpack("<QQq", elf[rela["offset"]:rela["offset"] + rela["size"]])
             if k == 8}
    destructor, method = address(drop), address(resume)
    tables = [p for p, v in slots.items() if v == destructor and slots.get(p + 24) == method]
    require(len(tables) == 1, "linked service vtable")
    slot = tables[0]
    section = next(s for s in sections if s["address"] <= slot < s["address"] + s["size"] and s["address"])
    return list(struct.unpack_from("<QQ", elf, section["offset"] + slot + 8 - section["address"]))


def jumps(obj, symbol):
    """Resolve the object table only against this function's own section."""
    text, _ = obj.section(".text." + symbol)
    table, data = obj.section(".rodata." + symbol)
    symbols = obj.section(".symtab")[1]
    require(len(data) == 224 and len(obj.relocations[table]) == 56, "table size")
    result = []
    for offset, info, addend in obj.relocations[table]:
        _, _, _, section, value, _ = struct.unpack_from("<IBBHQQ", symbols, 24 * (info >> 32))
        require(section == text and info & 0xffffffff == 2 and offset == 4 * len(result), "table relocation")
        result.append(value + addend - offset)
    return result


def generate(node, directory):
    _, resume, _, _ = poll.build(directory)
    found = []
    for path in sorted((directory / "release/deps").glob("mybin-*.o")):
        raw = path.read_bytes()
        if raw.startswith(b"\x7fELF"):
            found.extend((raw, names[0], bytes(code), rows) for names, code, rows in poll.object_functions(raw)
                         if re.fullmatch(DROP, names[0]))
    require(len(found) == 1, "one rustc service drop section")
    raw, symbol, body, rows = found[0]
    obj = poll.batch10.Object(raw)
    relocs = [dict(offset=o, kind=k, addend=a, width=4) for o, k, a in rows]
    target = node.read(START, END - START)
    row = dict(id=f"node115-info-api-i3921-{START:x}", start=START, end=END, source_offset=0,
               symbol=poll.batch9.numbered(symbol, {}), target_sha256=sha(target), source_body_sha256=sha(body),
               relocations=relocs, relocation_symbols=poll.batch9.relocation_symbols(raw, symbol, {}),
               destinations=[destination(target, r) for r in relocs], comparison=poll.compare(body, target, relocs),
               jumps=jumps(obj, symbol), layout=layout(directory / "release/mybin", symbol, resume),
               call_sites=poll.batch10.call_sites(obj.section(".gcc_except_table." + symbol)[1]))
    return dict(work_item=HERE.name, component="info-api", target=TARGET, sources=sources(), build=poll.BUILD,
                rustc=subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip(),
                records=[row]), body


def destination(target, r):
    return START + r["offset"] + 4 + struct.unpack_from("<i", target, r["offset"])[0]


def witnesses(node):
    # Independent poll edges provide the callee bindings for the cancellation path.
    doc = json.loads((HARNESS / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_268_0134)
    poll.check(doc, (HARNESS / "bodies.bin").read_bytes(), node)
    record = doc["records"][0]
    target = node.read(poll.START, poll.END - poll.START)
    edges = {poll.linked(target, r): s for r, s in zip(record["relocations"], record["relocation_symbols"])
             if r["kind"] == 4}
    frame = next(f for f in poll.batch10.eh_frame_records(node.data)[1] if f["start"] == START)
    slots = node.pointers()
    require((slots[VTABLE], slots[VTABLE + 24]) == (START, poll.START), "node drop/poll pair")
    return edges, poll.batch10.call_sites(node.read(frame["lsda"], 512))


def check(doc, body, node, witness):
    edges, pads = witness
    require(doc["target"] == TARGET and doc["sources"] == sources(), "target and source digests")
    require(len(doc["records"]) == 1, "one record")
    row = doc["records"][0]
    require((row["start"], row["end"], row["source_offset"]) == (START, END, 0)
            and node.fdes[START] == END, "complete FDE")
    target = node.read(START, END - START)
    require(sha(body) == row["source_body_sha256"] and sha(target) == row["target_sha256"], "body hashes")
    require(row["relocations"] == [dict(offset=o, kind=2 if o == 17 else 4, addend=-4, width=4)
                                   for o in FIELDS], "exact relocation fields")
    result = poll.compare(body, target, row["relocations"])
    require(result["relocation_qualified"] and result == row["comparison"], "code comparison")
    addresses = [destination(target, r) for r in row["relocations"]]
    require(addresses == row["destinations"] and addresses[0] == TABLE, "resolved addresses")
    symbols = row["relocation_symbols"]
    require(symbols == [".rodata." + row["symbol"]] + [edges[a] for a in addresses[1:]], "poll callee bindings")
    require(len(set(zip(symbols, addresses))) == len(set(symbols)) == len(set(addresses)) == 8, "bijection")
    require(row["jumps"] == [TABLE + x - START for x in struct.unpack("<56i", node.read(TABLE, 224))],
            "all 56 states")
    require(row["layout"] == list(struct.unpack("<QQ", node.read(VTABLE + 8, 16))), "future size and alignment")
    require(row["call_sites"] == pads, "landing pads")


def controls(doc, body, node, witness):
    def corrupt(row):
        row["relocation_symbols"][2], row["relocation_symbols"][3] = row["relocation_symbols"][3:1:-1]

    for label, change in (
        ("wrong extent", lambda r: r.update(end=END - 1)),
        ("moved relocation", lambda r: r["relocations"][0].update(offset=18)),
        ("swapped auction and combined", corrupt),
        ("merged symbols", lambda r: r["relocation_symbols"].__setitem__(2, r["relocation_symbols"][1])),
        ("wrong destination", lambda r: r["destinations"].__setitem__(1, START)),
        ("state 3 redirected", lambda r: r["jumps"].__setitem__(3, r["jumps"][4])),
        ("wrong layout", lambda r: r.update(layout=[488, 8])),
        ("lost landing pad", lambda r: r["call_sites"][1].__setitem__(2, 0)),
        ("changed state offset", None),
    ):
        bad, data = copy.deepcopy(doc), body
        row = bad["records"][0]
        if change:
            change(row)
        else:
            data = body[:4] + bytes([body[4] ^ 1]) + body[5:]
            row["source_body_sha256"] = sha(data)
        try:
            check(bad, data, node, witness)
        except ValueError:
            print("rejected", label)
        else:
            raise AssertionError(label)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--generate", action="store_true")
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    node = poll.Node()
    witness = witnesses(node)
    print(HERE.name, poll.SHA)
    records, binary = HERE / "records.json", HERE / "bodies.bin"
    if args.generate or args.rebuild:
        rebuilt = generate(node, ROOT / "work/target/info-api-service-drop")
        check(*rebuilt, node, witness)
        if args.generate:
            records.write_text(json.dumps(rebuilt[0], indent=2) + "\n")
            binary.write_bytes(rebuilt[1])
    doc, body = json.loads(records.read_text(), object_pairs_hook=_strict_object_pairs_268_0134), binary.read_bytes()
    check(doc, body, node, witness)
    if args.rebuild:
        require(rebuilt == (doc, body), "rebuild differs")
        print("rebuild identical", doc["rustc"])
    if args.self_test:
        controls(doc, body, node, witness)
    row = doc["records"][0]
    print(f"{START:#x}..{END:#x}", row["comparison"])
    print("destinations", [hex(a) for a in row["destinations"]])
    print("PASS 56 states, 4 LSDA rows, 496-byte future, 0 non-relocation differences")


if __name__ == "__main__":
    main()
