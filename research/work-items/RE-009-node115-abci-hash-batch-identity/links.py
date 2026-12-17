"""Check native calls, locations and first-order evidence without executing the target."""
from collections import Counter
import csv
import json
import struct
import sys

from check import HERE, PREVIOUS, ROOT, Target, operands, require, sha
from byte_progress import compare, load_coverage


def table(path):
    with path.open() as src:
        return list(csv.DictReader(src, delimiter="\t"))


def location(target, address):
    if address not in target.relative or target.section(address)["name"] != ".data.rel.ro":
        return None
    length, line, column = struct.unpack("<QII", target.read(address+8, 16))
    if not (3 <= length <= 512 and 0 < line < 1000000 and 0 < column < 10000):
        return None
    ptr = target.relative[address]
    if target.section(ptr)["name"] != ".rodata":
        return None
    name = target.read(ptr, length)
    if not (name.endswith(b".rs") and all(32 <= b < 127 for b in name)):
        return None
    # Keep absolute build paths out of the exported records.
    return name.decode().split("/")[-1] + f":{line}:{column}"


def imports(target):
    """Follow PLT jmp [rip+disp32] through JUMP_SLOT and dynsym."""
    sections = {s["name"]:s for s in target.sections}

    def read(name):
        s = sections[name]
        return target.read(s["address"], s["size"])

    symbols, strings = read(".dynsym"), read(".dynstr")
    slots = {}
    for addr, info, _ in struct.iter_unpack("<QQq", read(".rela.plt")):
        if info & 0xffffffff == 7:
            index = struct.unpack_from("<I", symbols, 24 * (info >> 32))[0]
            slots[addr] = strings[index:strings.index(0,index)].decode()
    entries = {}
    section = sections[".plt"]
    for va in range(section["address"], section["address"] + section["size"], 16):
        insn = target.read(va, 6)
        if insn[:2] == b"\xff\x25":
            slot = va + 6 + int.from_bytes(insn[2:], "little", signed=True)
            if slot in slots:
                entries[va] = slots[slot]
    require(entries[0x63f0a50] == "_Unwind_Resume", "PLT mismatch")
    return entries


def edges(target, start):
    body = target.body(start)
    for insn, addr in operands(target.disassemble(start,body),start,start+len(body)).values():
        yield insn.mnemonic, addr, target.relative.get(addr,addr)


def audit(write):
    target = Target()
    plt = imports(target)
    config = json.loads((ROOT/"research/components.json").read_bytes())
    coverage = load_coverage(ROOT, "research/byte-windows.json", config["components"])
    windows = {w["start"]:w for w in coverage["windows"] + coverage.get("extent_mismatches",[])
               if w["target"] == "node115"}
    original = PREVIOUS/"ranges.tsv"
    require(sha(original.read_bytes()) == "7f6606cafc429bdd15d9368aa19b93ef1799ef11dd3ad97b5d02f1585766241d", "ranges drift")
    origins = table(original)
    records = json.loads((HERE/"compiled.json").read_bytes())["records"]
    core = json.loads((HERE/"core-compiled.json").read_bytes())["records"]
    source_sites = {int(r["start"],16) for r in origins if r["registry_id"] != "-"} | {r["start"] for r in records}
    diagnostic = {int(r["start"],16) for r in origins if r["diagnostic_role"] != "-"}
    require(len(source_sites) == 114 and len(diagnostic) == 41, "scope")
    for addr in source_sites:
        w = windows[addr]
        require(w["component"] == "abci" and "dependency" not in w and w["relocation_qualified"]
                and w["end"] == target.fdes[addr]["end"], hex(addr))
    for r in records + core:
        w = windows[r["start"]]
        require(w["end"] == r["end"] and w["target_body_sha256"] == r["target_body_sha256"]
                and w["relocation_qualified"], w["id"])
        # Recheck the published object itself. Later placements of advance and
        # the assertion helpers have different source hashes in the registry.
        blob = (HERE / ("core-bodies.bin" if r["project"] == "core" else "bodies.bin")).read_bytes()
        offset = r["source_offset"]
        source = blob[offset:offset+r["source_length"]]
        require(sha(source) == r["source_body_sha256"] and
                compare(source, target.body(r["start"]), r["relocations"]) == r["comparison"], w["id"])

    # The three second-order comparisons require callers within the
    # selected capture and collection paths, not merely similar standalone bodies.
    for caller, callee, mnemonic in ((0x26a21b0, 0x24a7c50, "lea"), (0x4e46090, 0x5616320, "lea"),
                                     (0x4e47350, 0x5616320, "lea"), (0x5b5c380, 0x5b0c670, "call"),
                                     (0x5b5c2d0, 0x5b0c670, "call")):
        require(any(op == mnemonic and dest == callee for op, _, dest in edges(target, caller)),
                hex(caller))
    require(windows[0x167fa70]["relocation_qualified"] and "9Formatter3pad" in windows[0x167fa70]["label"],
            "pad dependency")
    for sites in (source_sites, diagnostic, diagnostic & source_sites, diagnostic - source_sites):
        print(len(sites), "FDEs", sum(len(target.body(a)) for a in sites), "bytes")
    print("uncompared", " ".join(hex(a) for a in sorted(diagnostic - source_sites)))
    references = Counter()
    calls = Counter()
    # Self calls added explicitly by the probe are checked below.
    for start in sorted(source_sites | diagnostic):
        for mn, slot, dest in edges(target, start):
            references[slot] += 1
            if mn in ("call","jmp"):
                calls[slot] += 1

    # Pin the subset with a comparison as of this packet. Later unrelated
    # additions can supply new targets without invalidating this snapshot.
    out = HERE/"linked.tsv"
    if not write:
        require(sha(out.read_bytes()) == "6ed19994a12da927c3ebd2550eaee8663d8892f251f144fba57472ec1e2e94c1",
                "historical link snapshot changed")
    selected = None if write else {int(r["resolved"],16): r for r in table(out) if r["window"] != "-"}
    rows = ["effective\tresolved\treferences\tbranches\tsection\timport_or_location\twindow\tcomparison"]
    counts = Counter()
    for slot,n in sorted(references.items()):
        dest = target.relative.get(slot,slot)
        symbol = plt.get(dest) or location(target,slot) or "-"
        w = windows.get(dest) if selected is None or dest in selected else None
        mode = "-"
        if w:
            require(dest in target.fdes and w["end"] == target.fdes[dest]["end"], w["id"])
            mode = ("extent-mismatch" if "status" in w else "raw" if w["raw_equal"]
                    else "qualified" if w["relocation_qualified"] else "different")
            if selected is not None:
                # The ID and level describe this historical snapshot. Require
                # every destination to retain at least its original comparison.
                old = selected[dest]
                require(mode == old["comparison"] or (mode == "raw" and old["comparison"] == "qualified"),
                        f"lost destination comparison at {dest:#x}")
                mode = old["comparison"]
                w = dict(w, id=old["window"])
            counts["slots "+mode] += 1
            counts["branch sites "+mode] += calls[slot]
        counts["branches"] += calls[slot]
        if dest in plt:
            counts["import branches"] += calls[slot]
        rows.append("\t".join(map(str, (hex(slot),hex(dest),n,calls[slot],target.section(slot)["name"],
                                       symbol,w["id"] if w else "-",mode))))
    blob = ("\n".join(rows)+"\n").encode()
    if write:
        out.write_bytes(blob)
    require(blob == out.read_bytes(), "linked references changed")
    print("nonlocal fields",sum(references.values()),"slots",len(references),dict(counts))
    print("linked.tsv",sha(blob))

    # Check the source symbol selected by each relocation separately from
    # checking its offset. Never equate an arbitrary registered destination
    # with the intended callee solely because the target address matches.
    names = {r["start"]: r["symbol"] for r in records + core}
    links = Counter()
    for r in records:
        for x in r["links"]:
            slot, dest = int(x["effective_va"],16), int(x["resolved_va"],16)
            name = x["source_symbol"]
            require(target.relative.get(slot,slot) == dest, hex(slot))
            if dest in names:
                require(names[dest] == name, name)
                links["selected callee"] += 1
            elif dest in plt:
                require(plt[dest] == name, name)
                links["import"] += 1
            elif "equal_constant" in x:
                data = bytes.fromhex(x["equal_constant"])
                require(target.read(slot,len(data)) == data, name)
                links["identical constant"] += 1
            elif slot in (0x644d5c0,0x64aa290,0x642d368):
                wanted = "state.rs:340:21" if slot == 0x642d368 else "abci_hash.rs:28:37"
                require(location(target,slot) == wanted, hex(slot))
                links["target location"] += 1
            elif dest in (0x5c842e0,0x5c84210,0x1680cab,0x635de30):
                dep = windows[dest]
                require(dep["relocation_qualified"] and name.split(".llvm.")[0] in dep["label"], name)
                links["qualified dependency"] += 1
            else:
                links["unestablished callee"] += 1
    print("selected relocation links",dict(links))


if __name__ == "__main__":
    audit(sys.argv[1:] == ["--write"])
