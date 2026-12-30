"""Static x86-64 node #115 replay and extraction for the local Hip3 clone."""

import argparse
from collections import Counter
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, require
import unwind_compare_115 as unwind

# Share the checked x86 operand decoder, raw ELF readers and peer evidence replay.
# During isolated development the peer packet can live in a second worktree.
PEER = Path(os.environ.get("CLONE_PACKET", HERE.parent / "RE-005-i3912-clone-wire"))
spec = importlib.util.spec_from_file_location("hip3_other_instance", PEER / "check.py")
peer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(peer)
peer.ROOT = ROOT
peer.HERE = HERE
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
HIP, ACTION = 0x5201F30, 0x51F5970
OTHER, OTHER_ACTION = 0x5B58140, 0x5B3EA20
HIP_SYMBOL, ACTION_SYMBOL = peer.MODELS[OTHER][0], peer.MODELS[OTHER_ACTION][0]
MODELS = {
    HIP: (HIP_SYMBOL, 6304), ACTION: (ACTION_SYMBOL, 4942),
    OTHER: (HIP_SYMBOL, 6219), OTHER_ACTION: (ACTION_SYMBOL, 4898),
}
peer.TABLES.update({HIP: [(0x91DFB4, 18), (0x91DFFC, 7)], ACTION: [(0x91DD90, 92)]})
EDGES = {ACTION: (0x127C, HIP, 0x51F6BE1), OTHER_ACTION: (0x1250, OTHER, 0x5B3FC65)}
MISSES = {0x5842570: (1210, 1055), 0x58310C0: (921, 1064), 0x5831460: (1162, 1016)}
FRAME_KEYS = (*unwind.FIELDS, "sites", "filters")
SHARD = ROOT / "research/byte-windows/rust-core-p08-hip3-deploy-clone.json"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def historical():
    """Accept the original registry entry or that whole entry underneath its replacement."""
    (w,) = json.loads(SHARD.read_text(encoding="utf-8"))["windows"]
    old = w
    while "prior_candidate" in old:
        old = old["prior_candidate"]
    require(sha(json.dumps(old, sort_keys=True).encode()) ==
            "886a51a3f7a3915567b08914c12d5623b45ee8367c08b8798087079caaed7516", "prior window")
    require(sha((ROOT / old["source"]["path"]).read_bytes()) == old["source"]["body_sha256"]
            and sha((ROOT / old["evidence"]).read_bytes()) ==
            "10ec384f2b9806959e57e297c000a3e6c5c292799a5555d11441be8a2fdab622", "p08 source")
    return old


def frame(f):
    # Keep every byte of the CFA program, including padding, and every LSDA call site.
    return json.loads(json.dumps({k: f[k] for k in FRAME_KEYS}, default=bytes.hex))


def unique(seq, what):
    seq = list(seq)
    require(len(seq) == 1, f"expected one {what}, found {len(seq)}")
    return seq[0]


def definition(caller, row, compiled):
    """Follow the symbol index, not just its string. Three local bodies can share a name."""
    _, obj, sec, _, _ = caller
    kind, sym, add = obj.relocations(sec)[row["offset"]]
    _, stype, section, value, size = obj.syms[sym]
    require(kind == 4 and add == -4, "direct relocation")
    choices = (f for f in compiled if f[0] == row["symbol"] and
               (not section or (obj is f[1] and f[2:4] == (section, value)
                                and (stype == 3 or f[4] == size))))
    return unique(choices, row["symbol"])


def linked_entry(linked, fn):
    name, _, _, _, length = fn
    return unique((va for sym, kind, va in linked._symtab(".symtab", ".strtab")
                   if kind == 2 and name == sym and va in linked.fdes
                   and linked.fdes[va]["end"] == va + length), "linked instance")


def decode(va, data):
    refs, addresses = peer.decoded(va, data)
    # Recursion in BTreeMap::clone_subtree uses a PLT32 even for a self call.
    for i in peer.CS.disasm(data, va):
        if i.mnemonic == "call" and i.imm_size == 4 and i.operands[0].imm == va:
            refs[i.address + i.imm_offset - va] = i, va
    return refs, addresses


def link_check(linked, va, fn):
    """An independent link of the same objects must select this exact body."""
    require(linked.names[va] == fn[0] and linked.fdes[va]["end"] == va + fn[4], "linked symbol")
    code, rows = peer.whole(fn)
    data = peer.text(linked, va)
    require(compare(code, data, rows)["relocation_qualified"], "linked body")
    refs, _ = decode(va, data)
    require({r["offset"] for r in rows} == set(refs), "linked operand set")
    return refs


def imported(linked, slot, section, kind):
    s = linked.secs[section]
    data = linked.data[s["offset"]:s["offset"] + s["size"]]
    info, add = unique(((info, add) for at, info, add in struct.iter_unpack("<QQq", data)
                        if at == slot), "import binding")
    require(info & 0xFFFFFFFF == kind and add == 0, "import relocation")
    return list(linked._symtab(".dynsym", ".dynstr"))[info >> 32][0]


def check_binding(linked, dest, row):
    if row["kind"] == 9:
        symbol = (imported(linked, dest, ".rela.dyn", 6) if row["symbol"] == "memcpy"
                  else linked.slots[dest])
        require(symbol == row["symbol"], "linked GOT binding")
    elif row["kind"] == 4:
        thunk = peer.read(linked, ".plt", dest, 6)
        slot = dest + 6 + struct.unpack_from("<i", thunk, 2)[0]
        require(thunk[:2] == b"\xff\x25" and imported(linked, slot, ".rela.plt", 7)
                == row["symbol"] == "_Unwind_Resume", "linked unwind binding")


def literal(fn, row, objects):
    """Return the unlinked literal or Rust Location, following its path relocation."""
    _, obj, section, _, _ = fn
    _, index, add = obj.relocations(section)[row["offset"]]
    _, typ, sec, value, size = obj.syms[index]
    require(add == -4, "literal addend")
    if not sec:
        obj, sec, value, size = unique(
            ((unit, s, off, n) for unit in objects for name, _, s, off, n in unit.syms
             if s and unit.text(name) == row["symbol"]), "cross-unit literal")
    elif typ == 3:
        size = len(obj.section(sec))
    raw = obj.section(sec)[value:value + size]
    require(len(raw) == size > 0, "data definition")
    if not obj.relocations(sec):
        return dict(text=raw.decode())
    require(raw[:8] == bytes(8) and size == 24, "Location extent")
    kind, sym, add = obj.relocations(sec)[value]
    _, _, target, pos, _ = obj.syms[sym]
    length, line, column = struct.unpack_from("<QII", raw, 8)
    path = obj.section(target)[pos + add:pos + add + length]
    require(kind == 1 and len(path) == length, "Location path")
    return dict(path=path.decode(), line=line, column=column)


def extract(t, directory):
    release = directory / "build/release"
    paths = sorted((release / "deps").glob("wave7_action_traits-*.wave7_action_traits.*.rcgu.o"))
    require(len(paths) == 4, "four unlinked binary crate units")
    objects = [unwind.Object(p.read_bytes()) for p in paths]
    compiled = list(peer.functions(objects))
    linked = unwind.Image((release / "wave7-action-traits").read_bytes())
    by_start = {start: unique((f for f in compiled if pattern in f[0] and n == f[4]), hex(start))
                for start, (pattern, n) in MODELS.items()}
    linked_va = {k: linked_entry(linked, fn) for k, fn in by_start.items()}
    direct = {}
    blob = bytearray()
    literals = {}
    records = []

    def collect(start, fn):
        name, obj, sec, offset, n = fn
        code, rows = peer.whole(fn)
        data = peer.text(t, start)
        r = dict(start=start, end=start + len(data), fde=t.fdes[start]["fde"], symbol=name,
                 source_offset=len(blob), source_length=n, source_body_sha256=sha(code),
                 target_body_sha256=sha(data), unwind=frame(obj.frame(sec, offset)), relocations=rows)
        records.append(r)
        blob.extend(code)
        if start in MISSES:
            return
        refs, _ = decode(start, data)
        r["comparison"] = compare(code, data, rows)
        if start in MODELS:
            lrefs = link_check(linked, linked_va[start], fn)
        for row in rows:
            off = row["offset"]
            i, dest = refs[off]
            row.update(instruction=i.address, target=dest)
            if start in EDGES and off == EDGES[start][0]:
                child = EDGES[start][1]
                require(definition(fn, row, compiled) == by_start[child] and
                        lrefs[off][1] == linked_va[child], "wrong Hip3 instance")
            if row["kind"] == 2 and not row["symbol"].startswith(".rodata."):
                item = literal(fn, row, objects)
                require(literals.setdefault(hex(dest), item) == item, "inconsistent literal")
            if start != HIP:
                continue
            if row["kind"] == 4 and dest != peer.UNWIND:
                helper = definition(fn, row, compiled)
                pair = (helper, lrefs[off][1])
                require(direct.setdefault(dest, pair) == pair, "mixed definitions")
            elif row["kind"] in (4, 9):
                check_binding(linked, lrefs[off][1], row)
                if row["kind"] == 9:
                    row["binding"] = t.bindings[dest]
        if start in MODELS:
            tables = peer.switches(t, start, fn, rows)
            r["switches"] = tables
            # The captured and independently linked arrays must use the same in-function offsets.
            fields = [row for row in rows if row["kind"] == 2 and row["target"] != peer.LOCATION]
            for row, table in zip(fields, tables, strict=True):
                labels = [linked_va[start] + x - start for x in table["entries"]]
                require(peer.table_matches(linked, lrefs[row["offset"]][1], labels, set(labels)),
                        "linked jump table")

    for start, fn in by_start.items():
        collect(start, fn)
    for dest, (helper, linked_dest) in sorted(direct.items()):
        link_check(linked, linked_dest, helper)
        collect(dest, helper)
    return dict(target_sha256=SHA, records=records, literals=literals,
                prior_candidate=historical()), bytes(blob)

def check_references(t, local, helpers, literals):
    rows = local["relocations"]
    require(Counter(row["kind"] for row in rows) == {2: 6, 4: 33, 9: 78}, "local RELA classes")
    got, direct, panic = set(), set(), []
    for row in rows:
        dest, name = row["target"], row["symbol"]
        if row["kind"] == 4 and dest != peer.UNWIND:
            require(dest in helpers and name == helpers[dest]["symbol"], "callee binding")
            direct.add(dest)
        elif row["kind"] == 4:
            require(name == "_Unwind_Resume", "unwind symbol")
        elif row["kind"] == 9:
            require(dest in peer.SLOTS and row["binding"] == t.bindings[dest]
                    and peer.SLOTS[dest][0] in name, "dynamic binding")
            got.add(dest)
        elif dest == peer.LOCATION:
            require(name.startswith("anon."), "Location symbol")
            panic.append(row["offset"])
        else:
            require(name == ".rodata." + local["symbol"] and dest in (0x91DFB4, 0x91DFFC),
                    "switch operand")
    require(got == set(peer.SLOTS) and direct == set(helpers), "missing referent")
    require(panic == [0x15C5, 0x15D2, 0x15E4, 0x15F6], "panic sites")
    expected = {0x64A3EB8, 0x64A3EA0, 0x649A4C8, 0x649A4E0, 0x649A4B0, 0x649A4F8, 0x9133AB, 0x4585C0}
    require(set(literals) == {hex(va) for va in expected}, "literal set")
    for dest in expected:
        item = literals[hex(dest)]
        if "text" in item:
            text = item["text"].encode()
            require(peer.read(t, ".rodata", dest, len(text)) == text, "assertion text")
        else:
            path = item["path"].encode()
            pointer = int(t.slots[dest], 16)
            require(peer.read(t, ".rodata", pointer, len(path)) == path
                    and peer.read(t, ".data.rel.ro", dest + 8, 16)
                    == struct.pack("<QII", len(path), item["line"], item["column"]), "Location data")


def switches(t, record, addresses, controls):
    start = record["start"]
    tables = record["switches"]
    require([(x["base"], len(x["entries"])) for x in tables] == peer.TABLES[start], "switch sizes")
    for table in tables:
        base, entries = table["base"], table["entries"]
        require(peer.table_matches(t, base, entries, addresses), "switch entries")
        if controls and start == HIP:
            for i, entry in enumerate(entries):
                bad = entries.copy()
                bad[i] = next(x for x in entries if x != entry)
                require(not peer.table_matches(t, base, bad, addresses), "missed table edit")


def mutations(data, source, rows, refs):
    # The cleanup whose wrong code generation made the previous candidate eight bytes short.
    changed = bytearray(data)
    changed[0x17DB] ^= 1
    require(not compare(source, changed, rows)["relocation_qualified"], "missed cleanup opcode")
    for row in rows:
        off = row["offset"]
        i, _ = refs[off]
        changed = bytearray(data)
        changed[off] ^= 1
        require(compare(source, changed, rows)["relocation_qualified"], "control outside RELA")
        pos = i.address - HIP
        alt = list(peer.CS.disasm(changed[pos:pos + i.size], i.address))
        edited = peer.operands(alt, HIP, HIP + len(data))
        require(off in edited, "lost operand")
        try:
            peer.place(source, rows, {**refs, **edited})
        except ValueError as err:
            require("redirected operand" in str(err), "unexpected control error")
        else:
            raise ValueError("missed operand redirection")


def verify(t, evidence, blob, controls=False):
    require(peer.SHA == SHA == evidence["target_sha256"], "target digest")
    require(evidence["prior_candidate"] == historical(), "different prior evidence")
    records = evidence["records"]
    by_start = {r["start"]: r for r in records}
    require(len(records) == len(by_start) == 23 and list(by_start)[:4] == list(MODELS), "record set")
    helpers = {k: r for k, r in by_start.items() if k not in MODELS}
    require(MISSES.keys() <= helpers.keys(), "missing VecDeque results")
    check_references(t, by_start[HIP], helpers, evidence["literals"])
    previous = json.loads((PEER / "records.json").read_text(encoding="utf-8"))
    peer_code = (PEER / "bodies.bin").read_bytes()
    cursor = 0
    for start, r in by_start.items():
        data = peer.text(t, start)
        n = r["source_length"]
        require(r["source_offset"] == cursor and n > 0, "source span")
        source = blob[cursor:cursor + n]
        cursor += n
        require(len(source) == n and sha(source) == r["source_body_sha256"], "source digest")
        require(r["end"] == t.fdes[start]["end"] and r["fde"] == t.fdes[start]["fde"]
                and sha(data) == r["target_body_sha256"], "target extent or digest")
        if start in MODELS:
            pattern, size = MODELS[start]
            require(pattern in r["symbol"] and n == size, "selected function")
        if start in (OTHER, OTHER_ACTION):
            old = unique((o for o in previous["records"] if o["start"] == start), "alternate instance")
            off = old["source_offset"]
            require(source == peer_code[off:off + n] and sha(source) == old["source_body_sha256"],
                    "different alternate instance")
        if start in MISSES:
            require((len(data), n) == MISSES[start] and "VecDeque" in r["symbol"]
                    and "comparison" not in r and r["unwind"]["range"] == n, "negative helper")
            continue
        require(frame(t.frame(start)) == r["unwind"], "different CFI or LSDA")
        rows = r["relocations"]
        refs, addresses = decode(start, data)
        stats = compare(source, data, rows)
        require(stats["relocation_qualified"] and stats == r["comparison"], "comparison")
        require(peer.place(source, rows, refs) == data, "field placement")
        for row in rows:
            instr, dest = refs[row["offset"]]
            kind = (4 if instr.imm_size == 4 else 9) if instr.mnemonic in ("call", "jmp") else 2
            if instr.mnemonic == "mov" and dest == 0x64DF4A0:
                kind = 9  # Load the allocator slot once in the L1Map destructor.
            addend = 68 if dest in (0x91DFFC, 0x93DF40) else -4
            require((row["kind"], row["width"], row["addend"]) == (kind, 4, addend), "RELA encoding")
        if start in MODELS:
            switches(t, r, addresses, controls)
        if start in EDGES:
            off, callee, arm = EDGES[start]
            edge = unique((x for x in rows if x["offset"] == off), "Hip3 edge")
            require(edge["target"] == callee and edge["symbol"] == by_start[callee]["symbol"]
                    and r["switches"][0]["entries"][0xCA - 0x86] == arm, "caller arm")
        if start == HIP:
            require(len(addresses) == 1331 and len(r["unwind"]["sites"]) == 36
                    and len(bytes.fromhex(r["unwind"]["lsda"])) == 225
                    and stats["raw_equal_bytes"] == 5864 and stats["non_relocation_bytes"] == 5836,
                    "local extent")
            for a, length, pad, _ in r["unwind"]["sites"]:
                require(start + a in addresses and start + a + length in addresses | {r["end"]}
                        and (not pad or start + pad in addresses), "LSDA boundary")
            if controls:
                mutations(data, source, rows, refs)
    require(cursor == len(blob), "trailing bytes")
    peer.peer_checks(t)
    print("0x5201f30..0x52037d0: 5864/6304 raw, 5836/5836 outside 117 RELA, 6304/6304 after placement")
    print("Exact CIE, CFA, personality and 225-byte LSDA (36 sites). 25 local switch entries.")
    print("Local direct helpers: 16 matching bodies and frames, 3 unequal VecDeque bodies.")
    print("Both Action callers and the 6219-byte Hip3 sibling are context. One replacement only.")
    if controls:
        print("Rejected one cleanup opcode change, 117 redirected fields and 25 redirected entries.")


def candidate(evidence):
    r = evidence["records"][0]
    previous = evidence["prior_candidate"]
    prefix = HERE.relative_to(ROOT).as_posix()
    path = prefix + "/records.json"
    row = dict(id=previous["id"], start=HIP, end=r["end"], target="node115", component="action-wire",
               label="Hip3DeployAction::clone, local Action::clone arm 0xca at 0x51f5970",
               source_kind="first-party clean-room rebuild", evidence=path,
               boundary_basis="Complete #115 FDE and whole rustc 1.95.0 STT_FUNC agree outside 117 RELA",
               target_body_sha256=r["target_body_sha256"],
               source=dict(path=prefix + "/bodies.bin", encoding="binary", offset=r["source_offset"],
                           length=r["source_length"], body_sha256=r["source_body_sha256"]),
               relocations=dict(path=path, pointer=["records", 0, "relocations"]), prior_candidate=previous)
    return dict(schema_version=1, windows=[row])


def normalized(evidence):
    result = peer.normalized(evidence)
    # Rust may assign different hashes and anonymous ordinals in separate directories.
    # Only change the comparison label after resolving its actual bytes and pointer.
    for r in result["records"]:
        for field in r["relocations"]:
            dest = field.get("target")
            if dest is not None and hex(dest) in result["literals"]:
                require(re.fullmatch(r"anon\.\d+|rel\.ro\.\.Lanon\.[a-f0-9]{32}\.\d+",
                                     field["symbol"]) is not None, "literal label")
                field["symbol"] = f"literal {dest:#x}"
    return result


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--objects", type=Path)
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--controls", action="store_true")
    ap.add_argument("--candidate", type=Path)
    args = ap.parse_args()
    require(not args.write or args.objects is not None, "--write needs --objects")
    t = peer.target()
    records, bodies = HERE / "records.json", HERE / "bodies.bin"
    if args.objects:
        evidence, blob = extract(t, args.objects)
    else:
        evidence, blob = json.loads(records.read_text(encoding="utf-8")), bodies.read_bytes()
    verify(t, evidence, blob, args.controls)
    if args.write:
        records.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
        bodies.write_bytes(blob)
    elif args.objects:
        require(blob == bodies.read_bytes() and normalized(evidence) == normalized(json.loads(records.read_text(encoding="utf-8"))),
                "independent build changed")
        print(f"Reproduced {len(blob)} bytes, sha256 {sha(blob)}.")
    if args.candidate:
        require(args.candidate.resolve().is_relative_to((ROOT / "work").resolve()), "use ignored work/")
        args.candidate.write_text(json.dumps(candidate(evidence), indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
