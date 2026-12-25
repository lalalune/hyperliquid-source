"""Resolve the commit's external symbols with its entire FDE unreadable."""
from bisect import bisect_right
from collections import defaultdict
from io import BytesIO
import re
import struct
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
WORK = HERE.parent
sys.path.insert(0, str(WORK / "RE-009-node115-abci-checkpoint-execution"))
from verify import SHA, Target, compare, operands, require, sha
import unwind_compare_115 as unwind
from byte_progress import loads_evidence

START, END = 0x38c3240, 0x38c3a91
SOURCE = WORK / "RE-009-i3910-storage-dec24-evm-state-commit"
OLD = WORK / "RE-009-i3910-checkpoint-consumer"
sys.path.insert(0, str(OLD))
import events


def only(items):
    item, = items
    return item


def records(folder):
    return loads_evidence((folder / "records.json").read_bytes())


class Blind(Target):
    """Keep the SHA-checked image and its unwind index, but seal the subject code."""
    def __init__(self):
        self.sealed = False
        super().__init__()
        require(SHA == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "target")
        require(self.fdes[START]["end"] == END, "FDE extent")
        sec = self.section(START)
        self.pos = sec["offset"] + START - sec["address"]
        self.saved = super().read(START, END - START)
        self.data = self.data[:self.pos] + b"\xcc" * len(self.saved) + self.data[self.pos + len(self.saved):]
        self.sealed = True
        self.lengths = defaultdict(list)
        for va, f in self.fdes.items():
            if va != START:
                self.lengths[f["end"] - va].append(va)
        self.proof = {}

    def read(self, addr, size):
        require(not self.sealed or addr >= END or addr + size <= START, "sealed commit")
        return super().read(addr, size)

    def unseal(self):
        self.data = self.data[:self.pos] + self.saved + self.data[self.pos + len(self.saved):]
        require(sha(self.data) == SHA and self.sealed, "unseal")
        self.sealed = False

    def external(self, va):
        body = self.body(va)
        return operands(self.disassemble(va, body), va, va + len(body))

    def matches(self, role, body, rels):
        """Every indexed FDE with these bytes, ignoring only this object's actual fields."""
        require(self.sealed, "search after comparison")
        spans = sorted((r["offset"], r["offset"] + 4) for r in rels)
        parts = [(s, body[s:e]) for (_, s), (e, _) in
                 zip([(0, 0)] + spans, spans + [(len(body), len(body))])]
        result = []
        for va in self.lengths[len(body)]:
            item = self.body(va)
            if all(item[s:s + len(part)] == part for s, part in parts):
                require(compare(body, item, rels)["relocation_qualified"], role)
                require(set(self.external(va)) == {s for s, _ in spans}, role + " instruction boundaries")
                result.append(va)
        require(result, "no match for " + role)
        self.proof[role] = dict(source_sha256=sha(body), size=len(body), fields=[s for s, _ in spans],
                                matches=sorted(result))
        return sorted(result)

    def got(self, va):
        return only(slot for slot, value in self.relative.items()
                    if value == va and self.section(slot)["name"] == ".got")


def references(t, row, code, field="relocations"):
    start, end = row["start"], row["end"]
    off = row.get("source_offset", 0)
    src = code[off:off + end - start]
    require(sha(src) == row.get("source_body_sha256", row.get("source_sha256")), "prior object digest")
    require(sha(t.body(start)) == row.get("target_body_sha256", row.get("target_sha256")), "prior FDE")
    require(compare(src, t.body(start), row[field])["relocation_qualified"], "prior comparison")
    links = t.external(start)
    require(set(links) == {r["offset"] for r in row[field]}, "complete prior field list")
    return src, [(r, links[r["offset"]][1]) for r in row[field]]


def checkpoint(t):
    """Locate the four mutation routines by whole independently compiled bodies, then the writer."""
    roles, callees, frees = {}, {}, set()
    for group, file in [("erase", "objects.bin"), ("update", "body.bin")]:
        folder = WORK / ("RE-009-i3923-abci-lthash-" + group)
        doc = records(folder)
        require(doc["node115_sha256"] == SHA, "checkpoint pin")
        rows = doc["records"][:3] if group == "erase" else [doc["record"]]
        for r in rows:
            name = r.get("name", "update")
            raw, edges = references(t, r, (folder / file).read_bytes())
            roles[name] = only(t.matches(name, raw, r["relocations"]))
            require(roles[name] == r["start"], "unique checkpoint match")
            calls = {}
            for rel, dest in edges:
                require(dest == rel["destination"], "callee edge")
                calls.setdefault(rel["role"], dest)
                require(calls[rel["role"]] == dest, "repeated checkpoint edge")
            frees.add(calls["sdallocx"])
            callees[name] = calls
            t.proof[name]["edges"] = calls
            print(name, hex(roles[name]), len(raw), "bytes", {k: hex(v) for k, v in calls.items()})
    require(set(roles) == {"remove_slot", "remove_account", "remove_batch", "update"}, "mutations")
    require(len({c["expand"] for c in callees.values()}) == 1 and
            callees["remove_slot"]["slot_read"] == callees["update"]["slot_read"] and
            len({c["slot_entry"] for name, c in callees.items() if name != "remove_account"}) == 1,
            "common slot and expansion paths")
    folder = WORK / "RE-011-node115-evm-account-put"
    d = records(folder)
    require(d["target"]["sha256"] == SHA, "put_account pin")
    row = only(d["records"])
    raw, edges = references(t, row, (folder / "body.bin").read_bytes())
    writer = only(t.matches("commit_account", raw, row["relocations"]))
    roles["commit_account"] = t.got(writer)
    def named(part):
        return only({v for r, v in edges if part in r["symbol"]})
    require(named("remove_account") == roles["remove_account"] and
            named("remove_prefix") == roles["remove_batch"], "independent self-destruct calls")
    # The other entry into this table pair performs three writes and three erases.
    ops = [(i.address, dst) for i, dst in t.external(0x434d2c0).values()
           if i.mnemonic == "call" and dst in (roles["update"], roles["remove_slot"])]
    require([dst for _, dst in ops] == [roles["update"], roles["remove_slot"]] * 3, "slot call pairs")
    t.proof["slot_pairs"] = ops
    print("independent slot pairs", [(hex(a), hex(b)) for a, b in ops])
    # Distinguish mergeable 16-byte constants from halves of the non-mergeable 32-byte literal.
    literals = {v for r, v in edges if r["symbol"].startswith("literal")}
    require(len(literals) == 2 and max(literals) - min(literals) == 16, "whole empty hash")
    for side, part in [("lo", events.EMPTY[:16]), ("hi", events.EMPTY[16:])]:
        location = only({v for r, v in edges if r["symbol"].startswith(".LCPI") and t.read(v, 16) == part})
        roles["empty_" + side] = location
        require(t.read(min(literals) + (16 if side == "hi" else 0), 16) == part and
                location not in literals, "constant class")
    roles["sdallocx"] = only(frees | {named("_rjem_sdallocx")})
    allocator = t.relative[roles["sdallocx"]]
    require(t.got(allocator) == roles["sdallocx"] and len(t.body(allocator)) == 165, "allocator")
    folder = WORK / "RE-002-node115-tokio-revm-bytecode-arc"
    arc = records(folder)
    require(arc["target_sha256"] == SHA, "bytecode pin")
    r = only(arc["records"])
    raw, _ = references(t, r, (folder / "body.bin").read_bytes())
    roles["drop_slow"] = t.got(only(t.matches("drop_slow", raw, r["relocations"])))
    require(named("9drop_slow") == roles["drop_slow"], "shared bytecode Arc")
    return roles


def imports(t):
    elf = ELFFile(BytesIO(t.data))
    syms = elf.get_section_by_name(".dynsym")
    def find(section, kind, name):
        return only(pos for pos, info, _ in struct.iter_unpack("<QQq", elf.get_section_by_name(section).data())
                    if info & 0xffffffff == kind and syms.get_symbol(info >> 32).name == name)
    slots = {k: find(".rela.dyn", 6, k) for k in ("memmove", "memcpy")}
    resume = find(".rela.plt", 7, "_Unwind_Resume")
    plt = elf.get_section_by_name(".plt")
    addr, data = plt["sh_addr"], plt.data()
    slots["resume"] = only(addr + m.start() for m in re.finditer(b"\xff\x25", data)
                           if addr + m.end() + 4 + struct.unpack_from("<i", data, m.end())[0] == resume)
    t.proof["imports"] = dict(slots, jump_slot=resume)
    return slots


def tables(t, once):
    """Read the same cell's cold paths in each of the three checkpoint table constructors."""
    folder = WORK / "RE-009-i3923-abci-dec24-lthash-tables"
    doc = records(folder)
    require(doc["target_sha256"] == SHA, "table pin")
    constructors = [r["start"] for r in doc["records"][1:]]
    tuples = []
    for row in doc["records"][1:]:
        _, links = references(t, row, (folder / "bodies.bin").read_bytes(), "object_relocations")
        paths = [links[j - 4:j + 1] for j, (r, _) in enumerate(links) if "Once4call" in r["symbol"]]
        require(len(paths) == 3, "constructor cold paths")
        for path in paths:
            require([r["kind"] for r, _ in path] == [2, 2, 2, 2, 9] and
                    [r["addend"] for r, _ in path] == [-4, 20, -4, -4, -4] and
                    path[0][0]["symbol"] == path[1][0]["symbol"] and "MODE" in path[0][0]["symbol"],
                    "cell operand shape")
            tuples.append(tuple(dst for _, dst in path))
    require(len(tuples) == 9, "three constructors")
    mode, state, vtable, location, slot = only(set(tuples))
    require(slot == once and mode + 24 == state, "constructor cold path")
    init = t.relative[mode]
    argument = records(WORK / "RE-015-node115-base-build-mode-arguments")
    require(argument["target"] == SHA and not argument["matched"] and sha(t.body(init)) == argument["node_sha256"]
            and int(argument["start"], 16) == init, "cache initializer extent-mismatch evidence")
    require([s for s, v in t.relative.items() if v == init] == [mode], "unique cache cell")
    # Independently matched .data.rel.ro entries used by a DB constructor, including all pointer slots.
    folder = WORK / "RE-009-i3910-storage-relro"
    doc = records(folder)
    require(doc["target_sha256"] == SHA, "RELRO pin")
    relro = (folder / "relro.bin").read_bytes()
    for addr, off, size, row in zip((vtable, location), (0, 40), (40, 24), doc["sections"][:2]):
        i, dest = t.external(int(row["consumer"], 16))[row["field"]]
        require(dest == int(row["va"], 16) == addr and i.bytes.hex() == row["raw"]
                and t.read(addr, size) == relro[off:off + size], "disjoint RELRO consumer")
        require({r["offset"]: r["addend"] for r in row["slots"]} ==
                {j: t.relative[addr + j] for j in range(size) if addr + j in t.relative}, "RELRO slots")
    t.proof["cache"] = dict(constructors=constructors,
                            tuples=len(tuples), init=init, initializer_matched=False, once=slot)
    print("checkpoint cold paths", len(tuples), [hex(x) for x in tuples[0]], "initializer", hex(init))
    return dict(mode=mode, state=state, vtable=vtable, location=location)


def direct_users(t, candidates):
    """Cross-check all E8/E9 entry references in .text with the commit overwritten by traps."""
    require(t.sealed, "opaque caller")
    text = t.section(START)
    base, offset = text["address"], text["offset"]
    data = t.data[offset:offset + text["size"]]
    hits = {v: [] for v in candidates}
    starts = sorted(t.fdes)
    decodes = {}
    for m in re.finditer(rb"[\xe8\xe9]", data):
        if m.end() + 4 > len(data):
            continue
        site = base + m.start()
        target = site + 5 + struct.unpack_from("<i", data, m.end())[0]
        if target not in hits:
            continue
        parent = starts[bisect_right(starts, site) - 1]
        require(site < t.fdes[parent]["end"], "unassigned E8/E9 candidate")
        if parent not in decodes:
            decodes[parent] = t.external(parent)
        i, dest = decodes[parent][site + 1 - parent]
        require(i.address == site and dest == target, "false direct reference")
        hits[target].append((parent, site))
    require(not set(t.relative.values()).intersection(hits), "address-taken twin")
    return hits


def follow(t, start, *offsets):
    path = []
    for offset in offsets:
        i, dst = t.external(start)[offset]
        require(i.mnemonic == "call", "disjoint call path")
        child = t.relative.get(dst, dst)
        require(child in t.fdes and child != START, "missing callee")
        path.append((start, i.address, child))
        start = child
    return path


def cleanups(t, pools):
    roles = {r: only(pools[r]) for r in ("drop_tuple", "drop_outer")}
    require(t.external(roles["drop_outer"])[0x5b][1] == roles["drop_tuple"], "same outer item")
    # Start from the handler with the inbound commit reference. A different path through
    # its state destructor reaches the table. Neither call here is in the sealed FDE.
    caller = 0x433e7a0
    site, dst = t.external(caller)[0x43430d8 + 2 - caller]
    require(site.mnemonic == "call" and t.relative[dst] == START, "inbound handler")
    path = follow(t, caller, 0xad3, 0x68e, 0xbc)
    roles["drop_table"] = path[-1][2]
    require(roles["drop_table"] in pools["drop_table"], "sibling table")
    t.proof["drop_table"]["sibling_path"] = path
    twins = [v for k in ("drop_table", "drop_inner", "drop_box") for v in pools[k]]
    hits = direct_users(t, twins)
    for role in ("drop_table", "drop_inner", "drop_box"):
        group = pools[role]
        t.proof[role]["other_calls"] = {hex(v): hits[v] for v in group}
        print(role, "other E8/E9 counts", {hex(v): len(hits[v]) for v in group})
    # The two RawIntoIter drops are siblings in the same ThinLTO object. The uniquely
    # matched outer iterator and this candidate are adjacent in BOTH .text and .eh_frame.
    outer = t.fdes[roles["drop_outer"]]
    next_fde = outer["fde"] + 4 + int.from_bytes(t.read(outer["fde"], 4), "little")
    inner = only(k for k in pools["drop_inner"] if k == (outer["end"] + 15) & ~15
                 and t.fdes[k]["fde"] == next_fde)
    require(not hits[inner], "unexpected inner iterator caller")
    roles["drop_inner"] = inner
    # This is a conditional prediction. Local, duplicated drop glue retained by
    # section GC needs a user. Test the unique copy with no other direct caller.
    for role in ("drop_inner", "drop_box"):
        choice = only(k for k in pools[role] if not hits[k])
        require(roles.setdefault(role, choice) == choice, "conflicting cleanup prediction")
    return roles
