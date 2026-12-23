"""RE-010 issue 3919. Which node #115 functions belong to exchange, by evidence inside the function?

Writes inventory.tsv and candidates.tsv next to this file. With --check it compares the
committed Location rows instead. Later registrations may add rows or change the registry
column, but never a recorded extent or Location.
Exchange code is compiled three times, so a source line seen in more than three functions is
a helper inlined into other code. Such a line alone does not decide an owner.
Every FDE is disassembled; nothing from the captured program is executed.
"""
import argparse
import collections
import csv
import gzip
import hashlib
import io
import json
import re
import struct
import sys
from multiprocessing import Pool
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from bole_rate115 import load_image
from byte_progress import load_registry

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
RIP = re.compile(r"\[rip ([+-]) (0x[0-9a-f]+|\d+)\]")
IMAGE = load_image(expected=TARGET)
BLOB, ENDS = IMAGE.blob, IMAGE.fde_ends
CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def section(name):
    s = IMAGE.named[name]
    return s["address"], s["address"] + s["size"], s["offset"]


CODE_COPIES = 3
GENERIC_MIN = 3
GENERIC_MAX = 2  # rule 15: at most two instances (such as perp and spot)
CHAIN_DEPTH = 4  # rule 16
TEXT, GOT = section(".text"), section(".got")


def relative_relocations():
    out, (_, _, at) = {}, section(".rela.dyn")
    for pos in range(at, at + IMAGE.named[".rela.dyn"]["size"], 24):
        address, info, addend = struct.unpack_from("<QQq", BLOB, pos)
        if info & 0xFFFFFFFF == 8:
            out[address] = addend
    return out


RELA = relative_relocations()


def read(address, size):
    try:
        at = IMAGE.offset(address)
    except Exception:
        return b""
    return BLOB[at:at + size]


def locations():
    """Every core::panic::Location: a relocated pointer to a .rs path, its length, line and column."""
    out = {}
    for address, target in RELA.items():
        tail = read(address + 8, 16)
        if len(tail) != 16:
            continue
        size, line, column = struct.unpack("<QII", tail)
        if 4 < size < 300 and 0 < line < 200000 and 0 < column < 2000:
            path = read(target, size)
            if path.endswith(b".rs"):
                out[address] = (path.decode("latin1"), line, column)
    return out


def scan(chunk):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    out = []
    for start in chunk:
        end, at = ENDS[start], TEXT[2] + start - TEXT[0]
        code, data, last = set(), set(), start
        for address, size, name, op in md.disasm_lite(BLOB[at:at + end - start], start):
            last = address + size
            if (name == "call" or name[0] == "j") and op.startswith("0x"):
                if not start <= int(op, 16) < end:
                    code.add(int(op, 16))
            elif "rip" in op and (m := RIP.search(op)):
                target = last + int(m[1] + str(int(m[2], 0)))
                if target in ENDS:
                    code.add(target)
                elif GOT[0] <= target < GOT[1] and target in RELA:
                    code.add(RELA[target])
                else:
                    data.add(target)
        out.append((start, last == end, code, data))
    return out


def graph():
    starts = [s for s in sorted(ENDS) if TEXT[0] <= s < TEXT[1]]
    chunks = [starts[i:i + 400] for i in range(0, len(starts), 400)]
    code, data, partial = {}, {}, []
    with Pool(4) as pool:
        for rows in pool.imap_unordered(scan, chunks):
            for start, whole, calls, refs in rows:
                code[start], data[start] = calls, refs
                if not whole:
                    partial.append(start)
    return code, data, sorted(partial)


def component_rules():
    """Path patterns, longest first, and every component that depends on exchange, directly or not."""
    rows = json.loads((ROOT / "research/components.json").read_text())["components"]
    patterns = [(p.rstrip("*"), row["id"]) for row in rows for p in row["patterns"]]
    patterns.sort(key=lambda p: -len(p[0]))
    above = {"exchange"}
    while grown := {row["id"] for row in rows if above & set(row["depends_on"])} - above:
        above |= grown
    return patterns, above - {"exchange"}


def component_of(path, patterns):
    """Component of a first-party source path, or None for vendored, forked and std sources."""
    if path.startswith("/") or path.startswith("library/"):
        return None
    norm = path.replace("/src/", "/", 1)
    for prefix, component in patterns:
        if norm.startswith(prefix):
            return component
    return "unmapped:" + norm.split("/")[0]


def build():
    code, data, partial = graph()
    where = locations()
    patterns, above = component_rules()
    windows = {w["start"]: w for w in load_registry(ROOT)["windows"] if w.get("target") == "node115"}
    incoming = collections.defaultdict(set)
    for start, calls in code.items():
        for target in calls:
            if target != start and target in ENDS:
                incoming[target].add(start)
    pointed = {t for a, t in RELA.items() if t in ENDS and not GOT[0] <= a < GOT[1]}

    copies = collections.Counter(where[x] for refs in data.values() for x in {where[y]: y for y in refs if y in where}.values())
    rows, owned = [], set()
    for start in sorted(code):
        parts = collections.defaultdict(set)
        for path, line, _ in {where[x] for x in data[start] if x in where}:
            owner = component_of(path, patterns)
            if owner:
                parts[owner].add(path.split("/src/")[-1] + ":" + str(line))
        window = windows.get(start)
        registered = window["component"] if window and not window.get("dependency") else ""
        tagged = window.get("dependency") if window else ""
        others = sorted(set(parts) - {"exchange"})
        mine = {where[x] for x in data[start] if x in where and component_of(where[x][0], patterns) == "exchange"}
        if "exchange" in parts:
            if tagged:
                state = "open-dependency-tag"
            elif registered == "exchange":
                state = "owned-reviewed-window"
            elif set(others) & above:
                state = "open-location-mixed-above"
            elif all(copies[x] > CODE_COPIES for x in mine):
                state = "open-location-shared-line"
            else:
                state = "owned-location"
        elif registered == "exchange":
            state = "owned-reviewed-window"
        else:
            continue
        specific = set()
        if state.startswith("open-location") and all(copies[x] > CODE_COPIES for x in mine):
            for x in {where[y] for y in data[start] if y in where}:
                owner = component_of(x[0], patterns)
                if owner and owner != "exchange" and copies[x] <= CODE_COPIES:
                    specific.add(owner + " " + x[0].split("/src/")[-1] + ":" + str(x[1]))
            if specific:
                state = "other-location-specific"
        if state.startswith("owned"):
            owned.add(start)
        rows.append([hex(start), hex(ENDS[start]), ENDS[start] - start, state,
                     registered or ("dependency " + tagged if tagged else "uncompared"),
                     " ".join(sorted(parts.get("exchange", ()))), " ".join(others),
                     "; ".join(sorted(specific)), ""])
    seen = {int(r[0], 16) for r in rows}
    for start, (rule, evidence) in sorted(proved_owners().items()):
        if start in seen or start not in ENDS:
            continue
        window = windows.get(start)
        registered = window["component"] if window and not window.get("dependency") else ""
        tagged = window.get("dependency") if window else ""
        owned.add(start)
        rows.append([hex(start), hex(ENDS[start]), ENDS[start] - start, "owned-type",
                     registered or ("dependency " + tagged if tagged else "uncompared"), "", "", "",
                     rule + ": " + evidence])
    for start, evidence in derived_visitors(code, data, incoming, set(proved_owners()) - set(windows)).items():
        if start in owned or start in windows:
            continue
        owned.add(start)
        rows.append([hex(start), hex(ENDS[start]), ENDS[start] - start, "owned-derived-visitor", "uncompared",
                     "", "", "", evidence])
    candidates = []
    elsewhere = proved_elsewhere()
    uncalled = [s for s in sorted(code) if s not in windows and s not in pointed and s not in owned
                and incoming[s] and incoming[s] <= owned]
    specialized, control = dependency_specializations(uncalled, windows)
    messages = shared_messages([s for s in uncalled if s not in specialized], data, where, set(owned))
    for start, evidence in sorted(messages.items()):
        owned.add(start)
        rows.append([hex(start), hex(ENDS[start]), ENDS[start] - start, "owned-shared-message", "uncompared",
                     "", "", "", evidence])
    shape = shapes()
    while True:
        pool = [s for s in sorted(code) if s not in windows and s not in pointed and s not in owned
                and s not in specialized and incoming[s] and incoming[s] <= owned]
        domain = domain_messages(pool, data, owned, shape)
        if not domain:
            break
        for start, evidence in sorted(domain.items()):
            owned.add(start)
            rows.append([hex(start), hex(ENDS[start]), ENDS[start] - start, "owned-domain-message", "uncompared",
                         "", "", "", evidence])
    # Rule 14: open rows that are instances of one generic exchange frame.
    frames = generic_frames(rows, data, where, windows, incoming, copies, patterns)
    for row in rows:
        start = int(row[0], 16)
        if row[3] == "open-location-shared-line" and start in frames:
            row[3] = "owned-generic-instance"
            row[8] = frames[start]
            owned.add(start)
    # Rule 15: a shared line held only by whole code copies of instances that share their call frame.
    for start, evidence in copy_instances(data, where, windows, incoming, copies, patterns).items():
        for row in rows:
            if row[0] == hex(start) and row[3] == "open-location-shared-line":
                row[3], row[8] = "owned-copy-instance", evidence
                owned.add(start)
    # The closure an instance calls (a callee called only by instances, and by fewer than GENERIC_MIN of them) is
    # the code of the instance's caller: it is not owned, and rule 12 does not reach through it.
    hits = collections.Counter(t for m in frames for t in code[m] if t != m)
    closures = {t for t, n in hits.items() if n < GENERIC_MIN and t in ENDS and t not in windows and t not in owned
                and incoming[t] <= set(frames)}
    # Rule 13: an open row (it holds an exchange Location) whose every caller is owned, or is a registered exchange
    # window with a dependency tag (a generic adapter that exchange code instantiated), is owned.
    exchange_generic = {s for s, w in windows.items() if w["component"] == "exchange" and w.get("dependency")}
    shared_open = {int(r[0], 16): r for r in rows if r[3] == "open-location-shared-line"}
    while True:
        pool = [s for s in sorted(code) if s not in windows and s not in pointed and s not in owned
                and s not in specialized and s not in elsewhere and s not in seen and s not in closures
                and incoming[s] and incoming[s] <= owned
                and not specific_owner(s, data, where, patterns, copies)]
        found = first_party_evidence(pool, code, data, where, patterns, windows, owned)
        callers_owned = [s for s, r in shared_open.items() if r[3] == "open-location-shared-line"
                         and incoming[s] and incoming[s] <= owned | exchange_generic]
        if not found and not callers_owned:
            break
        for start, evidence in sorted(found.items()):
            owned.add(start)
            rows.append([hex(start), hex(ENDS[start]), ENDS[start] - start, "owned-caller-evidence", "uncompared",
                         "", "", "", evidence])
        for start in callers_owned:
            owned.add(start)
            shared_open[start][3] = "owned-open-callers"
            shared_open[start][8] = "callers " + " ".join(hex(c) for c in sorted(incoming[start]))
    for start in sorted(code):
        if start in windows or start in pointed or start in owned:
            continue
        if incoming[start] and incoming[start] <= owned:
            kinds = sorted({component_of(where[x][0], patterns) or "library" for x in data[start] if x in where})
            specific = {component_of(x[0], patterns) for x in {where[y] for y in data[start] if y in where}
                        if copies[x] <= CODE_COPIES} - {None}
            candidates.append([hex(start), hex(ENDS[start]), ENDS[start] - start,
                               " ".join(hex(c) for c in sorted(incoming[start])[:4]), " ".join(kinds),
                               " ".join(sorted(specific)), elsewhere.get(start, ""),
                               "vendored-crates rmp_serde SeqAccess::next_element" if start in specialized else "",
                               "closure-of-caller" if start in closures else
                               "other-component" if specific or start in elsewhere else
                               "dependency" if start in specialized else "dependency-generic"])
    # Rule 16: an open row that only another component's code reaches.
    for row in rows:
        if row[3] == "open-location-shared-line":
            found = caller_chain(int(row[0], 16), data, where, windows, incoming, copies, patterns, owned)
            if found:
                row[3], row[8] = "other-caller-chain", found
    rows.sort(key=lambda r: int(r[0], 16))
    shared = sorted((x[0].split("/src/")[-1], x[1], n) for x, n in copies.items()
                    if n > CODE_COPIES and component_of(x[0], patterns) == "exchange")
    callers = {r[0]: sorted(incoming[int(r[0], 16)]) for r in rows if r[3].startswith(("open", "other"))}
    # Rule 17: callers of exchange from outside. Every function that calls owned code, is neither a row nor a candidate
    # nor registered, and that a data pointer does not reach, is decided by the caller chain of rule 16.
    listed = {int(r[0], 16) for r in rows} | {int(c[0], 16) for c in candidates}
    boundary = []
    for start in sorted(code):
        if start in windows or start in listed or start in pointed or not incoming[start]:
            continue
        calls = sorted(t for t in code[start] if t != start and t in owned)
        if not calls:
            continue
        found = caller_chain(start, data, where, windows, incoming, copies, patterns, owned)
        boundary.append([hex(start), hex(ENDS[start]), ENDS[start] - start, " ".join(hex(t) for t in calls[:4]),
                         " ".join(sorted({component_of(where[x][0], patterns) for x in data[start] if x in where} - {None})),
                         found.split(":")[0].split()[-1] if found else "open", found])
    # Rule 18: an open boundary function whose own specific Locations (seen in at most CODE_COPIES functions) name
    # one component other than exchange and foundation is that component's code (rule 5 for the boundary), and so is
    # one that RE-001-node115-function-owners proves for another component (rule 7 for the boundary). Then, to
    # a fixpoint, an open boundary function whose callers are all decided boundary functions or registered windows
    # of one component belongs to it too. An owned, exchange, foundation or unregistered caller keeps a row open.
    for b in boundary:
        proof = elsewhere.get(int(b[0], 16), "")
        if b[5] == "open" and proof.startswith("component:"):
            b[5] = proof.split()[0].split(":", 1)[1]
            b[6] = "proved owner (rule 7) " + proof
        if b[5] == "open":
            specific = specific_owner(int(b[0], 16), data, where, patterns, copies) - {"foundation"}
            if len(specific) == 1:
                b[5] = next(iter(specific))
                b[6] = "specific Locations " + b[5]
    decided = {int(b[0], 16): b[5] for b in boundary if b[5] != "open"}
    while True:
        grown = 0
        for b in boundary:
            if b[5] != "open":
                continue
            names, deciders = set(), []
            for c in sorted(incoming[int(b[0], 16)]):
                w = windows.get(c)
                if c in decided:
                    names.add(decided[c])
                elif c in owned or not w or w.get("dependency") or w["component"] == "foundation":
                    names.add(None)
                else:
                    names.add(w["component"])
                deciders.append("0x%x:%s" % (c, decided.get(c) or (w or {}).get("component")))
            if len(names) == 1 and None not in names and "exchange" not in names:
                b[5] = next(iter(names))
                b[6] = "callers %s: %s" % (b[5], " ".join(deciders))
                decided[int(b[0], 16)] = b[5]
                grown += 1
        if not grown:
            break
    return rows, candidates, partial, len(code), len(where), shared, callers, control, boundary


def proved_owners():
    """Rule 6: functions that RE-001-node115-function-owners proves to be exchange code (class proved) and that no
    Location decided above are owned, with that packet's rule and evidence."""
    path = HERE.parent / "RE-001-node115-function-owners/owners.tsv.gz"
    with gzip.open(path, "rt") as fh:
        return {int(r["start_va"], 16): (r["rule"], r["evidence"]) for r in csv.DictReader(fh, delimiter="	")
                if r["class"] == "proved" and r["owner"] == "component:exchange"}


EXCHANGE_DERIVE = b"struct Exchange with 59 elements"
EXCHANGE_FIELDS = b"locusperp_dexsspot_books"  # first field names of Exchange, stored back to back
FIELD_SPAN, MIN_FIELDS = 1300, 50


def derived_visitors(code, data, incoming, proved):
    """Rule 8: the derived map visitor of Exchange. A function whose every caller is a rule-6 function that loads
    the Exchange derive string, and which loads at least MIN_FIELDS distinct field names out of one copy of the
    Exchange field-name block, is the derived visit_map of Exchange."""
    low, high, at = section(".rodata")
    rodata = BLOB[at:at + high - low]
    derive = [low + m.start() for m in re.finditer(re.escape(EXCHANGE_DERIVE), rodata)]
    slots = {a for a, t in RELA.items() if t in derive}
    blocks = [low + m.start() for m in re.finditer(re.escape(EXCHANGE_FIELDS), rodata)]

    def loads_derive(start):
        return any(t in derive or any(t <= s < t + 0x40 for s in slots) for t in data.get(start, ()))

    out = {}
    for start, callers in incoming.items():
        if not callers or not callers <= proved or not all(loads_derive(c) for c in callers):
            continue
        for block in blocks:
            names = {t for t in data.get(start, ()) if block <= t < block + FIELD_SPAN}
            if len(names) >= MIN_FIELDS:
                out[start] = ("derived-visitor: %d Exchange field names from 0x%x; callers %s load %s"
                              % (len(names), block, " ".join(hex(c) for c in sorted(callers)),
                                 EXCHANGE_DERIVE.decode()))
    return out


def proved_elsewhere():
    """Rule 7: candidates that RE-001-node115-function-owners proves to belong to another component or crate
    (class proved, owner not exchange) are that owner's code, not exchange leads."""
    path = HERE.parent / "RE-001-node115-function-owners/owners.tsv.gz"
    with gzip.open(path, "rt") as fh:
        return {int(r["start_va"], 16): r["owner"] + " (" + r["rule"] + ")"
                for r in csv.DictReader(fh, delimiter="	")
                if r["class"] == "proved" and r["owner"] != "component:exchange"}


SEQ_MAX = 400  # bytes; the registered next_element specializations are 116 to 281 B


def next_element_like(start):
    """The body of rmp_serde's `SeqAccess::next_element`: within its first 14 instructions it loads the u32
    count of elements left from [rsi+8], returns None when it is zero, else stores count-1 back and passes the
    Deserializer pointer [rsi] on (`if self.left > 0 { self.left -= 1; T::deserialize(&mut *self.de) }`)."""
    end = ENDS[start]
    if end - start > SEQ_MAX:
        return False
    ops = [i.mnemonic + " " + i.op_str for i in CS.disasm(read(start, min(end - start, 96)), start)][:14]
    for k in range(len(ops) - 5):
        if ops[k].startswith("mov e") and ops[k].endswith(", dword ptr [rsi + 8]"):
            r = ops[k].split()[1].rstrip(",")
            if ops[k + 1:k + 6] == ["test %s, %s" % (r, r), ops[k + 2], "dec " + r, "mov dword ptr [rsi + 8], " + r,
                                    "mov rsi, qword ptr [rsi]"] and ops[k + 2].startswith("je "):
                return True
    return False


def dependency_specializations(candidates, windows):
    """Rule 9: a candidate with the next_element body is a specialization of rmp_serde generic code, a dependency
    (vendored-crates), not first-party exchange code. Control: every registered window with that body must carry a
    dependency tag; the function returns the registered matches by (component, dependency) for the log."""
    matched = {c for c in candidates if next_element_like(c)}
    control = collections.Counter()
    for start, window in windows.items():
        if start in ENDS and next_element_like(start):
            control[(window["component"], window.get("dependency") or "NONE")] += 1
    return matched, control


MESSAGE_MIN = 16  # printable bytes with a space among the first 16: a message, not a field-name block


def shared_messages(candidates, data, where, owned):
    """Rule 10: a candidate that loads a message string which owned functions also load, and which no function
    outside the owned ones and the candidates loads, carries the same first-party message as owned exchange code.
    It is owned. One pass: functions it calls are not re-examined."""
    low, high, at = section(".rodata")
    rodata = BLOB[at:at + high - low]
    users = collections.defaultdict(set)
    for start, targets in data.items():
        for t in targets:
            users[t].add(start)

    def text(t):
        o = e = t - low
        while e < len(rodata) and e - o < 200 and 32 <= rodata[e] < 127:
            e += 1
        return rodata[o:e].decode()

    out = {}
    for start in candidates:
        found = []
        for t in sorted(data[start]):
            if t in where or not low <= t < high:
                continue
            message = text(t)
            others = users[t] - {start}
            if (len(message) >= MESSAGE_MIN and " " in message[:MESSAGE_MIN] and users[t] <= owned | set(candidates)
                    and others & owned):
                found.append("0x%x %r also in %s" % (t, message[:40], " ".join(hex(x) for x in sorted(others & owned))))
        if found:
            out[start] = "shared-message: " + "; ".join(found)
    return out


DOMAIN_WORDS = ("question", "outcome", "template")  # reviewed: concepts whose types are proved exchange (rule 6)
NAME_MIN = 16  # rule 12: a field or type name block, not a message (no space in the first 16 bytes)
DOMAIN_HEAD = 24  # the word must start this close to the target, before the text can run into the next literal


def shape_chunk(chunk):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    out = []
    for start in chunk:
        end, at = ENDS[start], TEXT[2] + start - TEXT[0]
        digest, last = hashlib.sha256(), start
        for address, size, name, op in md.disasm_lite(BLOB[at:at + end - start], start):
            last = address + size
            if (name == "call" or name[0] == "j") and op.startswith("0x"):
                target = int(op, 16)
                op = "L%x" % (target - start) if start <= target < end else "X"
            elif "rip" in op:
                op = RIP.sub("[rip]", op)
            digest.update((name + " " + op + ";").encode())
        out.append((start, (end - start, digest.hexdigest()) if last == end else None))
    return out


def shapes():
    """Code shape: instructions with external branch targets and rip displacements masked."""
    starts = [s for s in sorted(ENDS) if TEXT[0] <= s < TEXT[1]]
    out = {}
    with Pool(4) as pool:
        for rows in pool.imap_unordered(shape_chunk, [starts[i:i + 500] for i in range(0, len(starts), 500)]):
            out.update(rows)
    return out


def domain_messages(candidates, data, owned, shape):
    """Rule 11: a candidate that loads a message naming a question, outcome or template, which no function loads
    except owned functions, candidates and functions of the same code shape as the candidate, is owned. build()
    repeats the rule until it owns nothing more, since owning a function can make its callees candidates."""
    low, high, at = section(".rodata")
    rodata = BLOB[at:at + high - low]
    users = collections.defaultdict(set)
    for start, targets in data.items():
        for t in targets:
            if low <= t < high:
                users[t].add(start)
    pool = set(candidates)

    def text(t):
        o = e = t - low
        while e < len(rodata) and e - o < 200 and 32 <= rodata[e] < 127:
            e += 1
        return rodata[o:e].decode()

    out = {}
    for start in candidates:
        found = []
        for t in sorted(data[start]):
            if not low <= t < high:
                continue
            message = text(t)
            head = message[:MESSAGE_MIN]
            if (len(message) >= MESSAGE_MIN and " " in head and shape.get(start)
                    and all(u in owned or u in pool or shape.get(u) == shape[start] for u in users[t])
                    and any(0 <= message.lower().find(w) < DOMAIN_HEAD for w in DOMAIN_WORDS)):
                found.append("0x%x %r" % (t, message[:40]))
        if found:
            out[start] = "domain-message: " + "; ".join(found)
    return out


def specific_owner(start, data, where, patterns, copies):
    """Rule 5 for candidates: a Location seen in at most CODE_COPIES functions that names another component."""
    return {component_of(x[0], patterns) for x in {where[y] for y in data[start] if y in where}
            if copies[x] <= CODE_COPIES} - {None, "exchange"}


def first_party_evidence(candidates, code, data, where, patterns, windows, owned):
    """Rule 12: a candidate (every direct caller owned, not decided by rules 5, 7 or 9) is owned when its body
    shows first-party code: it calls an owned function or a registered window without a dependency tag, it holds a
    Location of a first-party component, or it loads a .rodata name (NAME_MIN printable bytes without a space, such as
    a derived field-name block; a std panic message has spaces) that only owned functions and candidates load. A candidate with none of these is a generic instantiation (decision
    dependency-generic in candidates.tsv): it is not counted for exchange. build() repeats the rule to a fixpoint."""
    low, high, at = section(".rodata")
    rodata = BLOB[at:at + high - low]
    users = collections.defaultdict(set)
    for start, targets in data.items():
        for t in targets:
            if low <= t < high:
                users[t].add(start)
    pool = set(candidates)
    out = {}
    for start in candidates:
        found = []
        calls = sorted(t for t in code[start] if t != start and (t in owned or (
            t in windows and not windows[t].get("dependency"))))
        if calls:
            found.append("calls " + " ".join("0x%x:%s" % (t, "owned" if t in owned else windows[t]["component"])
                                              for t in calls[:4]))
        located = sorted({component_of(where[x][0], patterns) for x in data[start] if x in where} - {None})
        if located:
            found.append("Location " + " ".join(located))
        for t in sorted(data[start]):
            if low <= t < high and users[t] <= owned | pool:
                e = t - low
                while e < len(rodata) and 32 <= rodata[e] < 127 and e - (t - low) < 40:
                    e += 1
                if e - (t - low) >= NAME_MIN and b" " not in rodata[t - low:t - low + NAME_MIN]:
                    found.append("literal 0x%x %r" % (t, rodata[t - low:e].decode()[:30]))
                    break
        if found:
            out[start] = "caller-evidence: " + "; ".join(found)
    return out


def call_tokens(start, where):
    """Direct and GOT calls (resolved to function starts) and Location loads of one function, in address order."""
    end = ENDS[start]
    at = TEXT[2] + start - TEXT[0]
    out = []
    for address, size, name, op in CS.disasm_lite(BLOB[at:at + end - start], start):
        target = None
        if name == "call" and op.startswith("0x"):
            target = int(op, 16)
        elif "rip" in op and (m := RIP.search(op)):
            target = address + size + int(m[1] + str(int(m[2], 0)))
            if target in where:
                out.append(where[target][:2])
                continue
            if name != "call" or not (GOT[0] <= target < GOT[1] and target in RELA):
                continue
            target = RELA[target]
        if target is not None and target in ENDS and not start <= target < end:
            out.append(target)
    return out


def generic_frames(rows, data, where, windows, incoming, copies, patterns):
    """Rule 14: holders of one shared exchange line (rule 3) that begin with the same callee and call the same callee
    right after the line, neither of them a foundation window, in at least GENERIC_MIN functions with GENERIC_MIN
    different callers, are instances of one generic exchange function (one per closure). Open rows in such a group
    are owned."""
    shared = {x[:2] for x, n in copies.items() if n > CODE_COPIES and component_of(x[0], patterns) == "exchange"}
    groups = collections.defaultdict(list)
    for start, refs in data.items():
        lines = {where[y][:2] for y in refs if y in where} & shared
        for line in lines:
            tokens = call_tokens(start, where)
            at = tokens.index(line)
            first = next((t for t in tokens if isinstance(t, int)), None)
            after = next((t for t in tokens[at + 1:] if isinstance(t, int)), None)
            groups[(line, first, after)].append(start)
    out = {}
    for (line, first, after), members in groups.items():
        if None in (first, after) or any(windows.get(t, {}).get("component") == "foundation" for t in (first, after)):
            continue
        callers = set().union(*(incoming[m] for m in members))
        if len(members) < GENERIC_MIN or len(callers) < GENERIC_MIN:
            continue
        for m in members:
            out[m] = "generic frame %s:%d, first call 0x%x, after the line 0x%x, %d instances, %d callers" % (
                line[0].split("/src/")[-1], line[1], first, after, len(members), len(callers))
    return out


def copy_instances(data, where, windows, incoming, copies, patterns):
    """Rule 15: a shared exchange line (rule 3) whose holders fall into size classes of exactly CODE_COPIES
    functions each, at most GENERIC_MAX classes, where every holder makes the same first call and the same call
    right after the line (a foundation callee is allowed here, unlike rule 14), and the holders have at least
    GENERIC_MIN different callers. Each class is one function compiled once per code copy, the classes are
    instances of one generic exchange function: the line is not a helper inlined into hosts of other sizes."""
    holders = collections.defaultdict(list)
    for start, refs in data.items():
        for x in {where[y] for y in refs if y in where}:
            if copies[x] > CODE_COPIES and component_of(x[0], patterns) == "exchange":
                holders[x[:2]].append(start)
    out = {}
    for line, members in holders.items():
        sizes = collections.Counter(ENDS[m] - m for m in members)
        if len(sizes) > GENERIC_MAX or any(n != CODE_COPIES for n in sizes.values()):
            continue
        frames = set()
        for m in members:
            tokens = call_tokens(m, where)
            at = tokens.index(line)
            frames.add((next((t for t in tokens if isinstance(t, int)), None),
                        next((t for t in tokens[at + 1:] if isinstance(t, int)), None)))
        callers = set().union(*(incoming[m] for m in members)) - set(members)
        if len(frames) != 1 or None in next(iter(frames)) or len(callers) < GENERIC_MIN:
            continue
        first, after = next(iter(frames))
        for m in members:
            out[m] = "copy instance %s:%d, sizes %s, first call 0x%x, after the line 0x%x, %d callers" % (
                line[0].split("/src/")[-1], line[1], "/".join(str(k) for k in sorted(sizes)), first, after,
                len(callers))
    return out


def caller_chain(start, data, where, windows, incoming, copies, patterns, owned):
    """Rule 16: walk up from an open row through callers that decide nothing (not registered, or registered with a
    dependency tag or as foundation, and no Location of a component other than foundation seen in at most
    CODE_COPIES functions), at most CHAIN_DEPTH steps. Every caller that decides names its owner: owned or registered
    exchange, a registered component, or the components of its specific Locations. When all of them name one
    component other than exchange, the row is that component's code, which inlined the exchange line."""
    seen, level, owners, deciders = {start}, {start}, set(), []
    for _ in range(CHAIN_DEPTH):
        up = set()
        for f in level:
            for c in incoming[f] - seen:
                seen.add(c)
                w = windows.get(c)
                if c in owned or (w and w["component"] == "exchange" and not w.get("dependency")):
                    return ""
                if w and not w.get("dependency") and w["component"] != "foundation":
                    owners.add(w["component"])
                    deciders.append("0x%x:%s" % (c, w["component"]))
                    continue
                specific = specific_owner(c, data, where, patterns, copies) - {"foundation"}
                if specific:
                    owners |= specific
                    deciders.append("0x%x:%s" % (c, "+".join(sorted(specific))))
                    continue
                up.add(c)
        level = up
        if not level:
            break
    if level or len(owners) != 1:
        return ""
    return "caller chain %s: %s" % (next(iter(owners)), " ".join(sorted(deciders)))


def render(header, rows):
    out = io.StringIO()
    writer = csv.writer(out, delimiter="\t", lineterminator="\n")
    writer.writerow(header)
    writer.writerows(rows)
    return out.getvalue()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true", help="compare committed Location rows; write nothing")
    args = parser.parse_args()
    rows, candidates, partial, functions, located, shared, callers, control, boundary = build()
    print("functions", functions, "Locations", located, "not decoded to the end", partial)
    print("exchange lines in more than", CODE_COPIES, "functions", shared)
    total = collections.Counter()
    for row in rows:
        compared = "compared" if row[4] != "uncompared" else "uncompared"
        for key in ((row[3], compared), ("TOTAL " + row[3].split("-")[0], compared)):
            total[key + ("functions",)] += 1
            total[key + ("bytes",)] += row[2]
    for key in sorted(total):
        print(*key, total[key])
    print("owned here, registered elsewhere", [(r[0], r[4], r[5]) for r in rows if r[3].startswith("owned")
                                                  and r[4] not in ("exchange", "uncompared")])
    for start, found in callers.items():
        print("callers of open", start, " ".join(hex(c) for c in found))
    print("candidates called only by owned functions", len(candidates), "bytes", sum(c[2] for c in candidates))
    print(" ", collections.Counter(c[4] or "no Location" for c in candidates).most_common(8))
    specific = collections.Counter(c[5] or "none" for c in candidates)
    print("candidates by specific Location owner", sorted(specific.items()),
          "bytes", sum(c[2] for c in candidates if c[5]))
    proved = collections.Counter(c[6].split()[0] for c in candidates if c[6])
    print("candidates proved for another owner (rule 7)", sorted(proved.items()),
          "functions", sum(proved.values()), "bytes", sum(c[2] for c in candidates if c[6]))
    print("registered windows with the next_element body (rule 9 control)", sorted(control.items()))
    dep = [c for c in candidates if c[7] and not c[5] and not c[6]]
    print("candidates that are rmp_serde next_element specializations (rule 9)", len(dep),
          "bytes", sum(c[2] for c in dep))
    left = [c for c in candidates if not c[5] and not c[6] and not c[7]]
    print("candidates left after rules 5, 7 and 9", len(left), "bytes", sum(c[2] for c in left))
    decided = collections.Counter(b[5] for b in boundary)
    print("callers of owned code outside the rows and candidates (rule 17)", len(boundary), "bytes",
          sum(b[2] for b in boundary), sorted(decided.items()))
    print("  by bytes", sorted(collections.Counter({k: sum(b[2] for b in boundary if b[5] == k) for k in decided}).items()))
    prior = list(csv.DictReader((HERE.parent / "RE-010-node115-exchange-mapped-inventory/inventory.tsv").open(), delimiter="\t"))
    state = {r[0]: r[3] for r in rows} | {c[0]: "candidate" for c in candidates}
    for source in ("bracketed", "src_cited"):
        found = collections.Counter(state.get(r["start_va"], "no exchange evidence") for r in prior if r["sources"] == source)
        print("earlier inventory, only", source, sorted(found.items()))
    tables = {"inventory.tsv": render(["start", "end", "bytes", "state", "registry", "exchange_locations",
                                         "other_components", "other_specific_locations", "type_owner_evidence"], rows),
              "boundary.tsv": render(["start", "end", "bytes", "owned_callees", "location_owners", "decision",
                                      "caller_chain"], boundary),
              "candidates.tsv": render(["start", "end", "bytes", "callers", "location_owners",
                                          "specific_location_owners", "proved_owner", "dependency_specialization",
                                          "decision"],
                                         candidates)}
    if args.check:
        old = {r["start"]: r for r in csv.DictReader((HERE / "inventory.tsv").open(), delimiter="\t")}
        new = {r["start"]: r for r in csv.DictReader(io.StringIO(tables["inventory.tsv"]), delimiter="\t")}
        bad = [s for s, r in old.items() if r["exchange_locations"]
               and any(new.get(s, {}).get(k) != r[k] for k in ("end", "bytes", "exchange_locations", "other_components"))]
        print("committed Location rows that changed", bad)
        sys.exit(bool(bad))
    for name, text in tables.items():
        (HERE / name).write_text(text)


if __name__ == "__main__":
    main()
