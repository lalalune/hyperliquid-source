"""#3927 offline node #115 runtime closure, outer dispatches and sampler callers."""
import argparse
import bisect
import collections
import csv
import hashlib
import json
import mmap
import re
import struct
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
NODE = Path("artifacts/node/115/hl-node")
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BASE = Path("research/work-items")
RUNTIME = BASE / "RE-012-node115-node-runtime-closure/records.json"
ABCI = BASE / "RE-009-node115-abci-closure/records.json"
INVENTORY = BASE / "RE-012-node115-node-runtime-mapped-inventory/inventory.tsv"
COUNTED = BASE / "RE-012-node115-node-runtime-function-inventory/inventory.tsv"
COVERAGE = Path("research/catalogue/byte-coverage.json")
# First RIP-relative table and the next independently addressed table.
# Adjacent tables may decode to more valid instruction starts at the wrong base.
DISPATCH = {
    0x2CBBBE0: (0x60BC10, 0x60BC24),
    0x2AF0660: (0x6042A8, 0x6042BC),
    0x2AD7140: (0x603EF0, 0x603F08),
    0x2AD0DB0: (0x603E58, 0x603E6C),
    0x2CC1120: (0x60BCF8, 0x60BD0C),
    0x5A82670: (0x939AB4, 0x939AD4),
    0x2AEAEF0: (0x6041EC, 0x604200),
    0x2CB6500: (0x60BB44, 0x60BB58),
    0x5A64AA0: (0x939598, 0x9395AC),
    0x2CAD9B0: (0x60B9E8, 0x60B9F8),
    0x2ACCEE0: (0x603DC0, 0x603DD4),
    0x2AE41E0: (0x6040E4, 0x60411C),
    0x2CDE430: (0x60BF88, 0x60BFC0),
}
EXECUTORS = {0x2AE41E0: 0x2AEAEF0, 0x2CDE430: 0x2CB6500}
TIME_LOCK = 0x5A35F50
SLOT = 0x64E1028
TEXT_START, TEXT_END = 0x1419300, 0x63F0A00
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

def body_hash(data):
    return hashlib.sha256(data).hexdigest()


def require(ok, detail):
    if not ok:
        raise ValueError(detail)


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def stream_rows(path, name):
    """Decode compact catalogue top-level arrays one object at a time."""
    with path.open(encoding="utf-8") as f:
        marker = '"' + name + '":['
        buf = f.read(131072)
        require(marker in buf, "missing array " + name)
        i = buf.index(marker) + len(marker)
        decoder = json.JSONDecoder()
        while True:
            if len(buf) - i < 4096:
                buf, i = buf[i:] + f.read(131072), 0
            if buf[i] == "]":
                return
            try:
                row, i = decoder.raw_decode(buf, i)
            except json.JSONDecodeError:
                chunk = f.read(131072)
                require(chunk and len(buf) - i < 4_000_000, "truncated catalogue")
                buf, i = buf[i:] + chunk, 0
                continue
            yield row
            if i == len(buf):
                buf, i = f.read(131072), 0
            if buf[i] == "]":
                return
            require(buf[i] == ",", "expected comma")
            i += 1


def fde_index(d):
    # Pinned #115 .eh_frame is mapped VA == file offset, with sdata4 pcrel PCs.
    out = {}
    p, end = 0xCA6ED8, 0xCA6ED8 + 0x77137C
    cies = set()
    while p < end:
        length, = struct.unpack_from("<I", d, p)
        if length == 0:
            require(not any(d[p:end]), "bad .eh_frame terminator")
            break
        require(4 <= length <= end - p - 4, "FDE length")
        delta, = struct.unpack_from("<I", d, p + 4)
        if delta:
            rel, size = struct.unpack_from("<ii", d, p + 8)
            va = p + 8 + rel
            require(p + 4 - delta in cies and size > 0 and va not in out, "FDE bounds")
            out[va] = (size, p)
        else:
            cies.add(p)
        p += length + 4
    require(len(cies) == 3 and len(out) == 135313, "wrong FDE census")
    return out


def text(d, va, n):
    require(TEXT_START <= va < va+n <= TEXT_END, "outside .text")
    return d[va-4096:va-4096+n]


def rel32(d, at, base):
    return base + struct.unpack_from("<i", d, at)[0]


def sampler_sites(d, fdes):
    ordered = sorted(fdes)
    p = TEXT_START - 4096
    matches = {}
    while (p := d.find(b"\xff\x15", p, TEXT_END-4096)) >= 0:
        site = p + 4096
        if rel32(d, p+2, site+6) == SLOT:
            va = ordered[bisect.bisect_right(ordered, site) - 1]
            require(va not in matches and site+6 <= va+fdes[va][0], "sampler FDE")
            matches[va] = site
        p += 1
    return matches


def rip(ins):
    site, n, _, operands = ins
    m = re.search(r"\[rip ([+-]) (0x[0-9a-f]+|[0-9]+)\]", operands)
    return site + n + int("".join(m.groups()), 0) if m else None


def call(ins, rela):
    _, _, _, operands = ins
    if operands.startswith("0x"):
        return "direct", int(operands, 16)
    slot = rip(ins)
    if slot is not None:
        return hex(slot), rela.get(slot)
    return operands, None


def check_window(d, size, row):
    va = row["start"]
    require(row["end"] == va + size, "extent disagreement")
    require(row["target_body_sha256"] == body_hash(text(d, va, size)), "target body disagreement")


def location(d, rela, va):
    if not va or not 0x63F3C20 <= va < 0x64DF248 or va not in rela:
        return None
    n, ln, col = struct.unpack_from("<QII", d, va-0x2000+8)
    if 3 <= n < 256 and 0 < ln < 100000 and 0 < col < 5000:
        path = d[rela[va]:rela[va]+n]
        if path.endswith(b".rs") and path.startswith((b"node/src/", b"l1/src/abci/")):
            return f"{path.decode()}:{ln}:{col}"
    return None


def decode(d, va, size):
    body = list(MD.disasm_lite(text(d, va, size), va))
    require(sum(x[1] for x in body) == size, "incomplete decode " + hex(va))
    return body


def tsv(rows):
    return "".join("\t".join(map(str, row)) + "\n" for row in rows)


def check_dispatch(d, va, body, rela, states, owners):
    by_addr = {x[0]: j for j, x in enumerate(body)}
    tables = [(j, rip(x)) for j, x in enumerate(body) if x[2] == "lea" and rip(x)]
    base, limit = DISPATCH[va]
    j = next(j for j, a in tables if a == base)
    require(min(a for _, a in tables if a > base) == limit, "wrong adjacent table")
    lead = body[j-1:j+6]
    load = next(x for x in reversed(body[:j]) if x[2] == "movzx" and "byte ptr" in x[3])
    end = next(x for x in lead if x[2] == "jmp" and x[3] == "rax")
    require(any(x[2] == "movsxd" and "*4]" in x[3] for x in lead), "missing table load")
    for index, pos in enumerate(range(base, limit, 4)):
        dest = rel32(d, pos, base)
        require(dest in by_addr, "bad dispatch target")
        first = by_addr[dest]
        stop = next(k for k in range(first, len(body))
                    if body[k][2].startswith(("j", "call", "ret", "ud2")))
        edge = body[stop]
        if index in (1, 2):
            require(edge[2] == "call" and call(edge, rela)[1] == (0x1681E60 if index == 1 else 0x1681E80),
                    "wrong resume failure path")
        states.append((hex(va), hex(load[0]), load[3], hex(end[0]), hex(base), index,
                       d[pos:pos+4].hex(), hex(dest), hex(edge[0]), edge[2], edge[3]))
    if va not in EXECUTORS:
        return

    def witness(x, meaning):
        site, n, m, args = x
        owners.append((hex(va), meaning, hex(site), text(d, site, n).hex(), m, args))

    j = next(j for j, a in tables if a == limit)
    require([x[2] for x in body[j-7:j+4]] ==
            ["lea", "mov", "mov", "sub", "mov", "cmovae", "lea", "lea", "movsxd", "add", "jmp"],
            "wrong CLI selector")
    require(body[j-4][3] == "rcx, 2" and body[j-3][3] == "edx, 0xc", "CLI tag arithmetic")
    for x in body[j-7:j+4]:
        witness(x, "selector")
    for k in range(3):
        pos = limit + 4*k
        dest = rel32(d, pos, limit)
        start = by_addr[dest]
        owners.append((hex(va), "command_index_" + str(k), hex(pos), d[pos:pos+4].hex(),
                       "rel32", hex(dest)))
        calls = [x for x in body[start:start+50] if x[2] == "call"]
        expect = [EXECUTORS[va]] if k < 2 else [0x422E410, 0x422ED40]
        require([call(x, rela)[1] for x in calls[:len(expect)]] == expect, "CLI callee")
        for x in calls[:len(expect)]:
            witness(x, f"index_{k}_call")
    for x in body:
        if x[2] == "lea" and (site := location(d, rela, rip(x))):
            witness(x, site)
        if x[2] == "call" and call(x, rela)[1] in (0x564D700, 0x564CCE0, 0x2B7B640):
            witness(x, "CLI_path")
    sites = [x[1] for x in owners if x[0] == hex(va)]
    require(len(set(x for x in sites if x.startswith("node/src/hl_node.rs:"))) == 8, "CLI sites")
    require(sorted(x for x in sites if x.startswith("l1/src/abci/")) ==
            ["l1/src/abci/state.rs:102:40", "l1/src/abci/state.rs:113:9"], "ABCI sites")


def survey(d, coverage):
    fdes = fde_index(d)
    rela = {slot: value for slot, kind, value in struct.iter_unpack("<QQq", d[0x6BE8:0x6BE8+0x163CC8])
            if kind == 8}
    imports = {}
    for slot, kind, _ in struct.iter_unpack("<QQq", d[0x6BE8:0x6BE8+0x163CC8]):
        if kind & 0xffffffff == 6:  # R_X86_64_GLOB_DAT
            off, = struct.unpack_from("<I", d, 0x340 + 24 * (kind >> 32))
            require(off < 0x30F5, "bad .dynstr offset")
            start = 0x3AF0 + off
            end = d.find(b"\0", start, 0x3AF0+0x30F5)
            require(end >= start, "missing symbol name terminator")
            imports[hex(slot)] = d[start:end].decode("ascii")
    require(rela[SLOT] == 0x1562120, "sampler relocation")
    closure = {int(r["start"], 16): r for r in json.loads(RUNTIME.read_text())["node_runtime_src_fdes"]}
    abci = {int(r["start"], 16) for r in json.loads(ABCI.read_text())["abci_src_fdes"]}
    with INVENTORY.open() as f:
        inventory = {int(r["start_va"], 16) for r in csv.DictReader(f, delimiter="\t")}
    with COUNTED.open() as f:
        counted = {int(r["start_va"], 16): r["set"] for r in csv.DictReader(f, delimiter="\t")
                   if r["set"] in ("A", "B", "C")}
    require(len(counted) == 877, "counted inventory changed")
    require(closure.keys() & abci == EXECUTORS.keys() | {0x564A680}, "ABCI overlap changed")
    samples = sampler_sites(d, fdes)
    sought = closure.keys() | samples.keys() | counted.keys()
    windows = {}
    allocated = set()
    for key in ("extent_mismatches", "windows"):
        for row in stream_rows(coverage, key):
            va = row["start"]
            if row["target"] != "node115":
                continue
            if key == "windows" and row["component"] == "node-runtime" and not row.get("dependency"):
                allocated.add(va)
                sought.add(va)
            if va in sought:
                require(va not in windows, "duplicate coverage")
                check_window(d, fdes[va][0], row)
                windows[va] = row

    def status(va):
        if va not in windows:
            return "absent"
        r = windows[va]
        if r.get("comparison_mode") == "extent-mismatch":
            return "extent-mismatch"
        if r["raw_equal"]:
            return "raw"
        return "qualified" if r["relocation_qualified"] else "different"

    headings = ["va", "end", "bytes", "fde_va", "body_sha256", "coverage", "component", "id"]
    rows = [headings + ["counted_set", "source_bytes", "abci_overlap", "sites"]]
    sampler = [headings + ["in_inventory", "counted_set", "call", "ff15", "next_file_order_call", "group", "callees"]]
    calls = [("va", "call_site", "bytes", "via", "destination")]
    states = [("va", "state_load", "load_operands", "jump", "table", "index", "rel32_le", "destination",
               "first_transfer", "mnemonic", "operands")]
    sleep = [("va", "bytes", "mnemonic", "operands")]
    owners = [("va", "evidence", "location", "bytes", "mnemonic", "operands")]
    groups = collections.defaultdict(list)
    for va in sorted(sought):
        size, fde = fdes[va]
        win = windows.get(va, {})
        head = [hex(va), hex(va+size), size, hex(fde), body_hash(text(d, va, size)), status(va),
                win.get("component", ""), win.get("id", "")]
        if va in closure:
            r = closure[va]
            require(int(r["end"], 16) == va+size and r["size"] == size, "closure extent")
            rows.append(head + [counted.get(va, "-"), win.get("source_bytes", win.get("bytes", "")), int(va in abci),
                                ",".join(r["sites"])])
        if va not in samples and va not in DISPATCH and va != TIME_LOCK:
            continue
        body = decode(d, va, size)
        edges = [(x, *call(x, rela)) for x in body if x[2] == "call"]
        if va in samples:
            k = next(j for j, edge in enumerate(edges) if edge[0][0] == samples[va])
            ins, via, target = edges[k]
            require((via, target) == (hex(SLOT), 0x1562120), "false sampler")
            dests = {target for _, _, target in edges if target is not None}
            family = [addr for addr in (0x4771F70, 0x47718A0, 0x5BB59D0, 0x1547530) if addr in dests]
            group = "+".join(map(hex, family)) or "other"
            groups[group].append(va)
            nxt = edges[k+1][2] if k+1 < len(edges) else None
            sampler.append(head + [int(va in inventory), counted.get(va, "-"), hex(ins[0]), text(d, ins[0], ins[1]).hex(),
                                   hex(nxt) if nxt else "", group, ",".join(map(hex, sorted(dests)))])
        if va in DISPATCH:
            check_dispatch(d, va, body, rela, states, owners)
        if va == TIME_LOCK:
            require(not any(x[2] == "jmp" and not x[3].startswith("0x") for x in body), "indirect jump")
            for site, n, m, op in body:
                if 0x5A37850 <= site < 0x5A378BC:
                    sleep.append((hex(site), text(d, site, n).hex(), m, op))
            branches = [(m, op) for _, _, m, op in sleep if m.startswith("j")]
            require(branches == [("je", "0x5a35fa0"), ("je", "0x5a37850"),
                                 ("jne", "0x5a38bd9"), ("jmp", "0x5a37852")], "time-lock branches")
            require(imports.get("0x64e11e8") == "clock_nanosleep", "time-lock slot")
        if va in DISPATCH or va == TIME_LOCK:
            for (site, n, _, _), via, dest in edges:
                calls.append((hex(va), hex(site), text(d, site, n).hex(), via, hex(dest) if dest else imports.get(via, "?")))

    def stats(items):
        return {"count": len(items), "bytes": sum(fdes[v][0] for v in items)}

    unmatched = {v for v in sought if status(v) in ("absent", "extent-mismatch")}
    exceptions = [("va", "counted_set", "component", "dependency", "bytes", "window_id")]
    for va in sorted((allocated - counted.keys()) | (counted.keys() - unmatched - allocated)):
        w = windows[va]
        exceptions.append((hex(va), counted.get(va, "-"), w["component"],
                           w.get("dependency", ""), w["bytes"], w["id"]))
    metrics = {
        "target": TARGET, "inputs_sha256": {str(p): digest(p) for p in (RUNTIME, ABCI, INVENTORY, COUNTED)},
        "coverage_sha256": digest(coverage),
        "closure": {k: stats([v for v in closure if status(v) == k])
                    for k in ("raw", "qualified", "different", "extent-mismatch", "absent")},
        "counted_inventory": {k: stats([v for v in counted if status(v) == k])
                              for k in ("raw", "qualified", "different", "extent-mismatch", "absent")},
        "allocated_in_counted": stats(allocated & counted.keys()),
        "allocated_outside_counted": stats(allocated - counted.keys()),
        "aligned_elsewhere_in_counted": dict(collections.Counter(
            windows[v]["component"] for v in counted.keys() - unmatched - allocated)),
        "counted_sampler_without_aligned": stats(samples.keys() & counted.keys() & unmatched),
        "dynamic_symbol_calls": dict(collections.Counter(x[4] for x in calls[1:] if x[3] in imports)),
        "direct_calls": sum(x[3] == "direct" for x in calls),
        "relative_calls": sum(x[3].startswith("0x") and x[4].startswith("0x") for x in calls),
        "closure_without_aligned": stats(closure.keys() & unmatched),
        "sampler": stats(samples), "sampler_without_aligned": stats(samples.keys() & unmatched),
        "sampler_groups": {k: {"all": stats(vs), "without_aligned": stats(set(vs) & unmatched),
                               "inventory_without_aligned": stats(set(vs) & unmatched & inventory)}
                           for k, vs in groups.items()},
        "outer_dispatch_entries": len(states)-1, "call_sites": len(calls)-1,
        "unresolved_calls": sum(x[4] == "?" for x in calls),
        "calls_per_body": dict(collections.Counter(x[0] for x in calls[1:])),
    }
    require(len(closure) == 99 and len(samples) == 151, "unexpected census")
    require(len(states) == 1 + sum((b-a)//4 for a, b in DISPATCH.values()), "missing states")
    controls(d, fdes, windows, rela)
    return {"sleep.tsv": tsv(sleep), "allocation.tsv": tsv(exceptions), "closure.tsv": tsv(rows), "sampler.tsv": tsv(sampler), "calls.tsv": tsv(calls),
            "outer-states.tsv": tsv(states), "owners.tsv": tsv(owners),
            "metrics.json": json.dumps(metrics, indent=2, sort_keys=True)+"\n"}


def controls(d, fdes, windows, rela):
    va = 0x2A64130
    for key, bad in (("end", va + 2429), ("target_body_sha256", "0"*64)):
        try:
            check_window(d, fdes[va][0], dict(windows[va], **{key: bad}))
        except ValueError:
            continue
        raise AssertionError("accepted corrupt " + key)
    va = 0x2CBBBE0
    body = decode(d, va, fdes[va][0])
    try:
        check_dispatch(d, va, body, {**rela, 0x64E1368: 0x1681E80}, [], [])
    except ValueError as e:
        require(str(e) == "wrong resume failure path", str(e))
    else:
        raise AssertionError("accepted redirected completion panic")
    base, limit = DISPATCH[va]
    require(rel32(d, limit, base) in {x[0] for x in body}, "lost adjacent-table counterexample")
    require(rel32(d, limit, base) != rel32(d, limit, limit), "false extra state")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true", help="regenerate only this packet's records")
    parser.add_argument("--coverage", type=Path, default=COVERAGE)
    args = parser.parse_args()
    require(digest(NODE) == TARGET, "wrong node")
    with NODE.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as d:
        reports = survey(d, args.coverage)
    for name, content in reports.items():
        path = HERE / name
        if args.write:
            path.write_text(content)
        else:
            require(path.read_text() == content, "changed " + name)
    print("RE-012 #3927 node115", TARGET)
    print("Capstone", capstone.__version__, "static only, no captured binary execution")
    print(reports["metrics.json"].strip())
    print("PASS: extent, hash, redirected panic and adjacent-table controls")


if __name__ == "__main__":
    main()
