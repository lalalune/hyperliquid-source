#!/usr/bin/env python3
"""RE-006 #3915. Test lower orderbook neighbour inferences against node #115."""
import bisect
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
ROOT = ITEMS.parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import fde_extents

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
LIMIT = 0x3800000
# Open at the reference revision. Pin both the caller start and call PC.
CALLS = {
    0x2c2e230: [(0x29414e0, 0x294162d)],
    0x2c2e7e0: [(0x2d40ae0, 0x2d41387)],
    0x2c2ebc0: [(0x2d417c0, 0x2d42177)],
    0x2c2f020: [(0x2a2fb70, 0x2a2fbe2), (0x2c0a610, 0x2c0a868)],
    0x2c2f7d0: [(0x250f1e0, 0x250f280), (0x2c1fd40, 0x2c2019d)],
    0x2c2f930: [(0x285e890, 0x285e9fa)],
    0x2c300a0: [(0x262aa00, 0x262ae09), (0x2bf2ed0, 0x2bf7276)],
    0x2e32e60: [(0x2e07a00, 0x2e082fb), (0x2e1da10, 0x2e1e82b)],
    0x2e332e0: [],
    0x2e33360: [],
}
TABLES = {0x2e332e0: 0x6451368, 0x2e33360: 0x64513f8}
LEDGERS = {
    "": "c52cc4963c997c3efc615b6b33ef54d1c6ebbcf896f82cd96b7f84a410595c27",
    "-s3": "3c986ddcae0768e31756475718142b24b828eb916f65180142ca0e969b8e2b01",
}


def require(ok, why):
    if not ok:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def ledger(suffix, bounds):
    p = ITEMS / ("RE-001-node115-fde-residual-ledger" + suffix) / "residual.tsv"
    require(sha(p.read_bytes()) == LEDGERS[suffix], "ledger snapshot")
    rows = {}
    for line in p.read_text().splitlines()[1:]:
        a, b, size, _, _, label = line.split("\t")
        a, b = int(a, 16), int(b, 16)
        if a < LIMIT and label == "first-party:orderbook":
            require(a not in rows and bounds[a] == b == a + int(size), "ledger/FDE")
            rows[a] = b
    return rows


def registration(rows):
    index = ROOT / "research/byte-windows.json"
    by_start = {a: None for a in rows}
    keys = sorted(rows)
    for path in [index] + [ROOT / s for s in json.loads(index.read_text())["shards"]]:
        for w in json.loads(path.read_text()).get("windows", []):
            if w["target"] != "node115":
                continue
            i = bisect.bisect_left(keys, w["end"]) - 1
            if i < 0 or rows[keys[i]] <= w["start"]:
                continue
            a = keys[i]
            require((a, rows[a]) == (w["start"], w["end"]) and by_start[a] is None,
                    "partial or duplicate overlap")
            by_start[a] = {k: w.get(k) for k in ("id", "component", "dependency", "target_body_sha256")}
    return by_start


def incoming(text, base, bounds, decode):
    # Find candidate E8s cheaply, then require a call instruction reached by
    # decoding from the containing FDE start. Do not count immediate bytes.
    keys = sorted(bounds)
    found = {a: [] for a in CALLS}
    i = text.find(b"\xe8")
    while 0 <= i < LIMIT - base:
        dest = base + i + 5 + struct.unpack_from("<i", text, i+1)[0]
        if dest in found:
            pc = base + i
            k = bisect.bisect_right(keys, pc) - 1
            if k >= 0 and pc < bounds[keys[k]]:
                a = keys[k]
                if (pc, 5, "call", hex(dest)) in decode(a):
                    found[dest].append((a, pc))
        i = text.find(b"\xe8", i+1)
    require(found == CALLS, "direct caller set")
    return found


def edge(a, pc, dest, code, base, bounds):
    require(a <= pc <= bounds[a] - 5 and dest in bounds, "FDE binding")
    op, delta = struct.unpack_from("<Bi", code, pc-base)
    require(op == 0xe8 and pc + 5 + delta == dest, "direct call")


def cycle(dyn, table, a, bounds):
    require(dyn[table+40] == a and dyn[table+32] in bounds, "vtable cycle")


def reject(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise RuntimeError("corruption accepted")


def main():
    node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(sha(node) == SHA, "capture")
    _, ranges, _ = fde_extents(node)
    bounds = {r["start"]: r["end"] for r in ranges if r["section"] == ".text"}
    s2, s3 = (ledger(key, bounds) for key in LEDGERS)
    require(len(s2) == 20 and len(s3) == 29 and s2.items() <= s3.items(), "snapshot membership")
    registered = registration(s3)
    print("node115", SHA, flush=True)
    elf = ELFFile(io.BytesIO(node))

    def section(name):
        s = elf.get_section_by_name(name)
        return s["sh_addr"], s.data()

    base, text = section(".text")
    rb, ro = section(".rodata")
    db, data = section(".data.rel.ro")
    dyn = {a: v for a, k, v in struct.iter_unpack("<QQq", section(".rela.dyn")[1]) if k == 8}
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def decode(a):
        return list(cs.disasm_lite(text[a-base:bounds[a]-base], a))

    calls = incoming(text, base, bounds, decode)
    for dest, sites in calls.items():
        for a, pc in sites:
            edge(a, pc, dest, text, base, bounds)
            # Redirect the actual displacement to a different, valid FDE.
            twin = next(x for x in CALLS if x != dest)
            corrupt = struct.pack("<Bi", 0xe8, twin - pc - 5)
            reject(edge, a, pc, dest, corrupt, pc, bounds)
    for a, table in TABLES.items():
        reject(cycle, {table+40: dyn[table+32], table+32: a}, table, a, bounds)
    reject(ledger, "", {**bounds, 0x2e32e60: bounds[0x2e32e60]-1})
    print("Rejected 12 redirected calls, two vtable swaps and one shortened FDE")
    records = []
    for a, b in s3.items():
        digest = sha(text[a-base:b-base])
        if registered[a]:
            require(registered[a]["target_body_sha256"] == digest, "registered body")
        record = dict(start=hex(a), end=hex(b), in_snapshot_2=a in s2, target_sha256=digest)
        if a not in CALLS:
            require(registered[a], "lost baseline registration")
            record["registration"] = registered[a]
            records.append(record)
            continue
        record["lower_calls"] = [[hex(k), hex(pc), text[pc-base:pc-base+5].hex()] for k, pc in calls[a]]
        instructions = decode(a)
        require(instructions[-1][0] + instructions[-1][1] == b, "incomplete decode")
        locations = []
        direct = []
        for pc, size, op, args in instructions:
            if op == "call" and args.startswith("0x") and int(args, 16) in bounds:
                direct.append([hex(pc), args])
            if op != "lea" or "rip + " not in args:
                continue
            ptr = pc + size + int(args.split("rip + ")[1].split("]")[0], 16)
            if ptr == TABLES.get(a):
                cycle(dyn, ptr, a, bounds)
                record["vtable"] = [hex(pc), hex(ptr), hex(dyn[ptr+32]), hex(dyn[ptr+40])]
            if ptr not in dyn or not db <= ptr <= db + len(data)-24:
                continue
            n, line, col = struct.unpack_from("<QII", data, ptr-db+8)
            offset = dyn[ptr] - rb
            if 0 < n <= 200 and 0 <= offset <= len(ro)-n:
                path = ro[offset:offset+n]
                if path.startswith(b"l1/src/") and path.endswith(b".rs"):
                    locations.append([hex(pc), hex(ptr), path.decode(), line, col])
        require(("vtable" in record) == (a in TABLES), "missing service table")
        record.update(locations=locations, direct_calls_to_fde=direct)
        records.append(record)
    for label, rows in (("S2", s2), ("S3", s3)):
        open_rows = CALLS.keys() & rows.keys()
        print(label, len(rows), "lower leads,", len(open_rows), "open at baseline,",
              sum(rows[a]-a for a in open_rows), "bytes")
    print("Subsequent registrations:", [hex(a) for a in CALLS if registered[a]])
    print(sum(map(len, calls.values())), "lower direct call sites and two vtable cycles")
    closure = json.loads((ITEMS / "RE-006-node115-orderbook-closure/records.json").read_text())
    shared = {int(r["start"], 16) for name in ("books_rs_caller_fdes", "core_book_slab_fdes",
              "extra_business_fdes") for r in closure[name]} & CALLS.keys()
    require(shared == {0x2c300a0}, "closure intersection")
    report = json.dumps(dict(node_sha256=SHA, lower_cutoff=hex(LIMIT), records=records), indent=2, sort_keys=True) + "\n"
    out = HERE / "records.json"
    require(out.read_text() == report, "edge or registration drift")
    print("records.json", sha(report.encode()), flush=True)
    for packet in ("perp-resting-lookup", "service-bracket"):
        subprocess.run([sys.executable, str(ITEMS / ("RE-006-i3915-" + packet) / "verify.py")],
                       check=True)


if __name__ == "__main__":
    main()
