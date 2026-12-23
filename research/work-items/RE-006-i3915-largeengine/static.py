"""Decode whole FDEs and check cross-specialization call and priority paths."""
from collections import Counter, defaultdict
import json
import struct
import sys

import capstone as cs
from capstone import x86 as C

from common import (ADD, COPY_LENGTHS, FILL_COPIES, HERE, PERP, PHASES, SHA, SPOT,
                    digest, image, require, save, v, x)
from fde_extents import eh_frame_records

MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True
OUTLINES = (0x5911890, 0x5911b30)
LOCATION = ("l1/src/book/book/impl_insert_order.rs", 537, 45)
TABLES = ((0x5ec788, 0x936ecc, 0x936f14), (0x5ec7ac, 0x936ef0, 0x936f38))
PRIORITY = [
    # function, priority branch, successor branch, source location
    (PERP[0], 0x23ee916, 0x23ee974, 0x23eea50),
    (SPOT[0], 0x23f39cf, 0x23f3a2a, 0x23f3b01),
    (OUTLINES[0], 0x5911937, 0x591198a, 0x5911a48),
    (OUTLINES[1], 0x5911bd7, 0x5911c2a, 0x5911ce8),
]


def rip(row):
    for o in row.operands:
        if o.type == C.X86_OP_MEM and o.mem.base == C.X86_REG_RIP:
            return row.address + row.size + o.mem.disp
    return None


def direct(row):
    return row.operands[0].imm if row.operands[0].type == C.X86_OP_IMM else None


def xrefs(im, targets):
    """Find E8 references in .text only, decoded forward from a covering FDE."""
    lo, raw = im.text_bytes()
    result = defaultdict(list)
    off = -1
    while True:
        off = raw.find(b"\xe8", off+1)
        if off < 0 or off+5 > len(raw):
            break
        dst = lo + off + 5 + struct.unpack_from("<i", raw, off+1)[0]
        if dst not in targets:
            continue
        try:
            f, _ = im.fde(lo+off)
        except x.EvidenceError:
            continue
        row = next((r for r in MD.disasm_lite(v.fde_body(im, f), f) if r[0] >= lo+off), None)
        if row and row[:3] == (lo+off, 5, "call"):
            result[dst].append((f, lo+off))
    return result


def branch_map(im, code, pool, edges):
    """Check every jump, including signed 32-bit table entries and replay edges."""
    starts = set(code)
    rows = list(code.values())
    jump = {}
    tables = {}
    for i, r in enumerate(rows):
        if not r.group(cs.CS_GRP_JUMP):
            continue
        if direct(r) is not None:
            targets = [direct(r)]
            if r.mnemonic != "jmp":
                targets.append(r.address + r.size)
        else:
            index = len(tables)
            require(r.mnemonic == "jmp" and index < 3 and pool is not None, "unexpected dispatch")
            count, table = (5, pool) if not index else (4, pool + 20)
            loads = [s for s in rows[i-10:i] if s.mnemonic == "lea" and rip(s) == table]
            require(len(loads) == 1, "jump table address")
            load = loads[0]
            j = rows.index(load)
            require(rows[j+1].mnemonic == "movsxd" and rows[j+1].operands[1].mem.scale == 4
                    and rows[j+2].mnemonic == "add", "dispatch sequence")
            spans = struct.unpack_from("<" + "i"*count, im.blob, im.offset(table))
            targets = [table+d for d in spans]
            tables[hex(r.address)] = dict(table=hex(table), load=hex(load.address),
                                          targets=[hex(t) for t in targets],
                                          observations={hex(t): n for t, n in edges[r.address].items()})
        require(set(targets) <= starts, f"outside body or misaligned branch {r.address:#x}")
        require(edges[r.address].keys() <= set(targets), "unexpected replay edge")
        jump[r.address] = targets
    require(len(tables) == (0 if pool is None else 3), "table count")
    return {"jump_sites": len(jump), "observed_jump_sites": sum(bool(edges[a]) for a in jump),
            "table_dispatches": tables}


def phase_path(im, code, market, index, gate, successor, loc):
    link = ("perp-link", "spot-link")[market]
    sequence = [0x518e690 if index else 0x23fea20] + [
        PHASES[p][index] for p in ("priority-range", "priority-next", link, link, "priority-insert")]
    calls = [(r.address, direct(r)) for r in code.values()
             if r.mnemonic == "call" and direct(r) in sequence]
    require([d for _, d in calls] == sequence, "priority subsequence")
    refresh, lower, advance, ordinary, priority, insert = (a for a, _ in calls)
    require(refresh < gate < lower < advance < successor < ordinary < priority < loc < insert,
            "priority call order")
    require(code[gate].mnemonic == "jne" and successor < direct(code[gate]) < ordinary,
            "wrong unprioritized arm")
    require(code[successor].mnemonic == "je" and ordinary < direct(code[successor]) < priority,
            "wrong fallback")
    checks = [r for a, r in code.items() if refresh < a < gate and r.mnemonic == "cmp"]
    require(len(checks) == 1 and checks[0].op_str.endswith("], 1"), "priority flag")
    require(any(advance < a < successor and r.mnemonic == "test" and r.op_str == "rax, rax"
                for a, r in code.items()), "successor presence")
    absent = direct(code[successor])
    require(code[absent].mnemonic == "mov" and "+ 0x20]" in code[absent].op_str
            and any(absent < a < absent + 16 and r.mnemonic == "lea" and "+ 0x28]" in r.op_str
                    for a, r in code.items()), "level fallback cursor")
    require(any(ordinary < a < absent and r.mnemonic == "cmp" and "+ 0x20], 0" in r.op_str
                for a, r in code.items()), "plain cursor initialization")
    slot = rip(code[loc])
    require(im.location(slot, im.relative()) == LOCATION, "source line")
    return {"steps": [f"{a:x}>{d:x}" for a, d in calls],
            "priority": [hex(gate), checks[0].op_str, hex(direct(code[gate]))],
            "fallback": [hex(successor), hex(absent)], "location": [hex(loc), hex(slot)]}


def helper_sites(code, market, index):
    rows = list(code.values())
    phases = {ts[index]: name for name, ts in PHASES.items()}
    phases.update({
        OUTLINES[market]: "outlined-link",
        0x26dc590: "tree-vacant", 0x51d3200: "tree-lookup-insert", 0x243cc80: "tree-insert",
        0x26f5c10: "hashed-lookup", 0x4ef4010: "lookup",
    })
    found = defaultdict(list)
    for i, row in enumerate(rows):
        if row.mnemonic != "call":
            continue
        dst = direct(row)
        if dst in phases:
            found[phases[dst]].append(hex(row.address))
        if rip(row) == 0x64dfb50:
            require(any(r.op_str == "edx, 0x14" for r in rows[i-5:i]), "20 byte compare")
            found["memcmp20"].append(hex(row.address))
        if dst == 0x26f5c10:
            require("0xf1357aea2e62a9c5" in rows[i-5].op_str and rows[i-4].mnemonic == "imul"
                    and rows[i-3].mnemonic == "rol" and rows[i-3].op_str.endswith("0x14"),
                    "lookup mix")
    expected = {"add": 1, "spot-leg" if market else "maker": 2,
                "spot-reduce-size" if market else "perp-reduce-size": 1 if market else 3,
                "spot-queue" if market else "perp-queue": 1}
    if index:
        expected.update({"outlined-link": 1, "tree-lookup-insert": 3, "lookup": 1 if market else 2})
    else:
        expected.update({"tree-vacant": 2, "memcmp20": 2, "tree-insert": 1,
                         "hashed-lookup": 1 if market else 2})
    for key, n in expected.items():
        require(len(found[key]) == n, "call sites " + key)
    return dict(found)


def compare_siblings(a, b):
    """Count actual differences, without changing any bytes."""
    x0, x1 = next(iter(a)), next(iter(b))
    kinds = Counter()
    unequal = 0
    changes = []
    for p, q in zip(a.values(), b.values(), strict=True):
        require((p.address-x0, p.size, p.mnemonic) == (q.address-x1, q.size, q.mnemonic),
                "sibling alignment")
        if p.bytes == q.bytes:
            continue
        diffs = [i for i in range(p.size) if p.bytes[i] != q.bytes[i]]
        unequal += len(diffs)
        if p.mnemonic == "call" and direct(p) and direct(q):
            kind = "rel32"
            lo, length = p.imm_offset, p.imm_size
        elif rip(p) and rip(q):
            kind = "rip32"
            lo, length = p.disp_offset, p.disp_size
        else:
            kind = "shifted_field"
            lo, length = p.disp_offset, p.disp_size
            require(p.disp >= 0x7c0 and q.disp - p.disp == 0xb70 and length == 4
                    and (lo, length) == (q.disp_offset, q.disp_size), "exchange displacement")
        require(set(diffs) <= set(range(lo, lo+length)), "sibling operand extent")
        kinds[kind] += 1
        if kind == "shifted_field":
            changes.append([hex(p.address), p.op_str, hex(q.address), q.op_str])
    print("sibling differences", hex(x0), hex(x1), unequal, "bytes", dict(kinds))
    return {"unequal_bytes": unequal, "unequal_instructions": dict(kinds), "field_shifts": changes}


def main():
    im = image()
    print(HERE.name, SHA, sys.version.split()[0], cs.__version__)
    replays = json.loads((HERE/"engines.json").read_text())
    require(replays["sha256"] == SHA, "wrong trace")
    entries = PERP + SPOT + OUTLINES
    fdes = {a["start"]: a for a in eh_frame_records(im.blob, im.sections)[1] if a["start"] in entries}
    refs = xrefs(im, set(entries) | {ADD[0]})
    require([len(refs[a]) for a in (PERP[0], SPOT[0], ADD[0])] == [4, 3, 5], "large xrefs")
    imports = v.r.imports(im)
    require(imports[0x64dfb50] == "memcmp", "wrong import")
    relative = im.relative()
    ledger = ["fde\tsite\tencoding\toperand\treferent\twhole_replay_calls"]
    result = dict(sha256=SHA, source=LOCATION, functions={}, smaller_pairs={}, priority_paths={},
                  incoming={hex(t): [f"{a:x}@{b:x}" for a, b in refs[t]] for t in sorted(refs)})
    functions = {}
    for start in entries:
        raw = v.fde_body(im, start)
        rows = list(MD.disasm(raw, start))
        code = {r.address: r for r in rows}
        functions[start] = code
        require(len(rows) == len(code) and sum(r.size for r in rows) == len(raw)
                and rows[-1].address + rows[-1].size == fdes[start]["end"], "incomplete FDE")
        hits = defaultdict(Counter)
        pool = None
        record = {"file": hex(im.offset(start)), "bytes": len(raw), "sha256": digest(raw),
                  "unwind": {k: hex(d) if isinstance(d, int) else d for k, d in fdes[start].items()},
                  "instructions": len(code)}
        if start not in OUTLINES:
            market = int(start in SPOT)
            index = (PERP, SPOT)[market].index(start)
            family = ("perp", "spot")[market]
            replay = replays[family]["engines"][hex(start)]
            require(int(replay["wrapper"], 16) in {a for a, _ in refs[start]}, "wrong entry")
            for edge, n in replay["edge_counts"].items():
                a, b = (int(s, 16) for s in edge.split(">"))
                require(a in code and (code[a].group(cs.CS_GRP_JUMP) or code[a].mnemonic == "call"),
                        "edge start")
                hits[a][b] += n
            record["observed_instructions"] = replay["unique_engine_instructions"]
            record["sites"] = helper_sites(code, market, index)
            pool = TABLES[market][index]
        record.update(branch_map(im, code, pool, hits))
        if start in OUTLINES:
            del record["observed_jump_sites"]
        copies = {}
        if start in SPOT:
            copies = dict(zip(FILL_COPIES[SPOT.index(start)], COPY_LENGTHS, strict=True))
            require(imports[0x64df508] == "memcpy", "wrong copy slot")
            record["copy_sizes"] = {hex(a): n for a, n in copies.items()}
        kinds = Counter()
        called = 0
        for row in rows:
            if row.mnemonic != "call":
                continue
            if direct(row):
                d, target = "rel32", hex(direct(row))
            elif rip(row):
                slot = rip(row)
                d, target = "rip32", f"{slot:x}>" + (imports[slot] if slot in imports else hex(relative[slot]))
            else:
                require(row.address in copies and hits[row.address], "unresolved register call")
                d, target = "register", row.op_str + ">memcpy[observed]"
            if row.address in copies:
                require(row.mnemonic == "call" and "memcpy" in target and hits[row.address],
                        "missing memcpy")
            kinds[d] += 1
            n = sum(hits[row.address].values())
            called += int(n != 0)
            count = "-" if start in OUTLINES else str(n)
            ledger.append(f"{start:x}\t{row.address:x}\t{row.bytes.hex()}\t{d}\t{target}\t{count}")
        record["calls"] = dict(kinds)
        if start not in OUTLINES:
            record["observed_call_sites"] = called
        result["functions"][hex(start)] = record
        print(hex(start), len(raw), "bytes", len(code), "instructions", dict(kinds),
              "observed call sites", record.get("observed_call_sites", "-"), "xrefs", len(refs[start]))
    for i, (start, gate, successor, loc) in enumerate(PRIORITY):
        result["priority_paths"][hex(start)] = phase_path(
            im, functions[start], i % 2, i // 2, gate, successor, loc)
    for name, (_, p, q) in zip(("perp", "spot"), (PERP, SPOT), strict=True):
        result["smaller_pairs"][name] = compare_siblings(functions[p], functions[q])
        def relative_dispatch(f):
            tables = result["functions"][hex(f)]["table_dispatches"]
            return {int(j, 16)-f: [int(dst, 16)-f for dst in table["targets"]]
                    for j, table in tables.items()}
        require(relative_dispatch(p) == relative_dispatch(q), "sibling jump tables")
    raw = ("\n".join(ledger) + "\n").encode()
    if "--write" in sys.argv:
        (HERE/"calls.tsv").write_bytes(raw)
    require((HERE/"calls.tsv").read_bytes() == raw, "call ledger drift")
    result["calls_sha256"] = digest(raw)
    print("calls.tsv", len(ledger)-1, digest(raw))
    save("static.json", result)


if __name__ == "__main__":
    main()
