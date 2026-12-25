"""Static path comparison for the third #115 status-10 sweep, issue #3915."""
import argparse
import hashlib
import subprocess
import json
from pathlib import Path
import struct
import sys

import capstone
import elftools

HERE = Path(__file__).resolve().parent
PRIOR = HERE.parent / "RE-006-i3915-callers"
INPUTS = {
    "compare.py": "7a4494e4ce47d123fb1eb9edd5163a93d84b406a44a101ed137a471ee5749ba5",
    "inline.py": "a8827a5715970ae365f2ac0ca2c18379c8dcdb11c1eaff1882d314db24dfab0f",
    "spot.py": "248b4da7ca20d9abcbba8e7c6da39eb365423aebe6459d6fba963735b968335f",
    "sweep.rs": "e99876cda01f66ebb4f49b703894e3dd383e835a2f1afddec19a4de6129ce2a5",
    "userrows.rs": "041aa94bc352f18b47633696ceb8120362e8e2940cd3bcd6ee95bdc6df04c8bf",
    "jem.rs": "6ed0c0cdbc0b73cb598a080879d64d59b703a162a477bc47dbb6de9eca0463ef",
    "spot.rs": "cf836e78a3ad4ba88e26ef4821c28b174ae9cfa76b6f89df1972d70cd10da247",
    "inline.json": "a01901c911ebfea559625f7b0f9d6857a835602b76d57773e5a9906955a3c467",
    "spot.json": "de2c3378e02e7a1ecdf22aaea61788052022563fde081d141afaa4a0c96ed71f"
}
for filename, expected in INPUTS.items():
    if hashlib.sha256((PRIOR/filename).read_bytes()).hexdigest() != expected:
        raise ValueError("Changed prior evidence " + filename)
sys.path.insert(0, str(PRIOR))
from compare import (Node, CS, RUST, SHA, PERSONALITY, build, check, helper, locate,
                     place, reject, sha, GOT, RESUME)
from inline import A, N, FIELDS, inspect

BASE = "7f21f18d2f99514a8d8d5c84635931ecb883bada"
TARGET = "d17794c3a202a975ac69e274273f66d8651d8ae446130046b821fd249b069adb"
RUST_BODY = "5ac1621f30fa72884bce94a3bae7adb4889c1d3d0755dd711ed7ea45cf133189"


def uleb(data, pos):
    value = 0
    for k in range(10):
        check(pos < len(data), "truncated ULEB128")
        byte = data[pos]
        pos += 1
        value |= (byte & 127) << (7*k)
        if byte < 128:
            check(k == 0 or byte != 0, "noncanonical ULEB128")
            return value, pos
    raise ValueError("oversized ULEB128")


def parse_callsites(data, ins):
    check(data[:2] == b"\xff\x9b", "LSDA encodings")
    typebase, i = uleb(data, 2)
    check(data[i] == 1 and i + typebase == 68, "LSDA types and ULEB128 offsets")
    size, i = uleb(data, i+1)
    end = i+size
    check(len(data) == 72 and end == 63 and data[end:] == b"\x7f" + bytes(8),
          "LSDA action table and null type entry")
    records = []
    while i < end:
        start, i = uleb(data, i)
        length, i = uleb(data, i)
        pad, i = uleb(data, i)
        action, i = uleb(data, i)
        check(i <= end and action in (0, 1) and (pad or not action), "action")
        stop = start+length
        check(start in ins and stop in {*ins, N} and pad in ins and stop > start and
              (not records or records[-1][1] <= start), "call-site bounds")
        records.append((start, stop, pad, action))
    check(len(records) == 10, "call-site count")
    return records


def frames(node, objects):
    cie, fde, table = objects
    bound = node.frames[A]
    check(len(cie) == 32 and cie[19:23] == bytes(4), "CIE reference")
    check(len(fde) == 88 and fde[8:12] == fde[17:21] == bytes(4)
          and fde[12:16] == struct.pack("<I", N) and fde[-4:] == bytes(4), "FDE reference")
    image = bytearray(cie)
    struct.pack_into("<i", image, 19, PERSONALITY-bound["cie"]-19)
    linked = bytearray(fde[:-4])
    struct.pack_into("<IIi", linked, 0, len(linked)-4, bound["fde"]+4-bound["cie"],
                     A-bound["fde"]-8)
    struct.pack_into("<i", linked, 17, bound["lsda"]-bound["fde"]-17)
    check(node.read(bound["cie"], 32, ".eh_frame") == image and
          node.read(bound["fde"], len(linked), ".eh_frame") == linked, "placed CIE and FDE")
    other = node.read(bound["lsda"], len(table), ".gcc_except_table")
    different = [k for k in range(len(table)) if table[k] != other[k]]
    check(different == [5] and (table[5], other[5]) == (0xB8, 0xA8), "LSDA bytes")
    return dict(frame=bound, source_cie=cie.hex(), source_fde=fde.hex(),
                linked_cie=image.hex(), linked_fde=linked.hex(),
                compiler_lsda=table.hex(), node_lsda=other.hex()), other


def decode(raw):
    result = {}
    for addr, n, m, operand in CS.disasm_lite(raw, A):
        off = addr-A
        entry = (n, m, operand, raw[off:off+n])
        result[off] = entry
    check(sum(x[0] for x in result.values()) == len(raw), "full decoding")
    for n, m, op, b in result.values():
        if m.startswith("j"):
            check(op.startswith("0x") and int(op, 16)-A in result, "internal branch")
    return result


def follow(ins, start, visited):
    # A chain has no observable instruction other than advancing the PC.
    chain = set()
    while True:
        check(start in ins and start not in chain, "jump-only cycle or bad successor")
        visited.add(start)
        chain.add(start)
        length, m, op, raw = ins[start]
        if m == "nop":
            start += length
        elif m == "jmp":
            check(raw[0] in (0xE9, 0xEB), "jump form")
            start = int(op, 16)-A
        else:
            return start


def outgoing(ins, pos):
    n, m, op, _ = ins[pos]
    if m.startswith("j"):
        check(m != "jmp", "expected a conditional transfer")
        return (int(op, 16)-A, pos+n)
    return () if m in ("ret", "ud2") else (pos+n,)


def semantic_record(sites, pc):
    covering = [(pad, action) for lo, hi, pad, action in sites if lo <= pc < hi]
    check(len(covering) <= 1, "overlapping call-site rows")
    return covering[0] if covering else None


def compare_paths(local, target, lsites, tsites):
    check(len(local) == len(target) == N, "function extent")
    x, y = decode(local), decode(target)
    lrows, trows = parse_callsites(lsites, x), parse_callsites(tsites, y)
    check(lrows[1:] == trows[1:] and lrows[0] == (0x438, 0x445, 0x6A2, 0)
          and trows[0] == (0x428, 0x435, 0x6A2, 0), "moved protected range")
    todo = [(0, 0)] + [(s[2], t[2]) for s, t in zip(lrows, trows, strict=True) if s[2]]
    visited_x, visited_y, seen = set(), set(), set()
    same, inverted, commuted, calls = [], [], [], []
    while todo:
        p, q = todo.pop()
        p = follow(x, p, visited_x)
        q = follow(y, q, visited_y)
        if (p, q) in seen:
            continue
        seen.add((p, q))
        _, m, operand, bx = x[p]
        _, mt, operand_t, by = y[q]
        if (p, q) == (0x1CD, 0x212):
            # mov r13,rbp reads rbp, writes only r13 and preserves flags.
            # xor eax,eax clears rax and sets flags, independently of rbp/r13.
            r = follow(x, p+x[p][0], visited_x)
            s = follow(y, q+y[q][0], visited_y)
            check(bx == y[s][3] == bytes.fromhex("4989ed") and
                  by == x[r][3] == bytes.fromhex("31c0"), "independent instruction pair")
            commuted.append([p, r, q, s])
            todo.append((r+x[r][0], s+y[s][0]))
            continue
        u, v = outgoing(x, p), outgoing(y, q)
        if m.startswith("j") or mt.startswith("j"):
            check(m.startswith("j") and mt.startswith("j"), "branch versus regular instruction")
            if m != mt:
                check({m, mt} == {"jb", "jae"}, "unexpected condition change")
                inverted.append([p, q])
                v = v[::-1]
            else:
                same.append([p, q])
        elif m == "call":
            check(mt == "call", "call correspondence")
            if bx != by:
                check((p, q) == (0x440, 0x430) and bx[0] == by[0] == 0xE8 and
                      operand == operand_t == "0x233c470", "relocated collector")
            else:
                check(p == q, "identical call bytes at different PCs")
            lx, ly = semantic_record(lrows, p), semantic_record(trows, q)
            check(lx == ly, "exception behavior at call")
            calls.append([p, q, lx])
        else:
            check(bx == by and (p == q or "rip" not in operand), f"operation differs {p:x} {q:x}")
            same.append([p, q])
        check(len(u) == len(v), "successor count")
        todo.extend(zip(u, v, strict=True))
    check(len(calls) == 13 and len(commuted) == 1, "all calls and special path")
    pads = []
    populations = []
    for ins, used in [(x, visited_x), (y, visited_y)]:
        pad = sorted(set(ins)-used)
        check(all(ins[pc][1] == "nop" for pc in pad), f"unvisited executable instructions {pad}")
        pads.append(pad)
        populations.append(dict(decoded=len(ins), reached=len(used), unreachable_nops=len(pad),
                                reached_bytes=sum(ins[k][0] for k in used)))
    return dict(compiler_callsites=lrows, node_callsites=trows, counts=populations,
                unreachable_nops=pads, same_effect=sorted(same), inverted=sorted(inverted),
                commuted=commuted, calls=sorted(calls))


def flipped(data, off):
    b = bytearray(data)
    b[off] ^= 1
    return bytes(b)


def controls(local, target, lsites, tsites):
    inputs = [local, target, lsites, tsites]
    survivors = {}
    rejected = 0
    for i, title in enumerate(("compiler", "target", "compiler_lsda", "target_lsda")):
        kept = []
        for pos in range(len(inputs[i])):
            changed = list(inputs)
            changed[i] = flipped(inputs[i], pos)
            try:
                compare_paths(*changed)
            except ValueError:
                rejected += 1
                continue
            kept.append(pos)
        if i < 2:
            code = decode(inputs[i])
            nops = {j for a, (n, m, _, _) in code.items() if m == "nop" for j in range(a, a+n)}
            check(set(kept) <= nops, f"accepted non-padding control {title} {set(kept)-nops}")
        else:
            check(not kept, "unprotected LSDA")
        survivors[title] = kept
    # These checks bypass input hashes. They replace complete instructions with
    # different valid encodings, apart from the deliberate truncation.
    changed_at = {
        "wrong_register": (0x1CD, "4989ec"),
        "zero_other_register": (0x21E, "31c9"),
        "wrong_unsigned_direction": (0x1C9, "7215"),
        "wrong_target": (0x1C9, "7353"),
        "wrong_compare": (0x1C5, "4883f809"),
        "jump_cycle": (0x1D0, "ebfe"),
        "wrong_collector": (0x440, "e800000000"),
        "skipped_compare": (0x1C5, "0f1f4000"),
    }
    for label, (off, patch) in changed_at.items():
        new = bytes.fromhex(patch)
        check(decode(local)[off][0] == len(new), label)
        corrupted = local[:off]+new+local[off+len(new):]
        decode(corrupted)
        reject(compare_paths, corrupted, target, lsites, tsites)
    reject(compare_paths, local[:-1], target, lsites, tsites)
    reject(compare_paths, local, target, tsites, lsites)
    return dict(low_bit_trials=sum(map(len, inputs)), rejected=rejected,
                accepted_padding=survivors, substitution_offsets=changed_at,
                truncation=1, swapped_lsda=1)



def spot_sites(lsda, instructions, n):
    check(lsda[:3] == b"\xff\xff\x01", "spot LSDA encoding")
    size, i = uleb(lsda, 3)
    end = size+i
    check(len(lsda) == (end+3)//4*4 and not any(lsda[end:]), "spot LSDA bounds")
    rows = []
    while i < end:
        start, i = uleb(lsda, i)
        length, i = uleb(lsda, i)
        pad, i = uleb(lsda, i)
        action, i = uleb(lsda, i)
        stop = start+length
        check(i <= end and not action and start in instructions and pad in instructions
              and stop in {*instructions, n} and stop > start, "spot call-site row")
        check(not rows or rows[-1][1] <= start, "overlapping spot call-site rows")
        rows.append((start, stop, pad, action))
    check(rows[-1][1] == n and len(rows) in (4, 6), "spot LSDA extent")
    return rows


def transitions(code, lsda, roles, paired, compiler):
    # Project to calls and conditional transfers. This checks topology only,
    # except for the documented optional-capacity predicate below.
    from compare import ERROR
    ins = decode(code)
    sites = spot_sites(lsda, ins, len(code))
    calls = [pc for pc, (_, m, _, _) in ins.items() if m == "call"]
    check(len(calls) == len(roles) == 15, "spot call count")
    call_id = {pc: i for i, pc in enumerate(calls)}
    pads = sorted({pad for _, _, pad, _ in sites if pad})
    check(len(pads) == 2 and all(semantic_record(sites, pc) is not None for pc in calls),
          "two distinct cleanup entries, all calls accounted for")
    # The compact target skips free on equality to the absent niche or zero.
    # Rust uses a signed comparison on the vector capacity. The predicates
    # coincide for the valid capacity domain and differ on invalid negatives.
    fold = None
    if not paired:
        if compiler:
            predicates = {
                0xD6: ("mov", "r12, qword ptr [rbx + 0x58]"),
                0x377: ("test", "r12, r12"),
                0x37A: ("jle", hex(A+0x38F)),
                0x37C: ("mov", "rdi, qword ptr [rbx + 0x60]"),
                0x380: ("shl", "r12, 5"),
                0x384: ("mov", "rsi, r12"),
            }
            fold = (0x37A, 0x38F, 0x37C)
        else:
            predicates = {
                0xD5: ("mov", "rcx, qword ptr [rbx + 0x58]"),
                0xDF: ("mov", "qword ptr [rsp + 0x18], rcx"),
                0x2D4: ("movabs", "r14, 0x8000000000000000"),
                0x367: ("mov", "rsi, qword ptr [rsp + 0x18]"),
                0x36C: ("cmp", "rsi, r14"),
                0x36F: ("je", hex(A+0x386)),
                0x371: ("test", "rsi, rsi"),
                0x374: ("je", hex(A+0x386)),
                0x376: ("mov", "rdi, qword ptr [rbx + 0x60]"),
                0x37A: ("shl", "rsi, 5"),
            }
            fold = (0x36F, 0x386, 0x376)
        check(all(pc in ins and ins[pc][1:3] == expected for pc, expected in predicates.items()),
              "optional capacity cleanup predicate")
    paths = []
    covered = set()
    work = [(0, ("entry",), frozenset())]
    for i, pad in enumerate(pads):
        work.append((pad, ("pad"+str(i),), frozenset()))
    while work:
        pos, events, visited = work.pop()
        while True:
            check(pos in ins and pos not in visited, "unexpected loop or fallthrough")
            visited = visited | {pos}
            covered.add(pos)
            z, m, op, _ = ins[pos]
            if fold is not None and pos == fold[0]:
                if not compiler:
                    covered.update([0x371, 0x374])
                work.append((fold[1], events+("skip optional free",), visited))
                pos = fold[2]
                events += ("optional free",)
                continue
            if m.startswith("j"):
                dest = int(op, 16)-A
                if m == "jmp":
                    pos = dest
                    continue
                work.append((dest, events+(m+" taken",), visited))
                events += (m+" fallthrough",)
            if m == "call":
                index = call_id[pos]
                events += ("call "+str(index),)
                if roles[index][1] in (ERROR, RESUME):
                    paths.append(events+("diverges",))
                    break
            if m in ("ret", "ud2"):
                paths.append(events+(m,))
                break
            pos += z
    # Allocation errors and _Unwind_Resume cannot return. A jmp/ud2
    # immediately after the former can be decoded but is never traversed.
    unused = sorted(set(ins)-covered)
    check(all(ins[k][1] in ("jmp", "ud2") for k in unused), "missed nonterminal instruction")
    handlers = []
    for pc in calls:
        row = semantic_record(sites, pc)
        handlers.append("outside" if row is None else "none" if not row[0] else pads.index(row[0]))
    return dict(instructions=len(ins), covered=len(covered), dead_after_divergence=unused,
                sites=sites, landing_pads=pads, handlers=handlers, calls=calls), sorted(paths)


def spot_results(node):
    from spot import SPOT, layout, build as spot_build, compare
    from collections import Counter
    saved = json.loads((PRIOR/"spot.json").read_bytes())
    builds = {}
    for units in (32, 1):
        built = spot_build(units, units == 32)
        check(built == spot_build(units, False), "two offline ThinLTO builds")
        pinned = saved["builds"][str(units)]
        check(sha(built[0]) == pinned["sha256"] and built[0].hex() == pinned["raw"]
              and built[2][2].hex() == pinned["lsda"], "previous spot body")
        builds[units] = built
        print("two identical ThinLTO builds", units, "units", len(built[0]), sha(built[0]))
    results = []
    for i, a in enumerate(SPOT):
        paired = a != 0x2D1EA60
        units = 32 if paired else 1
        trial = builds[units]
        original = compare(node, a, units, trial, builds[32])
        check(json.loads(json.dumps(original)) == saved["comparisons"][i], "prior spot evidence")
        roles = layout(a, units)
        compiler_table = trial[2][2]
        t = node.body(a)
        node_table = node.read(node.frames[a]["lsda"], len(compiler_table), ".gcc_except_table")
        left, lp = transitions(trial[0], compiler_table, roles, paired, True)
        right, rp = transitions(t, node_table, roles, paired, False)
        check(lp == rp and left["handlers"] == right["handlers"], "branch or cleanup traces")
        kinds = Counter(x[0] for x in lp)
        print(hex(a), dict(kinds), "projected traces match,", len(left["handlers"]), "LSDA roles")
        controls = 0
        for code, lsda, flag in [(trial[0], compiler_table, True), (t, node_table, False)]:
            for pc, (size, m, op, raw) in decode(code).items():
                if m not in ("je", "jne", "jle", "jno"):
                    continue
                pos = pc+(size == 6)
                try:
                    _, paths = transitions(flipped(code, pos), lsda, roles, paired, flag)
                except ValueError:
                    paths = None
                check(paths != lp, "condition inversion accepted")
                controls += 1
            # A one-byte shift in each nonzero landing pad either breaks the
            # encoding, leaves the instruction grid, or changes the handler.
            for rowno, site in enumerate(spot_sites(lsda, decode(code), len(code))):
                if not site[2]:
                    continue
                _, pos = uleb(lsda, 3)
                for _ in range(rowno*4+2):
                    _, pos = uleb(lsda, pos)
                altered = flipped(lsda, pos)
                reject(transitions, code, altered, roles, paired, flag)
                controls += 1
        results.append(dict(address=a, target_sha256=sha(t), compiler_sha256=sha(trial[0]),
                            target_lsda=node_table.hex(), compiler_lsda=compiler_table.hex(),
                            compiler=left, node=right, kinds=dict(kinds), trace_count=len(lp),
                            paths_sha256=sha(json.dumps(lp).encode()), controls=controls,
                            original_checks=original["controls"]))
    return results


def sweep_results(node):
    original = json.loads((PRIOR/"inline.json").read_bytes())
    trial = build("inline_tree", True)
    check(build("inline_tree", False) == trial, "two independent inline builds")
    raw, rows, objs, info = trial
    target = node.body(A)
    check(len(raw) == len(target) == N and sha(target) == TARGET and sha(raw) == RUST_BODY and
          raw.hex() == original["compiler_body"], "whole-section identity")
    layout = [(off, k, token, d) for off, _, k, token, d in FIELDS]
    local = place(A, N, raw, rows, layout)
    check(inspect(local, 0) == 397 and inspect(target, 1) == 398, "decoding")
    check([i for i in range(N) if raw[i] != target[i]] == original["raw_differences"] and
          [i for i in range(N) if local[i] != target[i]] == original["placed_differences"],
          "raw and placed differences")
    for source, target_off, k, name, dst in FIELDS:
        if k == 2:
            locate(node, dst, info[source])
        if k == 4 and dst != RESUME:
            node.edge(A, A+target_off-1, dst)
        if k != 2 and source in info:
            h = helper(node, GOT.get(dst, dst), name, info[source])
            check(h in original["helpers"], "helper comparison")
        for code, pc, col in [(local, source, 0), (target, target_off, 1)]:
            reject(inspect, flipped(code, pc), col)
    for edge in original["direct"]:
        check(node.edge(edge["parent"], edge["site"], edge["callee"]) == edge, "caller edge")
    frame, other = frames(node, objs)
    graph = compare_paths(local, target, objs[-1], other)
    bad = controls(local, target, objs[-1], other)
    print("two clean builds agree", hex(A), N, sha(raw))
    print("raw differences", len(original["raw_differences"]), "placed differences",
          len(original["placed_differences"]), "no registration")
    print("same linked CIE and FDE, LSDA offset 5 differs, all 10 actions checked")
    print("paired instructions", graph["counts"], "calls", len(graph["calls"]))
    print("inverted unsigned conditions", graph["inverted"], "independent pair", graph["commuted"])
    print("operand controls", 2*len(FIELDS), "single-bit controls", bad["low_bit_trials"],
          "rejected", bad["rejected"], "accepted NOP bytes",
          sum(map(len, bad["accepted_padding"].values())), "extra substitutions and malformed inputs",
          len(bad["substitution_offsets"])+bad["truncation"]+bad["swapped_lsda"])
    return dict(start=A, end=A+N, target_sha256=TARGET, compiler_sha256=RUST_BODY,
                linked_sha256=sha(local), graph=graph, unwind=frame,
                controls=bad, operand_controls=2*len(FIELDS))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    mode = parser.parse_args()
    version = subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True).strip()
    check(RUST in version and "host: x86_64-unknown-linux-gnu" in version, "toolchain")
    print("RE-006 #3915", HERE.name, "node #115", SHA, "base", BASE)
    print("python3 -B research/work-items/"+HERE.name+"/proof.py",
          "--write" if mode.write else "(check mode)")
    print(version, "Python", sys.version.split()[0], "Capstone", capstone.__version__,
          "pyelftools", elftools.__version__)
    node = Node()
    report = dict(node115=SHA, base=BASE, dependencies=INPUTS, sweep=sweep_results(node),
                  spot=spot_results(node))
    controls_total = sum(x["controls"] for x in report["spot"])
    print("new spot controls", controls_total, "prior spot controls",
          sum(x["original_checks"] for x in report["spot"]))
    out = HERE/"paths.json"
    payload = (json.dumps(report, indent=1)+"\n").encode()
    if mode.write:
        out.write_bytes(payload)
    check(out.read_bytes() == payload, "evidence changed")
    print(out.name, sha(payload), "static comparison only, no byte or gate claim")


if __name__ == "__main__":
    main()
