#!/usr/bin/env python3
"""Node #115: the rescheduled hash-signature record bodies 0x5afa7f0 / 0x5afadd0 (abci, RE-009, #3923).

`RE-017-hash-signature-record-115` reconstructs the record path of
`l1/src/abci/hash_signature_tracker.rs` (lines 107/123) for the outlined copies 0x27606d0 and
0x2760bc0 and excludes the two further copies 0x5afa7f0 and 0x5afadd0. Those two copies inline
the watermark / seal / prune step (lines 174/184) that the outlined copies call as 0x27605d0 /
0x27604d0. This script runs the real bytes of all four record bodies and both outlined step
bodies in the shared evaluator with every callee stubbed, and checks them against one
reconstruction: `record()` from tools/hash_signature_record_115.py for the record path, plus
`tail()` below for the step. It then flips every conditional jump of the two inline bodies and
runs deliberately wrong reconstructions as negative controls. The target is read, never
executed.

    python3 research/work-items/RE-009-i3923-hash-signature-record-inline-115/verify.py [--write]
"""
import argparse
import copy
import hashlib
import json
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import hash_signature_record_115 as base  # noqa: E402  merged RE-017 reconstruction
cpu = base.cpu

U64 = base.U64
PRUNE_WINDOW = 0xC350          # 50,000, saturating
ONCE_STATE = 0x64F01D8         # dword tested before the step's pending insert
ONCE_CELL = 0x64F01C0          # address the Once closure captures (closure -> &cell)
ONCE_VTABLE = 0x63FE250
ONCE_LOCATION = 0x63FE278
ONCE_SLOT = 0x64DF9F0
PRUNED_PTR = 0x7400_0000
SLOT = base.ARG7 + 0x800       # stack slot that holds &vset+0x30 for the outlined step

# Inline bodies: direct callees in call order (read from the call instructions, checked below).
INLINE = {
    0x5AFA7F0: {"prior": 0x57C9430, "drop_check": 0x5B1B250, "insert": 0x537B870,
                "pending": 0x4DBE1E0, "prune": 0x5376540, "drop_old": 0x5B18960},
    0x5AFADD0: {"prior": 0x57C96C0, "drop_check": 0x5B1B250, "insert": 0x537AA60,
                "pending": 0x4DBE1E0, "prune": 0x5376F80, "drop_old": 0x5B18960},
}
# Outlined step bodies called by the RE-017 record bodies.
OUTLINED = {
    0x27605D0: {"pending": 0x2DAF740, "prune": 0x28AC490},
    0x27604D0: {"pending": None, "prune": None},     # filled from the body's call order
}
UNWIND_RESUME = 0x63F0A50     # _Unwind_Resume@plt
TWIN_OF = {0x5AFA7F0: 0x27606D0, 0x5AFADD0: 0x2760BC0}


def default_wm():
    return int.from_bytes(bytes(0xC0 ^ i for i in range(0x80, 0x88)), "little")


class Machine(base.Machine):
    def stub_once(self, a):
        cell = self.load(a[2], 8)
        self.log.append(("once", a[0], a[1] & 0xFFFFFFFF, a[3], a[4],
                         None if cell is None else self.load(cell, 8)))

    def stub_pending(self, a):
        self.log.append(("pending", a[1], a[2], a[3], a[4]))

    def stub_prune(self, a):
        sp = self.get(cpu.RSP, 64)
        self.log.append(("prune", a[1], a[2], self.load(a[3], 8), a[4], self.load(sp, 8)))
        n = self.case.get("pruned", 0)
        self.store(a[0], 8, n)
        self.store(a[0] + 8, 8, PRUNED_PTR)
        self.store(a[0] + 16, 8, n)


def roles_for(image, callees):
    roles = {"drop_check": base.SHARED["drop_check"], "drop_old": base.SHARED["drop_old"]}
    roles.update({k: v for k, v in callees.items() if v is not None})
    for slot, role in base.SLOTS.items():
        if role != "memcmp":
            roles[role] = image.slots[slot]
    roles["once"] = image.slots[ONCE_SLOT]
    return roles


def setup(m, case):
    base.setup(m, case)
    m.store(base.TRACKER + 0x80, 8, case.get("wm", default_wm()))
    m.store(ONCE_STATE, 4, case.get("once", 0))


def finish(m):
    tracker = tuple(m.mem.get(base.TRACKER + i) for i in range(0x80, 0xB2))
    return tracker, tuple(m.log)


def drive(m, start):
    try:
        m.pc = start
        while True:
            m.steps += 1
            if m.steps > base.STEP_LIMIT:
                return ("limit",)
            m.step()
    except cpu.Done as done:
        if done.how != "ret":
            return ("stop", done.how)
    except cpu.ToolError as err:
        return ("error", str(err))
    return None


def run_record(image, start, callees, case, seen=None):
    m = Machine(image, case, roles_for(image, callees))
    setup(m, case)
    stop = drive(m, start)
    if seen is not None:
        seen |= m.seen
    if stop is not None:
        return stop
    tracker, log = finish(m)
    return ("ret", m.load(base.OUT, 2), m.mem.get(base.OUT + 2), tracker, log)


def run_step(image, start, callees, case):
    """Run an outlined step body (tracker, height, &slot, arg7) on its own."""
    m = Machine(image, case, roles_for(image, callees))
    setup(m, case)
    m.store(SLOT, 8, base.VSET + 0x30)
    m.set_reg(cpu.RDI, base.TRACKER)
    m.set_reg(cpu.RSI, case["height"])
    m.set_reg(cpu.RDX, SLOT)
    m.set_reg(cpu.RCX, base.ARG7)
    stop = drive(m, start)
    if stop is not None:
        return stop
    return ("ret",) + finish(m)


# ---------------------------------------------------------------- reconstruction

def tail(case, tracker, loc174, loc184, variant=None):
    """Watermark, pending insert, seal and prune for a vote whose insert selected a hash.
    Mutates `tracker` (bytes +0x80..+0xb2) and returns the callee rows."""
    h = case["height"]
    wm = int.from_bytes(bytes(tracker[0:8]), "little")
    if variant == "signed_max":
        signed = lambda v: v - (1 << 64) if v >> 63 else v  # noqa: E731
        new = h if signed(h) > signed(wm) else wm
    else:
        new = max(wm, h)
    tracker[0:8] = list(new.to_bytes(8, "little"))
    rows = []
    once = ("once", ONCE_STATE, 1, ONCE_VTABLE, ONCE_LOCATION, ONCE_CELL)
    if case.get("once", 0) != 0 and variant != "once_ignored":
        rows.append(once)
    pending = ("pending", base.TRACKER + 0x60, h, base.ARG7 + 0x60, loc174)
    seal_key = new if variant == "seal_on_watermark" else h
    if seal_key == case["boundary"]:
        tracker[0x10] = 1
        if variant != "seal_keeps_option":
            tracker[0x11] = 0
    if variant == "wrapping_cutoff":
        cutoff = (h - PRUNE_WINDOW) & U64
    else:
        cutoff = h - PRUNE_WINDOW if h >= PRUNE_WINDOW else 0
    prune = ("prune", base.TRACKER, cutoff, base.VSET + 0x30, 0, loc184)
    rows += [prune, pending] if variant == "prune_first" else [pending, prune]
    n = case.get("pruned", 0)
    if n and variant != "pruned_leak":
        rows.append(("dealloc", PRUNED_PTR, n * 8 & U64, 0))
    return rows


def record_inline(case, consts, variant=None):
    code, l107, l123, l174, l184 = consts
    base_variant = variant if variant in base.VARIANTS else None
    r = base.record(case, code, l107, l123, base_variant)
    tracker = list(case.get("wm", default_wm()).to_bytes(8, "little"))
    tracker += [0xC0 ^ i for i in range(0x88, 0x90)] + list(r[3])
    log = []
    for row in r[4]:
        if row[0] == "watermark":
            log += tail(case, tracker, l174, l184, variant)
        elif row[0] == "drop_old":
            log.append(("drop_old", 0x60))
        else:
            log.append(row)
    return ("ret", r[1], r[2], tuple(tracker), tuple(log))


def compose(r, case, remap, l174, l184):
    """Expand the stubbed step row of an outlined record run with tail()."""
    if r[0] != "ret":
        return r
    tracker = list(case.get("wm", default_wm()).to_bytes(8, "little"))
    tracker += [0xC0 ^ i for i in range(0x88, 0x90)] + list(r[3])
    log = []
    for row in r[4]:
        if row[0] == "watermark":
            log += tail(case, tracker, l174, l184)
        elif row[0] == "drop_old":
            log.append(("drop_old", 0x60))
        elif row[0] == "report":
            log.append(("report",) + remap[(row[1], row[2])])
        else:
            log.append(row)
    return normalize(("ret", r[1], r[2], tuple(tracker), tuple(log)))


def normalize(result):
    if result[0] != "ret":
        return result
    log = []
    for row in result[4]:
        if row[0] == "insert":
            row = row[:10] + (None,) + row[11:]
        log.append(row)
    return result[:4] + (tuple(log),)


# ---------------------------------------------------------------- static facts

def body_consts(image, start, want_lines):
    """Report code and the Locations the body loads, from its bytes."""
    insns = base.body_insns(image, start)[2]
    codes = []
    for prev, insn in zip(insns, insns[1:]):
        if insn.key == 0xFF and base.slot_of(image, insn) == 0x64E4EA8:
            if prev.key != 0xBF or prev.rex:
                raise base.Fail(f"report call at {insn.va:#x} is not preceded by mov edi, imm32")
            codes.append(struct.unpack_from("<I", image.data, prev.off + 1)[0])
    lines = {}
    for va, kind, target, note in base.call_rows(image, start):
        if kind == "location":
            line = int(note.split()[0][5:])
            if lines.setdefault(line, target) != target:
                raise base.Fail(f"{start:#x} loads two Locations for line {line}")
    if sorted(lines) != sorted(want_lines) or len(set(codes)) > 1:
        raise base.Fail(f"unexpected constants in {start:#x}: {codes} {sorted(lines)}")
    return (codes[0] if codes else None), lines


def direct_calls(image, start):
    return [t for va, kind, t, note in base.call_rows(image, start) if kind == "call"]


def check_call_order(image):
    out = {}
    for start, callees in INLINE.items():
        got = direct_calls(image, start)
        want = [callees[k] for k in ("drop_check", "prior", "insert", "pending", "prune", "drop_old")]
        # call order in the body; the landing pads repeat drop_old and resume unwinding
        order = [callees["drop_check"], callees["prior"], callees["insert"], callees["pending"],
                 callees["prune"], callees["drop_old"], UNWIND_RESUME, callees["drop_old"], UNWIND_RESUME]
        if got != order:
            raise base.Fail(f"{start:#x} direct calls {[hex(x) for x in got]} != {[hex(x) for x in order]}")
        out[f"{start:#x}"] = [f"{x:#x}" for x in want]
    a = direct_calls(image, 0x27605D0)
    b = direct_calls(image, 0x27604D0)
    if a != [OUTLINED[0x27605D0]["pending"], OUTLINED[0x27605D0]["prune"]] or len(b) != 2:
        raise base.Fail(f"outlined step calls {a} {b}")
    OUTLINED[0x27604D0] = {"pending": b[0], "prune": b[1]}
    return out


def inline_equal_outside_displacements(image):
    """Instruction-by-instruction: the two inline bodies differ only in rel32 / rip
    displacements and the report code immediate."""
    a = base.body_insns(image, 0x5AFA7F0)[2]
    b = base.body_insns(image, 0x5AFADD0)[2]
    if len(a) != len(b):
        return {"equal_length": False}
    diff_kinds = {}
    for x, y in zip(a, b):
        bx = image.data[x.off:x.off + x.size]
        by = image.data[y.off:y.off + y.size]
        if bx == by:
            continue
        if x.size != y.size or x.key != y.key:
            return {"equal_length": True, "shape_equal": False, "first": f"{x.va:#x}"}
        if x.key in (0xE8, 0xE9) or (isinstance(x.key, int) and 0x70 <= x.key <= 0x7F) or \
                (isinstance(x.key, tuple) and len(x.key) == 2 and 0x80 <= x.key[1] <= 0x8F):
            kind = "branch_rel"
        elif base.slot_of(image, x) is not None:
            kind = "rip_disp"
        elif x.key == 0xBF:
            kind = "report_code_imm"
        else:
            return {"equal_length": True, "shape_equal": False, "first": f"{x.va:#x}"}
        diff_kinds[kind] = diff_kinds.get(kind, 0) + 1
    return {"equal_length": True, "shape_equal": True, "instructions": len(a),
            "differing_instructions": dict(sorted(diff_kinds.items()))}


# ---------------------------------------------------------------- cases

def tail_cases():
    out = []
    signer = base.address(5)
    for wm in (0, 6, 7, 8, 0x8000_0000_0000_0005, default_wm()):
        for h in (7, PRUNE_WINDOW - 1, PRUNE_WINDOW, PRUNE_WINDOW + 1, 60_000, U64):
            for bsel in ("height", "next", "watermark"):
                boundary = {"height": h, "next": (h + 1) & U64, "watermark": max(wm, h)}[bsel]
                for once in (0, 1):
                    for pruned in (0, 3):
                        for old in (base.HASH, base.OTHER_HASH[0]):
                            out.append({
                                "name": f"tail/{bsel}", "members": [3, 5, 9], "fanout": 11,
                                "signer": signer, "pred": 1, "sealed": int(h == 7 and once == 1),
                                "height": h, "boundary": boundary, "flag": 0x8000_0003,
                                "check": base.CHECK_OUT, "prior": 0, "old": old, "wm": wm,
                                "once": once, "pruned": pruned})
    return out


def all_cases():
    return base.cases() + tail_cases()


def outcome(result):
    if result[0] != "ret":
        return result[0]
    roles = ",".join(row[0] for row in result[4])
    t = result[3]
    seal = f"s{t[0x10]}o{t[0x11]}"
    return f"{result[1]:#x}/{'unset' if result[2] == 0xEE else result[2]}/{seal}/{roles}"


VARIANTS = base.VARIANTS + ("signed_max", "wrapping_cutoff", "seal_keeps_option", "seal_on_watermark",
                            "prune_first", "once_ignored", "pruned_leak")


def mutants(image, start, callees, cases_, real, reached):
    seen, sample = set(), []
    for i, c in enumerate(cases_):
        k = (outcome(real[i]), c["name"], c["pred"], c["sealed"], c["height"] == c["boundary"],
             c.get("once", 0), c.get("pruned", 0))
        if k not in seen:
            seen.add(k)
            sample.append(i)
    rows = []
    for va, op_off in base.jcc_sites(image, start):
        data = bytearray(image.data)
        data[op_off] ^= 1
        mutant = copy.copy(image)
        mutant.data = bytes(data)
        mutant.cache = {}
        killer = None
        for i in sample:
            if normalize(run_record(mutant, start, callees, cases_[i])) != real[i]:
                killer = i
                break
        verdict = "killed" if killer is not None else "unreached" if va not in reached else "survived"
        rows.append((va, op_off, verdict, killer))
    return rows, len(sample)


def generate():
    image = base.load_image()
    files, summary = {}, {"target_sha256": base.SHA256, "source": base.SOURCE.decode()}
    summary["inline_direct_callees"] = check_call_order(image)
    summary["inline_twin_shape"] = inline_equal_outside_displacements(image)
    cases_ = all_cases()
    summary["cases_per_body"] = len(cases_)
    summary["tail_cases"] = len(tail_cases())
    consts = {}
    for start in INLINE:
        code, lines = body_consts(image, start, (107, 123, 174, 184))
        consts[start] = (code, lines[107], lines[123], lines[174], lines[184])
    step_consts = {}
    for start in OUTLINED:
        _, lines = body_consts(image, start, (174, 184))
        step_consts[start] = (lines[174], lines[184])
    mismatches, bodies, case_lines = 0, {}, ["#\tname\twm\theight\tboundary\tonce\tpruned\told\toutcome\tverdict"]
    real_by = {}
    for start, callees in INLINE.items():
        real, counts, h, seen = [], {}, hashlib.sha256(), set()
        bad = 0
        for i, case in enumerate(cases_):
            got = normalize(run_record(image, start, callees, case, seen))
            want = normalize(record_inline(case, consts[start]))
            ok = got == want
            bad += not ok
            real.append(got)
            key = outcome(got)
            counts[key] = counts.get(key, 0) + 1
            h.update(key.encode() + b"\n")
            if start == min(INLINE) and case["name"].startswith("tail/"):
                case_lines.append("\t".join([str(i), case["name"], f"{case['wm']:#x}", f"{case['height']:#x}",
                                             f"{case['boundary']:#x}", str(case["once"]), str(case["pruned"]),
                                             "same" if case["old"] == base.HASH else "diff", key,
                                             "match" if ok else "MISMATCH"]))
        mismatches += bad
        insns = base.body_insns(image, start)[2]
        lo, hi = image.fde_of(start)
        bodies[f"{start:#x}"] = {
            "fde": [f"{lo:#x}", f"{hi:#x}"], "instructions": len(insns),
            "instructions_reached": sum(1 for x in insns if x.va in seen),
            "report_code": consts[start][0],
            "locations": {str(n): f"{v:#x}" for n, v in zip((107, 123, 174, 184), consts[start][1:])},
            "mismatches": bad, "outcomes": len(counts), "result_digest": h.hexdigest()}
        real_by[start] = (real, seen)
    summary["inline_bodies"] = bodies
    # The outlined record twins must give the same per-case outcome sequence modulo the step.
    # Check the outlined step bodies directly against tail().
    step_rows, step_bad = [], 0
    for start, callees in OUTLINED.items():
        l174, l184 = step_consts[start]
        bad = 0
        for case in tail_cases():
            got = run_step(image, start, callees, case)
            tracker = list(case["wm"].to_bytes(8, "little")) + [0xC0 ^ i for i in range(0x88, 0xB2)]
            tracker[0x10] = case["sealed"]
            rows = tail(case, tracker, l174, l184)
            ok = got == ("ret", tuple(tracker), tuple(rows))
            bad += not ok
        step_bad += bad
        step_rows.append({"body": f"{start:#x}", "callees": {k: f"{v:#x}" for k, v in callees.items()},
                          "locations": {"174": f"{l174:#x}", "184": f"{l184:#x}"},
                          "cases": len(tail_cases()), "mismatches": bad})
    summary["outlined_steps"] = step_rows
    mismatches += step_bad
    # Binary-to-binary: each outlined record copy (RE-017, step stubbed) composed with tail()
    # must equal the inline copy, after mapping the copy's own report code and Locations.
    twin_agree = {}
    for start, twin in TWIN_OF.items():
        tcode, tlines = body_consts(image, twin, (107, 123))
        code, l107, l123, l174, l184 = consts[start]
        remap = {(tcode, tlines[107]): (code, l107), (tcode, tlines[123]): (code, l123)}
        bad = 0
        for i, case in enumerate(cases_):
            got = compose(base.normalize(base.run_body(image, twin, case)), case, remap, l174, l184)
            bad += got != real_by[start][0][i]
        twin_agree[f"{start:#x}~{twin:#x}"] = {"cases": len(cases_), "mismatches": bad,
                                               "outlined_report_code": tcode}
    summary["record_path_agrees_with_outlined_twin"] = twin_agree
    summary["mismatches"] = mismatches
    # negative controls
    neg = {}
    for v in VARIANTS:
        caught, first = 0, None
        for i, case in enumerate(cases_):
            if normalize(record_inline(case, consts[min(INLINE)], v)) != real_by[min(INLINE)][0][i]:
                caught += 1
                first = i if first is None else first
        neg[v] = {"caught_cases": caught, "first_case": first}
    summary["negative_controls"] = neg
    mut_lines = ["body\tjcc_va\tfile_offset_flipped\tverdict\tfirst_killing_case"]
    tally = {"killed": 0, "survived": 0, "unreached": 0}
    for start, callees in INLINE.items():
        real, seen = real_by[start]
        rows, n = mutants(image, start, callees, cases_, real, seen)
        summary.setdefault("mutation_sample_cases", {})[f"{start:#x}"] = n
        for va, off, verdict, killer in rows:
            tally[verdict] += 1
            mut_lines.append(f"{start:#x}\t{va:#x}\t{off:#x}\t{verdict}\t{'-' if killer is None else killer}")
    summary["mutants"] = tally
    call_lines = ["body\tsite\tkind\ttarget\tnote"]
    for start in list(INLINE) + list(OUTLINED):
        for va, kind, target, note in base.call_rows(image, start):
            call_lines.append(f"{start:#x}\t{va:#x}\t{kind}\t{target:#x}\t{note}")
    files["tail_cases.tsv"] = "\n".join(case_lines) + "\n"
    files["mutants.tsv"] = "\n".join(mut_lines) + "\n"
    files["calls.tsv"] = "\n".join(call_lines) + "\n"
    files["summary.json"] = json.dumps(summary, indent=1, sort_keys=True) + "\n"
    return summary, files


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--write", action="store_true", help="rewrite the recorded outputs")
    args = p.parse_args(argv)
    try:
        summary, files = generate()
    except base.Fail as err:
        print(f"error: {err}", file=sys.stderr)
        return 1
    stale = []
    for name, text in files.items():
        path = HERE / name
        if args.write:
            path.write_text(text)
        elif not path.exists() or path.read_text() != text:
            stale.append(name)
    good = (summary["mismatches"] == 0 and summary["mutants"]["survived"] == 0
            and all(v["mismatches"] == 0 for v in summary["record_path_agrees_with_outlined_twin"].values())
            and all(v["caught_cases"] > 0 for v in summary["negative_controls"].values())
            and summary["inline_twin_shape"].get("shape_equal"))
    print(json.dumps({"mismatches": summary["mismatches"], "mutants": summary["mutants"],
                      "twin_agree": summary["record_path_agrees_with_outlined_twin"],
                      "stale": stale}, sort_keys=True))
    if stale:
        return 3
    return 0 if good else 2


if __name__ == "__main__":
    sys.exit(main())
