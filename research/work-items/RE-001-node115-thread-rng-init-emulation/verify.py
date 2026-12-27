#!/usr/bin/env python3
"""RE-001: interpret the #115 thread_rng init closure 0x5bb9387..0x5bb954d and the first draw of a fresh ThreadRng.

Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured node is never executed; tools/x86_115.py interprets the authenticated bytes. This extends
RE-001-node115-thread-rng-tls-emulation: the lazy initializer 0x5bb9340 now runs its init closure instead
of a supplied Rc. Hooks stand in for the entropy provider, CPU detection, the call taken when the .data
word 0x64fdfb8 is nonzero, the allocator, the allocation-failure handler and the error panic 0x5bb9790.
The ChaCha seed initializer 0x5bb99e0, the Rc store, the TLS prologue and the draw window are interpreted.

Default mode fails on any difference from rows.tsv or verification.json; --write regenerates both.
"""
import argparse
import hashlib
import importlib.util
import json
import struct
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
_spec = importlib.util.spec_from_file_location(
    "tls_emulation", ROOT / "research/work-items/RE-001-node115-thread-rng-tls-emulation/verify.py")
t = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(t)
r, x = t.r, t.x

ONCE_WORD, ONCE_SLOT, ONCE_TARGET = 0x64FDFB8, 0x64DF9F0, 0x5C87D50
ONCE_VTABLE, ONCE_LOCATION = 0x64BD6A0, 0x64BD728
INIT_ERROR, ERROR_VTABLE = 0x5BB9790, 0x64BD7C0
RCBOX = 0x170
VECTORS = ROOT / "src/node115-rng-buffer-selection/tests/target_init.tsv"  # byte copy replayed by Rust
MARK = 0xC3                     # every RcBox byte before the closure runs
ARMS = {  # label -> instruction range of 0x5bb9340
    "closure": (t.LAZY_INIT, t.LAZY_STORE), "store": (t.LAZY_STORE, 0x5BB9598),
    "once": (0x5BB9598, 0x5BB95C6), "rcbox-oom": (0x5BB95C6, 0x5BB95D6),
    "unreachable": (0x5BB95D6, 0x5BB95EF), "entropy-error": (0x5BB95EF, t.LAZY_END)}
RIP_OPERANDS = {  # instruction -> rip-relative operand (Capstone); none of these bodies is interpreted
    0x5BB97B6: 0x436DC3,        # 0x5bb9790: format template
    0x5BB97BD: 0x64BD6F8,       # 0x5bb9790: Location
    0x5BB97C9: 0x64DF6B8,       # 0x5bb9790: panic call slot
    0x5BB95D6: 0x9400DE,        # unreachable arm: message
    0x5BB95DD: 0x64BD688,       # unreachable arm: Location
    0x5BB95E9: 0x64DF730,       # unreachable arm: panic call slot
}
SLOTS = {ONCE_SLOT: ONCE_TARGET, 0x64DF6B8: 0x1680E80, 0x64DF730: 0x1680E60}
TEXTS = {0x436DC3: b"\x21could not initialize thread_rng: \xc0\x00",
         0x9400DE: b"internal error: entered unreachable code"}
LOCATIONS = {  # rand paths are matched below the vendor root; std paths are exact
    0x64BD6F8: ("rand-0.8.5/src/rngs/thread.rs", 72, 17),
    ONCE_LOCATION: ("rand-0.8.5/src/rngs/adapter/reseeding.rs", 319, 18),
    0x64BD688: ("library/std/src/sys/thread_local/native/lazy.rs", 98, 36),
}
VTABLES = {ONCE_VTABLE: ["0", "8", "8", "R:0x5bb96c0", "R:0x5bb9650"],
           ERROR_VTABLE: ["0", "4", "4", "R:0x1771200", "R:0x17715e0"]}


class InitRig(t.TlsRig):
    """The TLS rig with the init closure interpreted instead of supplied."""

    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.memory.statics[ONCE_SLOT] = ONCE_TARGET
        self.slots[ONCE_TARGET] = self.once
        self.calls[INIT_ERROR] = self.init_error

    def name(self, value):
        return {ONCE_WORD: "once-word", r.BOX: "BOX"}.get(value) or super().name(value)

    def step(self, row):
        if row.va == t.LAZY_INIT:
            self.tls.append("init")
            return r.Rig.step(self, row)
        if row.va == r.INIT:
            self.tls.append("chacha-init(nonce=%#x)" % self.regs[x.RDX])
        return super().step(row)

    def once(self, m):
        flag = m.memory.read(m.memory.read(m.regs[x.RDX], 8), 1)
        m.tls.append("once(%s,%d,flag=%d,vt=%s,loc=%s)" % (m.name(m.regs[x.RDI]), m.regs[x.RSI] & 0xFF, flag,
                                                           m.name(m.regs[x.RCX]), m.name(m.regs[x.R8])))

    def alloc(self, m):
        if m.regs[x.RDI] != RCBOX:
            return super().alloc(m)
        m.tls.append("alloc(%#x)" % RCBOX)
        m.regs[x.RAX] = 0 if m.case["rcbox"] == "fail" else r.OBJ
        return None

    def init_error(self, m):
        box = m.regs[x.RDI]
        m.tls.append("init-error(%s=%#x,vt=%s)" % (m.name(box), m.memory.read(box, 4), m.name(m.regs[x.RSI])))
        raise x.Panicked("init")

    def unwind(self, stop):
        if self.site is None and str(stop) != "allocation failure":
            self.tls.append("unwind(none)")
            raise t.End("unwound")
        return super().unwind(stop)


def make_case(name, **values):
    case = {"name": name, "pattern": 0x11, "entropy": "ok", "status": None, "cache": 0x80000000,
            "detected": 0x80000000, "once": 0, "rcbox": "ok", "global": 0,
            "cursor": 0, "remaining": 0, "base": 0, "observed": 0}  # the last four are overwritten by MARK
    case.update(values)
    return case


def cases():
    rows = [("lazy", make_case("init-sse")),
            ("lazy", make_case("init-avx", cache=0x80004000)),
            ("lazy", make_case("init-detect-sse", cache=0)),
            ("lazy", make_case("init-detect-avx", cache=0, detected=0x80004000)),
            ("lazy", make_case("init-pattern-a7", pattern=0xA7)),
            ("lazy", make_case("init-once-word-3", once=3)),
            ("lazy", make_case("init-entropy-fail-2", entropy="fail", status=2)),
            ("lazy", make_case("init-entropy-fail-80000002", entropy="fail", status=0x80000002)),
            ("lazy", make_case("init-error-box-oom", entropy="allocfail", status=2)),
            ("lazy", make_case("init-rcbox-oom", rcbox="fail")),
            ("entry", make_case("first-draw-init-fails", entropy="fail", status=2))]
    for label, value in (("0", 0), ("1", 1), ("2^63", 1 << 63), ("2^63+1", (1 << 63) + 1), ("2^64-1", t.MASK64)):
        rows.append(("entry", make_case("first-draw-fork-" + label, **{"global": value})))
    rows.append(("entry", make_case("first-draw-fork-1-avx", cache=0x80004000, **{"global": 1})))
    return rows


FIELDS = ("strong", "weak", "buffer", "cursor", "pad", "key", "base", "remaining", "epoch", "tail")


def fields(m):
    """The Rc box at OBJ, read back from target memory; '-' when nothing was written to it."""
    raw = m.memory.bytes_at(r.OBJ, RCBOX)
    if raw == bytes([MARK]) * RCBOX:
        return dict.fromkeys(FIELDS, "-")
    p = m.case["pattern"]
    strong, weak = struct.unpack_from("<QQ", raw, 0)
    words = [int.from_bytes(raw[0x10 + 4 * i:0x14 + 4 * i], "little") for i in range(64)]
    buffer = "zero" if words == [0] * 64 else "refill" if words == r.refill_words(p) else raw[0x10:0x110].hex()
    cursor, = struct.unpack_from("<Q", raw, 0x110)
    pad = raw[0x118:0x120]
    value = int.from_bytes(pad, "little")
    pad = ("mark" if pad == bytes([MARK]) * 8 else "stack-fill" if pad == bytes([x.STACK_MARK]) * 8
           else "stack-address" if m.memory.stack_base <= value < x.STACK_TOP else pad.hex())
    base, remaining, epoch = struct.unpack_from("<qqQ", raw, 0x150)
    tail = "mark" if raw[0x168:RCBOX] == bytes([MARK]) * 8 else raw[0x168:RCBOX].hex()
    return {"strong": strong, "weak": weak, "buffer": buffer, "cursor": cursor, "pad": pad,
            "key": r.key_label(raw[0x120:0x150], p), "base": base, "remaining": remaining, "epoch": epoch,
            "tail": tail}


def run(m, kind, case):
    t.prepare(m, case, state=0, slot=0)
    m.memory.put_bytes(r.OBJ, bytes([MARK]) * r.SPAN)
    m.memory.statics[ONCE_WORD] = case["once"]
    try:
        if kind == "lazy":
            m.execute(t.LAZY, {x.RDI: t.SLOT, x.RSI: 0}, (x.RETURN_SENTINEL,))
            ended = "return(%s)" % m.name(m.regs[x.RAX])
        else:
            m.execute(t.ENTRY, {x.RDI: t.OUT}, (x.RETURN_SENTINEL,))
            ended = "stop(%08x)" % m.word if m.word is not None else "return"
    except t.End as stop:
        ended = str(stop)
    except x.Halt as stop:
        ended = "halt:%s" % stop
    return {"end": ended, **fields(m), "state": m.memory.read(t.STATE, 1), "slot": m.name(m.memory.read(t.SLOT, 8)),
            "providers": ",".join(m.log) or "-", "events": " ".join(m.tls) or "-"}


HEAD = ("case", "entry", "pattern", "cache", "detected", "once_word", "entropy", "fork_global", "end") + FIELDS + (
    "state", "slot", "providers", "events")


def derive(image, patches=None):
    m = InitRig(image, patches)
    lines = []
    for kind, case in cases():
        out = run(m, kind, case)
        entropy = case["entropy"] if case["status"] is None else "%s:%#x" % (case["entropy"], case["status"])
        if case["rcbox"] != "ok":
            entropy += ",rcbox-alloc-" + case["rcbox"]
        values = (case["name"], "%#x" % (t.LAZY if kind == "lazy" else t.ENTRY), "%02x" % case["pattern"],
                  "%x" % case["cache"], "%x" % case["detected"], case["once"], entropy, case["global"],
                  *(out[k] for k in HEAD[8:]))
        lines.append("\t".join(str(v) for v in values))
    return "#" + "\t".join(HEAD) + "\n" + "\n".join(lines) + "\n", m.seen


def rip_target(row):
    at = row.op_str.index("[rip ") + 5
    sign, disp = row.op_str[at], int(row.op_str[at + 2:row.op_str.index("]", at)], 16)
    return row.address + row.size + (disp if sign == "+" else -disp)


def static_facts(image, md):
    relative = image.relative()
    for slot, target in SLOTS.items():
        t.need(relative.get(slot) == target, "slot %#x" % slot)
    for va, operand in RIP_OPERANDS.items():
        row = next(md.disasm(bytes(image.blob[image.offset(va):image.offset(va) + 15]), va))
        t.need(rip_target(row) == operand, "operand of %#x" % va)
    for va, text in TEXTS.items():
        t.need(bytes(image.blob[image.offset(va):image.offset(va) + len(text)]) == text, "text at %#x" % va)
    length = next(md.disasm(bytes(image.blob[image.offset(0x5BB95E4):image.offset(0x5BB95E4) + 5]), 0x5BB95E4))
    t.need((length.mnemonic, length.op_str) == ("mov", "esi, 0x28"), "unreachable message length")
    for record, (path, line, column) in LOCATIONS.items():
        got, got_line, got_column = image.location(record, relative)
        same = got == path if path.startswith("library/") else got.endswith("/z_vendor/" + path)
        t.need(same and (got_line, got_column) == (line, column), "Location %#x" % record)
    for table, words in VTABLES.items():
        got = []
        for index in range(len(words)):
            at = table + 8 * index
            got.append("R:%#x" % relative[at] if at in relative
                       else str(struct.unpack_from("<Q", image.blob, image.offset(at))[0]))
        t.need(got == words, "vtable %#x: %s" % (table, got))
    section = [s for s in image.sections if s["address"] <= ONCE_WORD < s["address"] + s["size"]]
    word = struct.unpack_from("<I", image.blob, image.offset(ONCE_WORD))[0]
    t.need(len(section) == 1 and section[0]["name"] == ".data" and word == 3, "0x64fdfb8 in .data holds 3")
    return {"slots": {"%#x" % k: "%#x" % v for k, v in sorted(SLOTS.items())},
            "rip_operands": {"%#x" % k: "%#x" % v for k, v in sorted(RIP_OPERANDS.items())},
            "texts": {"%#x" % k: v.hex() for k, v in sorted(TEXTS.items())},
            "locations": {"%#x" % k: "%s:%d:%d" % v for k, v in sorted(LOCATIONS.items())},
            "vtables": {"%#x" % k: v for k, v in sorted(VTABLES.items())},
            "once_word": {"va": "%#x" % ONCE_WORD, "section": ".data", "file_value": word}}


CONTROLS = {  # name -> (patches, rows expected to change)
    "strong-2": ({0x5BB9488: 0x02}, True),
    "weak-0": ({0x5BB9490: 0x00}, True),
    "index-0x3f": ({0x5BB94F9: 0x3F}, True),
    "threshold-0x10001": ({0x5BB9533: 0x01}, True),
    "remaining-0x20000": ({0x5BB9540: 0x02}, True),
    "fork-counter-1": ({0x5BB9549: 0x01}, True),
    "rcbox-size-0x160": ({0x5BB9472: 0x60}, True),
    "seed-length-31": ({0x5BB939D: 0x1F}, True),
    "entropy-test-inverted": ({0x5BB93AD: 0x84}, True),
    "cached-avx-bit-0x2000": ({0x5BB93DF: 0x20}, True),
    "detected-avx-bit-0x2000": ({0x5BB940A: 0x20}, True),
    "once-test-inverted": ({0x5BB944E: 0x84}, True),
    "error-box-size-8": ({0x5BB95F2: 0x08}, True),
    "error-vtable-plus8": ({0x5BB9606: 0xBE}, True),
    "unreachable-arm-int3": ({0x5BB95D6: 0xCC}, False),
}


EXPECTED_README_MD_SHA256 = '8595b7aaddc0b5c6d91ecc48252da9de2b9e9026c87a229ec356c17f0c55f5eb'

def readme_md_exact_mismatch(value):
    import hashlib
    return None if hashlib.sha256(value).hexdigest() == EXPECTED_README_MD_SHA256 else 'README.md'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch(open(_exact_dir / 'README.md', 'rb').read()):
        raise AssertionError('README.md exact mismatch')
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = x.load_image()
    tls_facts = t.static_facts(image)  # also loads the LSDA call-site table used for unwinding
    md = t.Cs(t.CS_ARCH_X86, t.CS_MODE_64)
    facts = static_facts(image, md)
    text, seen = derive(image)
    coverage = {}
    for label, (lo, hi) in {"lazy": (t.LAZY, t.LAZY_END), **ARMS, "chacha-init": (r.INIT, r.INIT_END)}.items():
        rows = [row.address for row in md.disasm(bytes(image.blob[image.offset(lo):image.offset(hi)]), lo)]
        coverage[label] = "%d/%d" % (len([va for va in rows if va in seen]), len(rows))
    reference = text.splitlines()
    controls = {}
    for name, (patches, must_differ) in CONTROLS.items():
        for va, byte in patches.items():
            t.need(image.blob[image.offset(va)] != byte, "control %s is not a change" % name)
        mutated, _ = derive(image, patches)
        diff = [a.split("\t")[0] for a, b in zip(reference, mutated.splitlines()) if a != b]
        t.need(bool(diff) == must_differ, "control %s changed %d rows" % (name, len(diff)))
        controls[name] = {"patches": {"%#x" % va: "%02x->%02x" % (image.blob[image.offset(va)], byte)
                                      for va, byte in patches.items()},
                          "rows_changed": len(diff), "first": diff[0] if diff else None,
                          "expected_to_differ": must_differ}
    result = {
        "target_sha256": x.SHA256, "capstone": t.CAPSTONE, "coordinate_system": "ELF virtual addresses",
        "lazy_fde": tls_facts["fde_bodies"]["%#x" % t.LAZY], **facts,
        "rows": len(reference) - 1, "rows_sha256": hashlib.sha256(text.encode()).hexdigest(),
        "rust_vectors": str(VECTORS.relative_to(ROOT)),
        "executed": coverage, "controls": controls,
        "limits": "Hooks stand in for the entropy provider, CPU detection, the call through 0x64df9f0, the "
                  "allocator, the allocation-failure handler, the error panic 0x5bb9790, the destructor "
                  "registration and the block refill. Unwinding is modelled from the LSDA of 0x1501360 only. "
                  "The captured node is not run.",
    }
    rendered = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.write:
        (PACKET / "rows.tsv").write_text(text)
        (PACKET / "verification.json").write_text(rendered)
        VECTORS.write_text(text)
    else:
        t.need((PACKET / "rows.tsv").read_text() == text, "rows.tsv drift: rerun with --write after review")
        t.need(VECTORS.read_text() == text, "%s differs from rows.tsv" % VECTORS.relative_to(ROOT))
        t.need((PACKET / "verification.json").read_text() == rendered, "verification.json drift")
    print(json.dumps({"rows": len(reference) - 1, "executed": coverage,
                      "controls": {k: v["rows_changed"] for k, v in controls.items()}}, sort_keys=True))


if __name__ == "__main__":
    main()
