#!/usr/bin/env python3
"""Re-derive the #115 thread_spawn_forever service census from the pinned ELF.

Every claim in README.md is checked against artifacts/node/115/hl-node: the closed set of routes into the
thread launcher 0x15d63c0, the two callers of the shared watcher 0x15d60b0, the name and boxed-closure
vtable at each launch, and the formatted name of the time lock alerter. The binary is only read. Five
corruption controls re-run the same checks on mutated copies and must fail.

    python3 research/work-items/RE-012-i3927-thread-forever-census/verify.py [--write]
"""

import bisect
import json
import pathlib
import struct
import sys

import capstone
import numpy as np
from capstone import x86

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from x86_115 import Image, load_image  # noqa: E402

LAUNCHER = 0x15D63C0          # thread_spawn_forever (RE-001-node115-foundation-supervision, "Thread path")
LAUNCHER_END = 0x15D6729
TOKIO_HANDOFF = 0x15D6730     # tokio_spawn_forever (RE-012-i3927-forever-service-census)
CRASHER = 0x15D60B0           # shared watcher: warn, wait 20.0 s, exit(1) (RE-012-worker-completion-115)
SLOT = 0x64E1750              # the only RELATIVE word that holds the launcher
FORMAT = 0x64DF6E8            # alloc::fmt::format slot

# Every reader of SLOT: site -> (enclosing FDE, name, closure vtable).
SITES = {
    0x2AED348: (0x2AEAEF0, "node save visor_abci_state", 0x64B8B18),
    0x2AEE360: (0x2AEAEF0, "node handle client blocks", 0x64471A0),
    0x2CB8968: (0x2CB6500, "node save visor_abci_state", 0x64B8B18),
    0x2CB9890: (0x2CB6500, "node handle client blocks", 0x64471A0),
    0x4EC76C3: (0x4EC71B0, "node artifact updater", 0x649DC38),
    0x5A6A45D: (0x5A69E60, None, 0x64B87E0),  # formatted, see ALERTER
    0x5A6CE67: (0x5A6CBC0, "node slow abci_state driver", 0x64B8A00),
    0x5A79285: (0x5A79040, "in_msg forwarder", 0x64B8DF8),
}
# Closure vtables: [drop, size, align, call_once]. drop 0 means the 24-byte capture has no drop glue.
VTABLES = {
    0x64B8B18: (0x5A5A230, 0x8, 0x8, 0x5A39630),
    0x64471A0: (0x2A93C50, 0x718, 0x8, 0x2A92960),
    0x649DC38: (0x4E52300, 0x18, 0x8, 0x4E4CBB0),
    0x64B87E0: (0, 0x18, 0x8, 0x5A35F50),
    0x64B8A00: (0x5A579D0, 0xB8, 0x8, 0x5A34440),
    0x64B8DF8: (0x5A5BA50, 0x98, 0x8, 0x5A35480),
}
# The four launch functions without a direct caller are reached through one RELATIVE slot each,
# and each slot has one reader in each twin startup future (0x2aeaef0/0x2cb6500 or 0x2af0660/0x2cbbbe0).
PARENTS = {
    0x4EC71B0: (0x64E7418, {0x2AEBDC7: 0x2AEAEF0, 0x2CB73E7: 0x2CB6500}),
    0x5A69E60: (0x64E7420, {0x2AEBE8A: 0x2AEAEF0, 0x2CB74AA: 0x2CB6500}),
    0x5A6CBC0: (0x64E7458, {0x2AED2F5: 0x2AEAEF0, 0x2CB8915: 0x2CB6500}),
    0x5A79040: (0x64E74B0, {0x2AF28DD: 0x2AF0660, 0x2CBDF6D: 0x2CBBBE0}),
}
DIRECT_PARENTS = {0x2AEAEF0: [0x2AE4627, 0x2AE548C], 0x2CB6500: [0x2CDE6F4, 0x2CDF58B]}

# The alerter name: format("{} time lock alerter", <visor kind>) into the String at rsp+0x18.
ALERTER = {
    "template": (0x44428E, b"\xc0\x12 time lock alerter\x00"),
    "display": 0x5AAB090,
    "display_slot": 0x64EBFC0,
    "kinds": [(0x93C4D3, b"publisher-visor"), (0x4598B0, b"hl-visor")],
}
WITNESS = {
    "alerter loop 0x5a69e60": [
        (0x5A69E71, "mov rbx, rsi"), (0x5A69ED1, "lea rbp, [rsp + 0x18]"),
        (0x5A69F30, "xor r14d, r14d"), (0x5A69F33, "xor eax, eax"), (0x5A69F35, "jmp 0x5a69f4f"),
        (0x5A69F40, "mov al, 1"), (0x5A69F42, "test r14b, 1"), (0x5A69F46, "mov r14b, 1"),
        (0x5A69F49, "jne 0x5a6a4eb"), (0x5A69F4F, "mov byte ptr [rsp + 7], al"),
        (0x5A6A1BE, "mov rbx, rbp"), (0x5A6A3C5, "mov r15, rbx"),
        (0x5A6A3E5, "lea rax, [rsp + 7]"), (0x5A6A3EA, "mov qword ptr [rsp + 0x40], rax"),
        (0x5A6A3EF, "mov rax, qword ptr [rip + 0xa81bca]"), (0x5A6A3F6, "mov qword ptr [rsp + 0x48], rax"),
        (0x5A6A3FB, "mov rdi, r15"), (0x5A6A3FE, "lea rsi, [rip - 0x5626177]"),
        (0x5A6A405, "lea rdx, [rsp + 0x40]"), (0x5A6A40A, "call qword ptr [rip + 0xa752d8]"),
        (0x5A6A410, "mov r15, qword ptr [rsp + 0x20]"), (0x5A6A415, "mov r13, qword ptr [rsp + 0x28]"),
        (0x5A6A41A, "movzx ebp, byte ptr [rsp + 7]"), (0x5A6A449, "mov byte ptr [rax + 0x11], bpl"),
        (0x5A6A44D, "mov rdi, r15"), (0x5A6A450, "mov rsi, r13"), (0x5A6A453, "mov rdx, rax"),
        (0x5A6A456, "lea rcx, [rip + 0xa4e383]"), (0x5A6A45D, "call qword ptr [rip + 0xa772ed]"),
        (0x5A6A46B, "mov rbp, rbx"), (0x5A6A46E, "je 0x5a69f40"), (0x5A6A47F, "jmp 0x5a69f40"),
        (0x5A6A4AF, "mov r15, rbx")],
    "visor kind Display 0x5aab090": [
        (0x5AAB093, "cmp byte ptr [rdi], 1"), (0x5AAB096, "jne 0x5aab0ad"),
        (0x5AAB098, "lea rsi, [rip - 0x516ebcc]"), (0x5AAB09F, "mov edx, 0xf"),
        (0x5AAB0AD, "lea rsi, [rip - 0x5651804]"), (0x5AAB0B4, "mov edx, 8")],
    "watcher calls": [(0x15D65BC, "call 0x15d60b0"), (0x15D6C21, "call 0x15d60b0")],
}
# Backward first-writer sets: (use site, registers, allow calls) -> expected writer addresses.
# Together they show that the name String is the one format() wrote at rsp+0x18 (cap, ptr, len).
WRITERS = [
    (0x5A6A45D, ("rdi", "edi"), False, {0x5A6A44D}),
    (0x5A6A45D, ("rsi", "esi"), False, {0x5A6A450}),
    (0x5A6A45D, ("rcx", "ecx"), False, {0x5A6A456}),
    (0x5A6A44D, ("r15", "r15d"), True, {0x5A6A410}),
    (0x5A6A450, ("r13", "r13d"), True, {0x5A6A415}),
    (0x5A6A40A, ("rdi", "edi"), False, {0x5A6A3FB}),
    (0x5A6A3FB, ("r15", "r15d"), True, {0x5A6A3C5, 0x5A6A4AF}),
    (0x5A6A3C5, ("rbx", "ebx"), True, {0x5A6A1BE}),
    (0x5A6A4AF, ("rbx", "ebx"), True, {0x5A6A1BE}),
    (0x5A6A1BE, ("rbp", "ebp"), True, {0x5A69ED1, 0x5A6A46B}),
    (0x5A6A46B, ("rbx", "ebx"), True, {0x5A6A1BE}),
]


def _strict_object_pairs_214_2134(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


class Census:
    def __init__(self, image):
        self.im = image
        self.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.md.detail = True
        text = image.named[".text"]
        self.base, self.off, self.size = text["address"], text["offset"], text["size"]
        self.data = image.blob[self.off:self.off + self.size]
        self.errors = []
        self._cache = {}

    def fail(self, msg):
        self.errors.append(msg)

    def fde(self, va):
        k = bisect.bisect_right(self.im.starts, va) - 1
        if k < 0:
            return None
        s = self.im.starts[k]
        e = self.im.fde_ends[s]
        return (s, e) if s <= va < e else None

    def insns(self, start):
        if start not in self._cache:
            o = self.im.offset(start)
            n = self.im.fde_ends[start] - start
            self._cache[start] = list(self.md.disasm(self.im.blob[o:o + n], start))
        return self._cache[start]

    def at(self, va):
        f = self.fde(va)
        return None if f is None else next((x for x in self.insns(f[0]) if x.address == va), None)

    def text(self, va):
        x = self.at(va)
        return None if x is None else ("%s %s" % (x.mnemonic, x.op_str)).strip()

    def bytes_at(self, va, n):
        o = self.im.offset(va)
        return self.im.blob[o:o + n]

    def word(self, va):
        return struct.unpack("<Q", self.bytes_at(va, 8))[0]

    def _rel32_hits(self, want):
        hits = []
        n = len(self.data)
        for a in range(4):
            count = (n - a) // 4
            vals = np.frombuffer(self.data, dtype="<i4", count=count, offset=a).astype(np.int64)
            idx = a + 4 * np.arange(count, dtype=np.int64)
            hits.extend(int(i) for i in idx[vals == (want - self.base - 4) - idx])
        return sorted(hits)

    def direct_refs(self, target):
        """e8/e9 rel32 references on instruction boundaries of complete FDEs."""
        found = []
        for i in self._rel32_hits(target):
            if i == 0 or self.data[i - 1] not in b"\xe8\xe9":
                continue
            x = self.at(self.base + i - 1)
            if x is not None and x.size == 5:
                found.append((x.address, x.mnemonic))
        return found

    def rip_refs(self, slot):
        found = []
        for i in self._rel32_hits(slot):
            for back in (2, 3):
                x = self.at(self.base + i - back)
                if x is not None and x.size == back + 4:
                    found.append((x.address, x.mnemonic))
        return found

    def writes(self, x, names):
        return bool({x.reg_name(r) for r in x.regs_access()[1]} & set(names))

    def first_writers(self, end, regs, allow_calls):
        """First instructions that write `regs` on every backward path from `end` within its FDE.
        Predecessors are fall-through and direct jumps; reaching the FDE entry, or a call when the
        registers are not preserved across calls, is reported as a string."""
        f = self.fde(end)
        body = self.insns(f[0])
        targets = {}
        for x in body:
            if x.mnemonic.startswith("j") and x.operands and x.operands[0].type == x86.X86_OP_IMM:
                targets.setdefault(x.operands[0].imm, []).append(x.address)
        pos = {x.address: k for k, x in enumerate(body)}
        found, seen, work = set(), set(), [pos[end]]
        while work:
            k = work.pop()
            if k == 0:
                found.add("entry")
            preds = []
            if k > 0 and body[k - 1].mnemonic not in ("jmp", "ret", "ud2"):
                preds.append(k - 1)
            preds.extend(pos[s] for s in targets.get(body[k].address, []))
            for p in preds:
                if p in seen:
                    continue
                seen.add(p)
                x = body[p]
                if self.writes(x, regs):
                    found.add(x.address)
                elif x.mnemonic.startswith("call") and not allow_calls:
                    found.add("call %#x" % x.address)
                else:
                    work.append(p)
        return found

    def lea_target(self, x):
        return x.address + x.size + x.operands[1].mem.disp

    def literal(self, site):
        """rdi = lea [rip+d] and esi = imm are the only writers of rdi/rsi on every path to `site`."""
        out = {}
        for key, regs in (("rdi", ("rdi", "edi")), ("rsi", ("rsi", "esi")), ("rcx", ("rcx", "ecx"))):
            w = self.first_writers(site, regs, False)
            if len(w) != 1 or not isinstance(next(iter(w)), int):
                self.fail("%s at %#x has writers %s" % (key, site, w))
                return None
            out[key] = self.at(next(iter(w)))
        rdi, rsi, rcx = out["rdi"], out["rsi"], out["rcx"]
        ok = (rdi.mnemonic == "lea" and rdi.operands[1].mem.base == x86.X86_REG_RIP
              and rsi.mnemonic == "mov" and rsi.operands[1].type == x86.X86_OP_IMM
              and rcx.mnemonic == "lea" and rcx.operands[1].mem.base == x86.X86_REG_RIP)
        if not ok:
            return None
        addr, n = self.lea_target(rdi), rsi.operands[1].imm
        return {"name_va": addr, "len": n, "name": self.bytes_at(addr, n).decode("utf-8", "replace"),
                "vtable": self.lea_target(rcx), "writers": [hex(rdi.address), hex(rsi.address), hex(rcx.address)]}


def check(image, write=False):
    c = Census(image)
    rel = image.relative()
    rec = {"launcher": hex(LAUNCHER), "slot": hex(SLOT), "sites": [], "vtables": {}, "parents": {},
           "alerter": {}, "witness": {}, "writers": []}

    # 1. The launcher is a complete FDE, reached only through SLOT.
    if c.fde(LAUNCHER) != (LAUNCHER, LAUNCHER_END):
        c.fail("launcher FDE %s" % (c.fde(LAUNCHER),))
    if c.direct_refs(LAUNCHER):
        c.fail("direct reference to the launcher: %s" % c.direct_refs(LAUNCHER))
    slots = sorted(s for s, t in rel.items() if t == LAUNCHER)
    if slots != [SLOT]:
        c.fail("RELATIVE words holding the launcher: %s" % [hex(s) for s in slots])

    # 2. The watcher has exactly two callers: this launcher and the tokio handoff.
    crash = sorted(v for v, _ in c.direct_refs(CRASHER))
    owners = [c.fde(v)[0] for v in crash]
    if owners != [LAUNCHER, TOKIO_HANDOFF]:
        c.fail("watcher callers %s in %s" % ([hex(v) for v in crash], [hex(v) for v in owners]))
    if any(t == CRASHER for t in rel.values()):
        c.fail("the watcher has a RELATIVE reference")
    rec["watcher_callers"] = [hex(v) for v in crash]

    # 3. Closed set of slot readers, each a call, with its name and closure vtable.
    readers = sorted(c.rip_refs(SLOT))
    if [v for v, _ in readers] != sorted(SITES) or any(m != "call" for _, m in readers):
        c.fail("slot readers differ: %s" % [(hex(v), m) for v, m in readers])
    for va in sorted(SITES):
        fde, name, vt = SITES[va]
        row = {"site": hex(va), "fde": hex(c.fde(va)[0]) if c.fde(va) else None, "vtable": hex(vt)}
        if c.fde(va) is None or c.fde(va)[0] != fde:
            c.fail("site %#x not in FDE %#x" % (va, fde))
        if name is None:
            w = c.first_writers(va, ("rcx", "ecx"), False)
            x = c.at(next(iter(w))) if len(w) == 1 and isinstance(next(iter(w)), int) else None
            if x is None or x.mnemonic != "lea" or c.lea_target(x) != vt:
                c.fail("alerter vtable at %#x" % va)
            row["name"] = "{hl-visor|publisher-visor} time lock alerter"
        else:
            lit = c.literal(va)
            if lit is None or lit["name"] != name or lit["vtable"] != vt:
                c.fail("site %#x: %r" % (va, lit and (lit["name"], hex(lit["vtable"]))))
            else:
                row.update(name=name, name_va=hex(lit["name_va"]), writers=lit["writers"])
        rec["sites"].append(row)

    # 4. Closure vtables and the FDE of each thread body.
    for vt, want in sorted(VTABLES.items()):
        words = (rel.get(vt) or c.word(vt), c.word(vt + 8), c.word(vt + 16), rel.get(vt + 24))
        if words != want:
            c.fail("vtable %#x = %s" % (vt, [hex(w) if w is not None else None for w in words]))
        body = want[3]
        if c.fde(body) is None or c.fde(body)[0] != body:
            c.fail("thread body %#x is not an FDE start" % body)
        rec["vtables"][hex(vt)] = {"drop": hex(want[0]), "size": want[1], "align": want[2],
                                   "call_once": hex(body), "body_end": hex(image.fde_ends.get(body, 0))}

    # 5. Who calls the launch functions.
    for fn, (slot, want) in sorted(PARENTS.items()):
        if c.direct_refs(fn):
            c.fail("direct caller of %#x" % fn)
        holders = sorted(s for s, t in rel.items() if t == fn)
        if holders != [slot]:
            c.fail("slots holding %#x: %s" % (fn, [hex(s) for s in holders]))
        have = {v: c.fde(v)[0] for v, m in c.rip_refs(slot) if m == "call"}
        if have != want or len(c.rip_refs(slot)) != len(want):
            c.fail("readers of %#x: %s" % (slot, {hex(k): hex(v) for k, v in have.items()}))
        rec["parents"][hex(fn)] = {"slot": hex(slot), "readers": {hex(k): hex(v) for k, v in sorted(have.items())}}
    for fn, want in DIRECT_PARENTS.items():
        have = sorted(v for v, m in c.direct_refs(fn))
        if have != want:
            c.fail("direct callers of %#x: %s" % (fn, [hex(v) for v in have]))
        rec["parents"][hex(fn)] = {"direct": [hex(v) for v in have]}

    # 6. The alerter name, its Display and the register flow from format() to the launcher.
    va, want = ALERTER["template"]
    if c.bytes_at(va, len(want)) != want:
        c.fail("alerter template")
    for va, want in ALERTER["kinds"]:
        if c.bytes_at(va, len(want)) != want:
            c.fail("visor kind string at %#x" % va)
    if rel.get(ALERTER["display_slot"]) != ALERTER["display"]:
        c.fail("display slot")
    if rel.get(FORMAT) != 0x141E3A0:
        c.fail("format slot")
    rec["alerter"] = {"template": "{} time lock alerter", "display": hex(ALERTER["display"]),
                      "kind 1": "publisher-visor", "kind 0": "hl-visor",
                      "names": ["hl-visor time lock alerter", "publisher-visor time lock alerter"]}
    for group, rows in WITNESS.items():
        out = []
        for va, want in rows:
            have = c.text(va)
            if have != want:
                c.fail("%s %#x: %r != %r" % (group, va, have, want))
            out.append([hex(va), have])
        rec["witness"][group] = out
    for end, regs, calls, want in WRITERS:
        have = c.first_writers(end, regs, calls)
        if have != want:
            c.fail("writers of %s at %#x: %s" % (regs[0], end, sorted(map(str, have))))
        rec["writers"].append({"use": hex(end), "reg": regs[0], "writers": sorted(hex(v) for v in want)})

    if write:
        (HERE / "records.json").write_text(json.dumps(rec, indent=1) + "\n")
    return c.errors, rec


def mutate(blob, va, new, image):
    b = bytearray(blob)
    o = image.offset(va)
    b[o:o + len(new)] = new
    return Image(bytes(b))


def main():
    write = "--write" in sys.argv
    image = load_image()
    errors, rec = check(image, write)
    if errors:
        for e in errors:
            print("FAIL", e)
        sys.exit(1)
    stored = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_214_2134)
    if stored != json.loads(json.dumps(rec)):
        print("FAIL records.json differs from the re-derived census")
        sys.exit(1)
    named = {r["name"] for r in rec["sites"]}
    print("launcher sites %d, distinct names %d, vtables %d, watcher callers %d" % (
        len(rec["sites"]), len(named), len(rec["vtables"]), len(rec["watcher_callers"])))
    blob = image.blob
    disp = struct.unpack_from("<i", blob, image.offset(0x4EC76C3) + 2)[0]
    controls = {
        "name byte (in_msg forwarder -> in_msg forwardex)": mutate(blob, 0x455570 + 15, b"x", image),
        "name length (node artifact updater 0x15 -> 0x14)":
            mutate(blob, 0x4EC76BB + 1, b"\x14", image),
        "slot reader retargeted (0x4ec76c3)": mutate(blob, 0x4EC76C3 + 2, struct.pack("<i", disp + 8), image),
        "visor kind byte (publisher-visor -> publisher-visox)": mutate(blob, 0x93C4D3 + 14, b"x", image),
        "loop seed (mov al, 1 -> mov al, 0)": mutate(blob, 0x5A69F40 + 1, b"\x00", image),
    }
    for label, img in controls.items():
        errs, _ = check(img)
        print("control %-52s %s (%d findings)" % (label, "rejected" if errs else "ACCEPTED", len(errs)))
        if not errs:
            sys.exit(1)
    print("OK")


if __name__ == "__main__":
    main()
