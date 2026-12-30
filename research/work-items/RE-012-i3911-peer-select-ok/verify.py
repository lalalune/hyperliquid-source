#!/usr/bin/env python3
"""RE-012 #3911: replay the #115 caller of the RPC exchange, 0x5862980, which polls a vector of boxed
exchange futures with futures-util `SelectOk::poll` semantics (panic Location 0x64b1140:
`z_vendor/futures-util/src/future/select_ok.rs:59:37`).

The pinned node #115 bytes are interpreted offline by tools/x86_115.py; the binary is never executed.
Run as #115 code: 0x5862980 only. Scripted boundaries, inputs recorded:
- 0x59f73d0, the exchange poll (RE-012-i3911-rpc-exchange-outcomes): writes the case's next outcome for the
  polled future, either Pending (tag 0x2f) or a Ready output (tag byte and payload);
- 0x594bfe0, the drop of a boxed exchange future (lane i3926, RE-008-i3926-rpc-request-5958ef0): recorded;
- memmove (slot 0x64df568, GLOB_DAT `memmove`), the sized free 0x635de30 and the Vec::remove panic 0x141e31e.

    python3 verify.py               # replay, compare with vectors.tsv and records.json
    python3 verify.py --self-test   # also require every byte-patch control to change the observations
    python3 verify.py --write       # rewrite the retained copies
"""

import hashlib
import json
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as X  # noqa: E402

POLL = 0x5862980
EXCHANGE = 0x59F73D0
BOX_DROP = 0x594BFE0
LOCATION = (0x64B1140, "z_vendor/futures-util/src/future/select_ok.rs", 59, 37)
SLOT_TARGETS = {0x64DF4A0: 0x635DE30, 0x64DF6D8: 0x141E31E}
GLOB_SLOTS = {0x64DF568: "memmove"}
OUT = X.HEAP_BASE + 0x100
VEC = X.HEAP_BASE + 0x200
CX = X.HEAP_BASE + 0x280
BUF = X.HEAP_BASE + 0x300
STRINGS = X.HEAP_BASE + 0x1000
BOX = 0xB0000000
PENDING, OK = 0x2F, 0x2E

P = ("p",)


def _strict_object_pairs_214_2134(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def ok(n):
    return ("ok", n)


def err(tag, *strings):
    return ("err", tag) + strings


# Each case: per future, its outcomes on successive polls.
CASES = [
    ("empty", []),
    ("all_pending", [[P], [P], [P]]),
    ("first_ok", [[ok(2)], [P], [P]]),
    ("second_ok", [[P], [ok(1)], [P]]),
    ("last_ok", [[P], [P], [ok(3)]]),
    ("err_then_ok", [[err(0x13, "e0")], [ok(2)], [P]]),
    ("err_then_pending", [[err(0x13, "e0")], [P], [P]]),
    ("pending_err_ok", [[P, P], [err(0x14)], [ok(1)]]),
    ("pending_err_pending", [[P, P], [err(0x11)], [P]]),
    ("all_err_last_wins", [[err(0x13, "first")], [err(0x14)], [err(0x13, "last")]]),
    ("all_err_last_untagged", [[err(0x13, "first")], [err(0x11)]]),
    ("single_err", [[err(0x13, "only")]]),
    ("single_ok_empty", [[ok(0)]]),
    ("err_0x20_string", [[err(0x20, "wrapped")], [err(0x14)]]),
    ("err_0x10_two_strings", [[err(0x10, "aa", "bbbb")], [err(0x11)]]),
    ("err_0x10_empty_strings", [[err(0x10, "", "")], [err(0x11)]]),
    ("ok_after_two_errs", [[err(0x11)], [err(0x14)], [ok(4)], [P]]),
]


class Run:
    def __init__(self, image, case, patches=None):
        self.image = image
        self.m = X.Machine(image, patches)
        self.name, self.script = case
        self.script = [list(s) for s in self.script]
        self.polls, self.drops, self.frees = [], [], []
        self.strings = {}
        self.cursor = STRINGS
        m = self.m
        rel = image.relative()
        got = image.named[".got"]
        for slot, target in rel.items():
            if got["address"] <= slot < got["address"] + got["size"]:
                m.memory.statics[slot] = target
        for slot, target in SLOT_TARGETS.items():
            if rel.get(slot) != target:
                raise X.EvidenceError("slot %#x resolves to %#x" % (slot, rel.get(slot, 0)))
        names = dict(self.glob_names())
        for slot, name in GLOB_SLOTS.items():
            if names.get(slot) != name:
                raise X.EvidenceError("slot %#x is %r" % (slot, names.get(slot)))
            m.memory.statics[slot] = 0xF0000000 + slot
        path, line, col = image.location(LOCATION[0], rel)
        if not path.endswith("/" + LOCATION[1]) or (line, col) != LOCATION[2:]:
            raise X.EvidenceError("Location %#x is %s:%d:%d" % (LOCATION[0], path, line, col))
        m.real = frozenset({POLL})
        m.calls = {EXCHANGE: self.exchange, BOX_DROP: self.box_drop}
        m.slots = {0x635DE30: self.free, 0xF0000000 + 0x64DF568: self.memmove,
                   0x141E31E: self.unexpected("Vec::remove index panic")}

    def glob_names(self):
        image = self.image
        dyn, dstr = image.named[".dynsym"], image.named[".dynstr"]
        for slot, kind, _, sym in image.relocations():
            if kind in (1, 6):
                name_at = struct.unpack_from("<I", image.blob, dyn["offset"] + 24 * sym)[0] + dstr["offset"]
                yield slot, image.blob[name_at:image.blob.index(b"\0", name_at)].decode()

    def unexpected(self, what):
        def hook(m):
            raise X.Halt("unexpected call: " + what)
        return hook

    def string(self, text):
        data = text.encode()
        if not data:
            return (0, 1, 0)
        addr = self.cursor
        self.cursor += (len(data) + 15) & ~15
        self.m.memory.put_bytes(addr, data)
        self.strings[addr] = text
        return (len(data), addr, len(data))

    def exchange(self, m):
        out, slot = m.regs[X.RDI], m.regs[X.RSI]
        box = m.memory.read(slot, 8)
        fid = (box - BOX) // 0x100
        self.polls.append(fid)
        if not self.script[fid]:
            raise X.Halt("future %d polled past its script" % fid)
        step = self.script[fid].pop(0)
        mem = m.memory
        mem.put_bytes(out, bytes(0x48))
        if step[0] == "p":
            mem.write(out, 1, PENDING)
        elif step[0] == "ok":
            mem.write(out, 1, OK)
            mem.put_bytes(out + 8, struct.pack("<QQQ", step[1], 0xC0000000 + 0x1000 * fid, step[1]))
        else:
            mem.write(out, 1, step[1])
            for k, text in enumerate(step[2:]):
                mem.put_bytes(out + 8 + 0x18 * k, struct.pack("<QQQ", *self.string(text)))

    def box_drop(self, m):
        self.drops.append((m.regs[X.RDI] - BOX) // 0x100)

    def free(self, m):
        ptr, size = m.regs[X.RDI], m.regs[X.RSI]
        self.frees.append([self.strings.get(ptr, "%#x" % ptr), size])

    def memmove(self, m):
        dst, src, n = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX]
        if n:
            m.memory.put_bytes(dst, m.memory.bytes_at(src, n))
        m.regs[X.RAX] = dst

    def run(self):
        mem = self.m.memory
        mem.put_bytes(X.HEAP_BASE, bytes(0x1000))
        n = len(self.script)
        for i in range(n):
            mem.write(BUF + 8 * i, 8, BOX + 0x100 * i)
        mem.put_bytes(VEC, struct.pack("<QQQ", max(n, 1), BUF, n))
        mem.write(OUT, 1, 0xAA)
        self.m.run(POLL, {X.RDI: OUT, X.RSI: VEC, X.RDX: CX})
        tag = mem.read(OUT, 1)
        cap, ptr, n_left = (mem.read(VEC + 8 * i, 8) for i in range(3))
        left = [(mem.read(ptr + 8 * i, 8) - BOX) // 0x100 for i in range(n_left)]
        row = {"case": self.name, "tag": "%#x" % tag, "polls": self.polls, "drops": self.drops,
               "frees": self.frees, "inner_after": {"cap": cap, "len": n_left, "futures": left}}
        if tag == OK:
            rcap, rptr, rlen = (mem.read(OUT + 8 + 8 * i, 8) for i in range(3))
            row["response"] = {"from": (rptr - 0xC0000000) // 0x1000, "len": rlen}
            kcap, kptr, klen = (mem.read(OUT + 0x20 + 8 * i, 8) for i in range(3))
            row["rest"] = [(mem.read(kptr + 8 * i, 8) - BOX) // 0x100 for i in range(klen)]
        elif tag != PENDING:
            strings = []
            for k in range(2):
                scap, sptr, slen = (mem.read(OUT + 8 + 0x18 * k + 8 * i, 8) for i in range(3))
                strings.append(self.strings.get(sptr, "") if slen else "")
            row["error_strings"] = strings if tag == 0x10 else strings[:1] if tag in (0x13, 0x20) else []
        return row


def observations(image, patches=None):
    rows, seen = [], set()
    for case in CASES:
        run = Run(image, case, patches)
        try:
            row = run.run()
        except (X.Halt, X.EvidenceError) as exc:
            row = {"case": case[0], "halt": str(exc)}
        rows.append(row)
        seen |= run.m.seen
    return rows, seen


CONTROLS = [
    ("pending_tag_0x2e", [(0x58629E6, "4183fc2f", "4183fc2e")]),
    ("ok_tag_0x2f", [(0x5862A9B, "4180fc2e", "4180fc2f")]),
    ("no_restart_on_err", [(0x5862AA5, "4885ed", "4831ed")]),
    ("empty_output_tag_0x2e", [(0x5862B31, "c6002f", "c6002e")]),
]


def tsv_rows(rows):
    lines = ["case\ttag\tpolls\tdrops\tresponse_from\tresponse_len\trest\terror_strings\tfrees\tinner_after"]
    for r in rows:
        if "halt" in r:
            lines.append("%s\thalt\t\t\t\t\t\t\t\t" % r["case"])
            continue
        resp = r.get("response", {})
        lines.append("\t".join([
            r["case"], r["tag"], ",".join(map(str, r["polls"])), ",".join(map(str, r["drops"])),
            str(resp.get("from", "")), str(resp.get("len", "")), ",".join(map(str, r.get("rest", []))),
            "|".join(r.get("error_strings", [])), ",".join("%s:%d" % (f[0], f[1]) for f in r["frees"]),
            ",".join(map(str, r["inner_after"]["futures"])),
        ]))
    return "\n".join(lines) + "\n"


def main():
    image = X.load_image()
    rows, seen = observations(image)
    halted = [r for r in rows if "halt" in r]
    for r in halted:
        print("HALT", r["case"], r["halt"])
    if halted:
        raise SystemExit(1)
    start, end = image.exact_fde(POLL)
    listing = [r.va for r in X.decode_range(image, start, end)]
    coverage = {"instructions": len(listing), "executed": sum(1 for va in listing if va in seen)}
    print("coverage %#x" % POLL, json.dumps(coverage, sort_keys=True))
    controls = []
    if "--self-test" in sys.argv or "--write" in sys.argv:
        for name, sites in CONTROLS:
            patches = {}
            for va, old, new in sites:
                old_b, new_b = bytes.fromhex(old), bytes.fromhex(new)
                at = image.offset(va)
                if image.blob[at:at + len(old_b)] != old_b:
                    raise SystemExit("control %s: bytes at %#x are %s" % (name, va, image.blob[at:at + len(old_b)].hex()))
                patches.update({va + i: b for i, b in enumerate(new_b)})
            mutated, _ = observations(image, patches)
            changed = [b["case"] for b, m in zip(rows, mutated) if b != m]
            controls.append({"name": name, "sites": [{"va": "%#x" % va, "old": o, "new": n} for va, o, n in sites],
                             "changed_cases": changed})
            print("control %-22s changed %d/%d cases: %s" % (name, len(changed), len(rows), ",".join(changed)))
            if not changed:
                raise SystemExit("control %s changed nothing" % name)
    tsv = tsv_rows(rows)
    doc = {
        "target": {"path": "artifacts/node/115/hl-node", "sha256": X.SHA256},
        "entry": "%#x" % POLL,
        "fde": ["%#x" % v for v in (start, end)],
        "location": {"slot": "%#x" % LOCATION[0], "path": LOCATION[1], "line": LOCATION[2], "column": LOCATION[3]},
        "coverage": coverage,
        "scripted": {"%#x" % EXCHANGE: "exchange poll: the case's next outcome", "%#x" % BOX_DROP: "boxed future drop: recorded"},
        "cases": rows,
        "controls": controls,
        "vectors_sha256": hashlib.sha256(tsv.encode()).hexdigest(),
    }
    text = json.dumps(doc, indent=1, sort_keys=True) + "\n"
    if "--write" in sys.argv:
        (HERE / "vectors.tsv").write_text(tsv)
        (HERE / "records.json").write_text(text)
    else:
        if (HERE / "vectors.tsv").read_text() != tsv:
            raise SystemExit("vectors.tsv differs from the replay")
        retained = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_214_2134)
        if retained["cases"] != json.loads(json.dumps(rows)):
            raise SystemExit("records.json cases differ from the replay")
        if controls and retained["controls"] != controls:
            raise SystemExit("records.json controls differ")
    print(tsv, end="")
    print("cases=%d controls=%d vectors_sha256=%s" % (len(rows), len(controls), doc["vectors_sha256"]))


if __name__ == "__main__":
    main()
