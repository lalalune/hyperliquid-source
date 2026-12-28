#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-012 #11361: eight /info replies whose #115 state only refused actions can write.

The pinned ELF is read as data and never executed. Two parts:

1. Census. For the five stores behind the eight requests, every instruction of .text that calls
   the store's writer (direct call, or a call through its GOT slot), and every store to the byte
   that holds the account class or one of the two flags, with its FDE.
2. Replies. The two abstraction closures 0x2a50320 and 0x2a430d0 (whole: read lock, clock, row
   lookup 0x2a8a600, lazy default row built by #115's own constructor) and the vote reader
   0x2666fe0 run on interpreted state with tools/x86_115.py, and the reply selector 0x2f00c30
   turns each result into the status and body.

Prints observations.txt and writes vectors.tsv.
"""
import importlib.util
import pathlib
import struct
import sys

import numpy as np
from capstone import CS_ARCH_X86, CS_MODE_64, Cs

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

spec = importlib.util.spec_from_file_location(
    "token_annotation_115", ROOT / "research/work-items/RE-015-i3921-token-annotation-115/replay.py")
T = importlib.util.module_from_spec(spec)
spec.loader.exec_module(T)
R, require = T.R, T.require
cs = Cs(CS_ARCH_X86, CS_MODE_64)

# ---- part 1
CENSUS = [  # (label, "call" direct target | "slot" GOT slot -> target, expected call sites)
    ("vote tracker 0x3691520, the only caller of the entry search 0x3cc87b0", "call", 0x3CC87B0, None, [0x3691900]),
    ("vote tracker 0x3691520: validatorL1Vote handler and its two copies", "slot", 0x64E79A0, 0x3691520,
     [0x2BEFADA, 0x54CBF9A, 0x54CC60A]),
    ("vote tracker: no direct call", "call", 0x3691520, None, []),
    ("perp annotation daily check 0x3be11d0: perpDeploy body and its two copies", "slot", 0x64E7C78, 0x3BE11D0,
     [0x2C4B727, 0x55B0AC4, 0x55B67C4]),
    ("annotation validation 0x3be2390: the same three bodies and the three token setters", "slot", 0x64E7C70,
     0x3BE2390, [0x2C4B22E, 0x2C543BF, 0x55B060C, 0x55B630C, 0x55C61DF, 0x55C632F]),
    ("token annotation setter 0x3c4a260: spotDeploy arm and its two copies", "slot", 0x64E7CF8, 0x3C4A260,
     [0x2C544D9, 0x55C62F9, 0x55C6449]),
    ("token annotation setter: no direct call", "call", 0x3C4A260, None, []),
    ("class writer 0x2c767d0", "call", 0x2C767D0, None,
     [0x2399700, 0x2399899, 0x23999A1, 0x2399ADF, 0x2668EB3, 0x2C04D18, 0x2C0E891, 0x2C1598B, 0x2C1C127, 0x2C1EC1E]),
    ("class writer copy 0x560dd90", "call", 0x560DD90, None,
     [0x4E2B1A3, 0x5344EB9, 0x5345161, 0x550A2F0, 0x550D577, 0x5537EA9, 0x5540999, 0x554A8A6, 0x58C1D50, 0x58C208F]),
    ("class writer copy 0x560eb10", "call", 0x560EB10, None,
     [0x4E2B243, 0x5345059, 0x5345201, 0x54FE116, 0x5519669, 0x5536599, 0x553C0A7, 0x5547A50, 0x58C1EF0, 0x58C222F]),
]
ROW_ENTRIES = (0x26F6BD0, 0x582C250)                    # usage row or_default, two copies
CLASS_STORES = {0x2C767D0: 0x2C7730E, 0x560DD90: 0x560E959, 0x560EB10: 0x560F6D9}
FLAG_STORES = {                                         # voteGlobal body 0x28cd7a0 and its copies
    0x7B8: {0x28CD7A0: 0x28D6217, 0x538CD30: 0x53952A6, 0x5397B50: 0x53A00C6},
    0x7B9: {0x28CD7A0: 0x28D65DD, 0x538CD30: 0x5395679, 0x5397B50: 0x53A0499},
}
ANCHORS = [
    (0x582C250, 0x582C281, "mov word ptr [rsp + 0x3c], 0x200", "a new usage row has class 0"),
    (0x2A8A600, 0x2A8A65D, "mov rbx, qword ptr [rip + 0x3a5cb44]", "a miss gives the lazy default 0x64fd9b0"),
    (0x2A50320, 0x2A50452, "movzx ecx, byte ptr [rax + 0x3c]", "userAbstraction: class of the row"),
    (0x2A50320, 0x2A50677, "mov r12d, 0x4020100", "userAbstraction: reply byte by class"),
    (0x2A430D0, 0x2A43400, "mov r15d, 0x10002", "userDexAbstraction: reply byte by class"),
    (0x29738E0, 0x2974C5A, "mov r13d, 0x2c", "service: userAbstraction reply tag (selector index 42)"),
    (0x29738E0, 0x297506F, "mov r13d, 0x27", "service: userDexAbstraction reply tag (index 37)"),
    (0x29738E0, 0x297465C, "mov r13d, 0x23", "service: validatorL1Votes reply tag (index 33)"),
]


def text(img):
    s = img.named[".text"]
    return s["address"], s["offset"], s["size"]


class Scan:
    """Every rel32 / rip-relative reference of .text, by destination."""

    def __init__(self, img):
        self.img = img
        self.addr, self.off, size = text(img)
        t = np.frombuffer(bytes(img.blob[self.off:self.off + size]), dtype=np.uint8)
        self.bytes = t
        w = t.astype(np.int64)
        v = w[:-3] | w[1:-2] << 8 | w[2:-1] << 16 | w[3:] << 24
        self.word = v
        self.dest = self.addr + np.arange(len(v)) + 4 + np.where(v >= 1 << 31, v - (1 << 32), v)
        self.codes = {}

    def code(self, fde):
        if fde not in self.codes:
            off = self.img.offset(fde[0])
            blob = bytes(self.img.blob[off:off + fde[1] - fde[0]])
            self.codes[fde] = {i[0]: i for i in cs.disasm_lite(blob, fde[0])}
        return self.codes[fde]

    def refs(self, target):
        """(address, mnemonic, fde) of the decoded instructions that reference `target`."""
        out = []
        for h in np.nonzero(self.dest == target)[0]:
            va = self.addr + int(h)
            try:
                fde = self.img.fde(va)
            except X.EvidenceError:
                continue
            code = self.code(fde)
            for back in range(1, 5):
                i = code.get(va - back)
                if i and i[0] + i[1] >= va + 4:
                    out.append((i[0], i[2], fde))
                    break
        return out

    def stores(self, fde, disp):
        """Stores of 1, 2 or 4 bytes to [register + disp], the stack aside."""
        out = []
        for va, _, op, args in self.code(fde).values():
            dst = args.split(",")[0]
            if op == "mov" and dst.endswith(f"+ {disp:#x}]") and "rsp" not in dst and dst[:2] in ("by", "wo", "dw"):
                out.append((va, f"{op} {args}"))
        return out


def census(img, lines):
    scan, rel = Scan(img), img.relative()
    for label, kind, target, body, want in CENSUS:
        if kind == "slot":
            require(rel.get(target) == body, f"GOT {target:#x}")
        got = scan.refs(target)
        require([g[0] for g in got] == want, f"{label}: {[hex(g[0]) for g in got]}")
        require(all(g[1] == "call" for g in got), f"{label}: not a call")
        lines.append(f"{label}: {len(got)} call sites")
        lines += [f"  {va:#x} in FDE {f[0]:#x}..{f[1]:#x}" for va, _, f in got]
    holders = sorted({g[2] for e in ROW_ENTRIES for g in scan.refs(e)})
    found = {f[0]: scan.stores(f, 0x3C) for f in holders}
    found = {k: v for k, v in found.items() if v}
    require({k: [s[0] for s in v] for k, v in found.items()} == {k: [v] for k, v in CLASS_STORES.items()},
            f"class stores {found}")
    lines.append(f"class byte +0x3c: {len(holders)} functions take a mutable usage row; "
                 f"{len(found)} store the byte")
    lines += [f"  {v[0][0]:#x} {v[0][1]} in {k:#x}" for k, v in sorted(found.items())]
    for disp, want in FLAG_STORES.items():
        fdes = set()
        for h in np.nonzero(scan.word == disp)[0]:
            try:
                fdes.add(img.fde(scan.addr + int(h)))
            except X.EvidenceError:
                pass
        got = {}
        for f in fdes:
            s = [x for x in scan.stores(f, disp) if x[1].startswith("mov byte")]
            if s:
                got[f[0]] = s
        require({k: [s[0] for s in v] for k, v in got.items()} == {k: [v] for k, v in want.items()}, f"flag {disp:#x}: {got}")
        lines.append(f"flag +{disp:#x}: {len(fdes)} functions reference the offset; {len(got)} store the byte")
        lines += [f"  {v[0][0]:#x} {v[0][1]} in {k:#x}" for k, v in sorted(got.items())]
    for fn, va, want, note in ANCHORS:
        fde = img.exact_fde(fn)
        require(fde[0] == fn, f"FDE {fn:#x}")
        i = scan.code(fde).get(va)
        got = f"{i[2]} {i[3]}" if i else None
        require(got == want, f"{va:#x}: {got!r} != {want!r}")
        lines.append(f"{va:#x} {got} ; {note}")


# ---- part 2
ABSTRACTION, DEX_ABSTRACTION, VOTES = 0x2A50320, 0x2A430D0, 0x2666FE0
TAGS = {ABSTRACTION: 0x2C, DEX_ABSTRACTION: 0x27, VOTES: 0x23}
T.XADD = (0x2A50687, 0x2A43417, 0x2A4345A)              # read-lock releases, `lock xadd [rdi], rax`
H = X.HEAP_BASE
EXCH, ROWS = H + 0x40000, H + 0x46000
DEFAULT, DEFAULT_SLOT, BUILDER = 0x64FD9B0, 0x64E71A8, 0x3D1E770
USER, OTHER = bytes(range(0x10, 0x24)), bytes(range(0x50, 0x64))
CLASSES = [None, 0, 1, 2, 3, 4]                         # None: the user has no usage row
FLAGS = [(0, 0), (1, 0), (0, 1), (1, 1)]                # (+0x7b8, +0x7b9)


class Run(T.Run):
    def __init__(self, img, patches=None):
        super().__init__(img, patches)
        # The lazy default row at 0x64fd9b0 is .data; the run keeps a writable copy.
        self.lazy = H + 0x47000
        off = img.offset(DEFAULT)
        self.m.memory.put_bytes(self.lazy, bytes(img.blob[off:off + 0x48]))
        require(img.relative().get(DEFAULT) == BUILDER, "constructor of the default row")
        self.m.memory.write(self.lazy, 8, BUILDER)
        self.m.memory.statics[DEFAULT_SLOT] = self.lazy

    def row(self):
        """The lazy default row, once std's Once (0x5c87d50) has completed it."""
        require(self.read(self.lazy + 0x40, 4) == 0, "Once complete")
        return self.m.memory.bytes_at(self.lazy, 0x3E)


def reply(run, tag, payload):
    mem = run.m.memory
    mem.put_bytes(R.REPLY, b"\0" * 0x100)
    mem.write(R.REPLY, 8, tag)
    mem.put_bytes(R.REPLY + 8, payload)
    mem.put_bytes(R.OUT, b"\0" * 0x90)
    require(run.m.run(R.SELECTOR, {X.RDI: R.OUT, X.RSI: R.REPLY}) == R.OUT, "selector return")
    body = mem.bytes_at(run.read(R.OUT + R.BODY_PTR), run.read(R.OUT + R.BODY_LEN)).decode()
    return run.read(R.OUT + R.STATUS, 2), body


def abstraction(img, entry, cls, flags, patches=None):
    run = Run(img, patches)
    mem = run.m.memory
    mem.put_bytes(T.STATE, b"\0" * 0xC00)
    mem.put_bytes(EXCH, b"\0" * 0x4D00)
    mem.write(T.STATE + 0xB00, 8, EXCH)
    mem.write(T.STATE + 0x128, 4, T.NANOS_NONE)
    mem.put_bytes(EXCH + 0x7B8, bytes(flags))
    # One dense 0x60-byte row {hash, usage row +8, address +0x48}: the user's, or another user's.
    mem.put_bytes(ROWS, b"\0" * 0x60)
    mem.write(ROWS + 8 + 0x3C, 1, 4 if cls is None else cls)
    mem.put_bytes(ROWS + 0x48, OTHER if cls is None else USER)
    mem.write(EXCH + 0x14E0, 8, ROWS)
    mem.write(EXCH + 0x14E8, 8, 1)
    mem.put_bytes(T.LABEL, struct.pack("<3Q", 0, 0x1111, 0x2222))
    mem.put_bytes(T.ARGS, struct.pack("<2Q", T.STATE, T.LABEL) + USER)
    byte = run.m.run(entry, {X.RDI: T.ARGS}) & 0xFF
    require(run.read(T.STATE + 0x6A8) == 0, "read lock released")
    require(not run.recorded, "no lag sample")
    require(run.row() == struct.pack("<6QQIBB", 0, 0, 0, 0, 0, 0, 0xF6401A, 0, 0, 2), f"default row {run.row().hex()}")
    return (byte, *reply(run, TAGS[entry], bytes([byte])))


def votes(img, form, patches=None):
    run = Run(img, patches)
    mem = run.m.memory
    mem.put_bytes(EXCH, b"\0" * 0x4D00)
    # The tracker map at +0x4bc8: an empty VecDeque {cap 0, dangling, 0, 0} or a tree without root.
    words = (0, 8, 0, 0) if form == "deque" else (T.I64_MIN, 0, 0, 0)
    mem.put_bytes(EXCH + 0x4BC8, struct.pack("<4Q", *words))
    out = H + 0x48000
    mem.put_bytes(out, b"\0" * 0x20)
    run.m.run(VOTES, {X.RDI: out, X.RSI: EXCH})
    require(not run.heap.live, "nothing allocated")
    payload = mem.bytes_at(out, 24)
    return (struct.unpack("<3Q", payload)[2], *reply(run, TAGS[VOTES], payload))


def vectors(img, patches=None):
    out = []
    for name, entry in (("userAbstraction", ABSTRACTION), ("userDexAbstraction", DEX_ABSTRACTION)):
        for cls in CLASSES:
            for flags in FLAGS:
                got = abstraction(img, entry, cls, flags, patches)
                out.append((name, "-" if cls is None else cls, *flags, *got))
    for form in ("deque", "tree"):
        out.append(("validatorL1Votes", form, "-", "-", *votes(img, form, patches)))
    return out


CONTROLS = [
    ("userAbstraction table 0x04020100 -> 0x04020101", {0x2A50679: 0x01}),
    ("userAbstraction flag +0x7b9 je -> jne", {0x2A5058D: 0x85}),
    ("userDexAbstraction table 0x10002 -> 0x10001", {0x2A43402: 0x01}),
    ("class offset +0x3c -> +0x3d", {0x2A50455: 0x3D}),
]


def main():
    img = X.load_image()
    lines = [f"Linux x86-64 node #115 {X.SHA256}", "# writers"]
    census(img, lines)
    lines.append("# replies")
    vec = vectors(img)
    lines.append("default usage row built by 0x3d1e770: words +0..+0x28 zero, clock 0xf6401a, class +0x3c 0, byte +0x3d 2")
    head = "request\tstate\tflag_7b8\tflag_7b9\tresult\tstatus\tbody"
    rows = ["\t".join(str(c) for c in v) for v in vec]
    lines += rows
    (HERE / "vectors.tsv").write_text("\n".join([head, *rows]) + "\n", encoding="utf-8")
    lines.append("# controls")
    for label, patches in CONTROLS:
        try:
            changed = vectors(img, patches) != vec
            how = "vectors differ"
        except (SystemExit, X.Halt, R.Fail, X.EvidenceError, X.Panicked) as err:
            changed, how = True, f"run failed: {str(err)[:60]}"
        require(changed, f"control {label}")
        lines.append(f"control {label}: rejected ({how})")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
