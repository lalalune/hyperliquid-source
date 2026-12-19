#!/usr/bin/env python3
"""Run the node #115 deploy adapter 0x29467e0 on Hip3DeployAction registerAsset / registerAsset2.

Round 11 (RE-007-i3920-register-asset-dispatch) ran the deploy dispatcher
0x2c47660 on a hand-built raw image. This packet starts one frame higher: the
adapter 0x29467e0 (FDE to 0x2947ff0) runs from its first instruction to its
`ret` with RSI pointing at a Hip3DeployAction value, RCX the exchange block,
RDX the signer and RDI the result. It runs the identity record lookup
0x2a8a770, the account gate (record byte +0x3c, exchange +0x7b8 / +0x7b9), the
arm table 0x5fe548 (entry 0 0x294685f registerAsset, entry 1 0x2946eb1
registerAsset2), the String clone 0x141e750 (GOT 0x64df710) on the schema path,
the join 0x294766f and then the real dispatcher, handler, charge check and
transfer of round 11's fixture. The binary is never executed.

The value is the round 11 image itself (serializer 0x28c25c0 table 0x5fbdf4
entries 0 / 1 name the fields schema +8, assetRequest +0x40, dex +0x78,
maxGas +0x90 at the same offsets), with every String capacity raised by 0x10
so that a copied capacity is visible, and the value bytes no field covers on
this path (+0x10..+0x3f under a None schema, assetRequest padding +0x76/+0x77)
set to 0xee, so that a read of them would change the end state. At the dispatcher's entry the run
records the image the adapter built and checks it field by field against the
value (tag immediate; Strings cloned into fresh buffers with capacity = length;
other bytes copied or listed as not written). At the handler's entry the
round 11 argument check runs with the cloned String pointers mapped back to
the value's (after their bytes are compared) and, for a None schema, only the
schema word +8 compared. Each vector runs twice, with the stack filled with
0xa5 and with 0x5a before the call; both rows must be equal and equal to
round 11's dispatch.tsv row of the same label (the dispatcher run on the
hand-built image). After the adapter returns, the value's own buffers are
dropped as its owner would; every buffer the adapter allocated must be freed
or owned by the registry.

Gate rows put a one-element account map at exchange +0x970 / +0x978 (key the
signer, record byte at element +0x44) and set +0x7b8 / +0x7b9. Schema rows
(Some payload) run the adapter with the dispatcher call hooked and record the
cloned schema.

    python3 -B research/work-items/RE-007-i3920-register-asset-adapter/verify.py --check --self-test
"""
from __future__ import annotations

import argparse
import importlib.util
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "register_asset_dispatch_115", ROOT / "research/work-items/RE-007-i3920-register-asset-dispatch/verify.py")
D = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(D)
J, R, T, HV, IMG = D.J, D.R, D.T, D.HV, D.IMG

ORACLE = HERE / "adapter.tsv"
ADAPTER, ADAPTER_END = 0x29467E0, 0x2947FF0
LOOKUP, LOOKUP_END = 0x2A8A770, 0x2A8A8DF
CLONE, CLONE_END = 0x141E750, 0x141E7B8
SERIALIZER, SERIALIZER_END = 0x28C25C0, 0x28C34C3
FALLBACK_GOT, FALLBACK = 0x64E71A8, 0x64FD9B0
CLONE_GOT = 0x64DF710
ACTION, DOUT, EXB = D.ACTION, D.DOUT, D.EXB
CAP_BUMP = 0x10
FILLS = (0xA5, 0x5A)
NONE = 1 << 63
PAD = 0xEE   # value bytes no field covers on the tested path
STRINGS = (0x40, 0x58, 0x78)      # assetRequest coin, assetRequest px, dex

SITES = (
    (0x29467FA, "49 89 fd", "mov %rdi,%r13: out pointer"),
    (0x2946814, "e8 57 3f 14 00", "call 0x2a8a770: identity record lookup"),
    (0x2946819, "0f b6 40 3c", "movzbl 0x3c(%rax),%eax: account mode byte"),
    (0x2946821, "41 80 bf b8 07 00 00 00", "cmpb $0,0x7b8(%r15)"),
    (0x294683C, "3c 03", "cmp $3,%al"),
    (0x2946841, "41 0a 87 b9 07 00 00", "or 0x7b9(%r15),%al"),
    (0x294682B, "66 41 c7 45 10 85 01", "movw $0x185,0x10(%r13)"),
    (0x294684A, "41 0f b6 04 24", "movzbl (%r12),%eax: variant byte"),
    (0x294685D, "ff e0", "jmp *%rax through table 0x5fe548"),
    (0x2946863, "41 0f 10 84 24 90 00 00 00", "movups 0x90(%r12),%xmm0: maxGas words"),
    (0x294692D, "41 0f b6 4c 24 74", "movzbl 0x74(%r12),%ecx: assetRequest byte +0x34 (arm 0)"),
    (0x2947862, "48 b8 00 00 00 00 00 00 00 80", "movabs $1<<63: None schema (arm 0)"),
    (0x2947878, "ff 15 92 7e b9 03", "call *0x64df710: String clone 0x141e750 (arm 0)"),
    (0x294794D, "c6 44 24 20 00", "movb $0,0x20(%rsp): image tag 0 (arm 0)"),
    (0x2947A54, "c6 44 24 20 01", "movb $1,0x20(%rsp): image tag 1 (arm 1)"),
    (0x294767D, "e8 de ff 2f 00", "call 0x2c47660: dispatcher"),
    (0x2947682, "4c 89 e8", "mov %r13,%rax: returns the out pointer"),
    (0x28C25E8, "4c 8d 0d 73 c8 d3 fd", "lea 0x5fee62: variant 0 name"),
    (0x28C2E19, "4c 8d 0d 4f c0 d3 fd", "lea 0x5fee6f: variant 1 name"),
)
STRINGS_AT = ((0x5FEE62, b"registerAsset"), (0x5FEE6F, b"registerAsset2"), (0x5FED04, b"maxGas"),
              (0x5FED0A, b"assetRequest"), (0x5FE660, b"dex"), (0x5FED16, b"schema"))
TABLES = ((0x5FE548, 0, 0x294685F), (0x5FE548, 1, 0x2946EB1), (0x5FBDF4, 0, 0x28C25E1), (0x5FBDF4, 1, 0x28C2E12),
          (0x60A7A8, 0, 0x2C4775D), (0x60A7A8, 1, 0x2C4775D))
FDES = {ADAPTER: ADAPTER_END, LOOKUP: LOOKUP_END, CLONE: CLONE_END, SERIALIZER: SERIALIZER_END}


def _i32(va):
    return int.from_bytes(IMG.blob[IMG.offset(va):IMG.offset(va) + 4], "little", signed=True)


class Adapted(D.Dispatched):
    """Round 11's dispatcher run, entered through the adapter."""

    def __init__(self, patches=None):
        super().__init__(patches)
        vm = self.vm
        rel = IMG.relative()
        if rel.get(FALLBACK_GOT) != FALLBACK or rel.get(CLONE_GOT) != CLONE:
            raise SystemExit("GOT relocations differ from the packet's reading")
        vm.memory.statics[FALLBACK_GOT] = FALLBACK
        vm.memory.statics[FALLBACK + 0x40] = 0   # Once word: completed state (see the set-sub-deployers packet)
        self.fill, self.gate, self.hook_dispatch = FILLS[0], None, False
        self.images, self.originals = [], {}
        inner_run, inner_step = vm.run, vm.step

        def run(entry, args, stack=()):
            if entry != D.DISPATCH:
                return inner_run(entry, args, stack)
            if args != {X.RDI: DOUT, X.RSI: EXB, X.RDX: HV.CALLER, X.RCX: ACTION}:
                raise X.Halt("unexpected dispatcher arguments")
            self.mem.stack[:] = bytes([self.fill]) * X.STACK_SIZE
            self.images.clear()
            rax = inner_run(ADAPTER, {X.RDI: DOUT, X.RSI: ACTION, X.RDX: HV.CALLER, X.RCX: EXB})
            if rax != DOUT:
                raise X.Halt("adapter returned %#x, not the out pointer" % rax)
            for ptr in self.originals.values():   # the value's owner drops it
                if ptr != 1:
                    if ptr not in self.live:
                        raise X.Halt("the value's buffer %#x was freed below the adapter" % ptr)
                    del self.live[ptr]
            return rax

        def step(row):
            if row.va == D.DISPATCH:
                im = self.read_image(vm.regs[X.RCX])
                im["other"] = self.check_image(im) if not self.hook_dispatch else None
                self.images.append(im)
                if self.hook_dispatch:   # schema rows: record the image only
                    m = vm.memory
                    m.write(vm.regs[X.RDI], 1, 0xE)
                    ret = m.read(vm.regs[X.RSP], 8)
                    vm.regs[X.RSP] += 8
                    vm.regs[X.RAX] = vm.regs[X.RDI]
                    for reg in X.VOLATILE:
                        vm.regs[reg] = X.POISON
                    return ret
            return inner_step(row)
        vm.run, vm.step = run, step

    # -- the value -----------------------------------------------------------
    def image(self, s, raw, b74):
        consumed, nb, expect = super().image(s, raw, b74)
        m = self.mem
        self.originals = {}
        for off in STRINGS:
            cap, ptr, n = (m.read(ACTION + off + k, 8) for k in (0, 8, 16))
            if cap != n:
                raise X.Halt("fixture String +%#x: capacity %d, length %d" % (off, cap, n))
            self.q(ACTION + off, n + CAP_BUMP)
            self.originals[off] = ptr
        if m.read(ACTION + 8, 8) == NONE:   # bytes a None schema leaves unused, and assetRequest padding
            m.put_bytes(ACTION + 0x10, bytes([PAD]) * 0x30)
        m.put_bytes(ACTION + 0x76, bytes([PAD]) * 2)
        self.expect = expect
        self.value = m.bytes_at(ACTION, 0xA0)
        g = self.gate
        if g is not None:
            key, record, b7b8, b7b9 = g
            el = self.buf(0x60)
            m.put_bytes(el + 0x48, key)
            m.write(el + 0x44, 1, record)
            self.q(EXB + 0x970, el), self.q(EXB + 0x978, 1)
            m.write(EXB + 0x7B8, 1, b7b8), m.write(EXB + 0x7B9, 1, b7b9)
        return consumed, nb, expect

    def read_image(self, at):
        m = self.mem
        img = m.bytes_at(at, 0xA0)
        clones = {}
        for off in STRINGS:
            cap, ptr, n = (m.read(at + off + k, 8) for k in (0, 8, 16))
            clones[off] = (cap, ptr, n, m.bytes_at(ptr, n) if n else b"")
        return dict(raw=img, clones=clones, schema=m.read(at + 8, 8))

    def check_image(self, im):
        """Field-by-field comparison of the image with the value; returns the offsets not copied."""
        val, img, m = self.value, im["raw"], self.mem
        if img[0] != val[0]:
            raise X.Halt("image tag %d, value variant %d" % (img[0], val[0]))
        string_bytes = set()
        for off in STRINGS:
            cap, ptr, n, data = im["clones"][off]
            vlen = int.from_bytes(val[off + 16:off + 24], "little")
            vptr = int.from_bytes(val[off + 8:off + 16], "little")
            want = m.bytes_at(vptr, vlen) if vlen else b""
            if (cap, n, data) != (vlen, vlen, want):
                raise X.Halt("String +%#x: image (%d,%d) is not a capacity=length clone" % (off, cap, n))
            if vlen and (ptr == vptr or ptr not in self.live):
                raise X.Halt("String +%#x: image buffer is not a fresh allocation" % off)
            if not vlen and ptr != 1:
                raise X.Halt("String +%#x: empty clone pointer %#x" % (off, ptr))
            string_bytes |= set(range(off, off + 24))
        other = [i for i in range(1, 0xA0) if i not in string_bytes and img[i] != val[i]]
        return other

    def capture(self):
        """Round 11's handler-argument capture with the clones mapped back to the value's buffers."""
        got = super().capture()
        m, sp = self.mem, self.vm.regs[X.RSP]
        spec, name, pay = (m.read(sp + off, 8) for off in (8, 0x10, 0x18))
        for key, base, fields in (("spec", spec, (0, 0x18)), ("name", name, (0,))):
            blob = bytearray(got[key])
            for f, voff in zip(fields, (0x40, 0x58) if key == "spec" else (0x78,)):
                cap, ptr, n = (int.from_bytes(blob[f + k:f + k + 8], "little") for k in (0, 8, 16))
                vptr = self.originals[voff]
                if cap != n or (n and m.bytes_at(ptr, n) != m.bytes_at(vptr, n)):
                    raise X.Halt("handler %s +%#x is not the value's String" % (key, f))
                blob[f + 8:f + 16] = vptr.to_bytes(8, "little")
            if key == "spec":   # image +0x76/+0x77: not written by the adapter (stack bytes)
                blob[0x36:0x38] = self.expect["spec"][0x36:0x38]
            got[key] = bytes(blob)
        word = m.read(pay, 8)
        if word == NONE:
            got["pay"] = got["pay"][:8] + self.expect["pay"][8:]
        return got


# -- vectors -----------------------------------------------------------------
def gate_vectors():
    """(label, base dispatch vector, record byte, +0x7b8, +0x7b9, key is the signer)."""
    out = []
    for raw_label in ("raw1/one-row-300", "raw0-b1/one-row-300"):
        for rec, b8, b9 in ((0, 0, 0), (2, 0, 0), (3, 0, 0), (3, 0, 1), (4, 0, 0), (4, 1, 0), (4, 0, 1), (0xFF, 0, 1)):
            out.append(("%s/gate-%d-%d-%d" % (raw_label, rec, b8, b9), raw_label, rec, b8, b9, True))
        out.append(("%s/gate-other-key-4-0-0" % raw_label, raw_label, 4, 0, 0, False))
    return out


def gate_expected(rec, b8, b9, own):
    if not own:
        rec = 0   # the fallback record 0x64fd9b0: byte +0x3c is 0 in the file
    return (b8 != 0) if rec == 4 else (rec < 3 or b9 != 0)


COLUMNS = D.COLUMNS[:-1] + ("fill", "not_copied", "dispatch")


def adapter_row(runner, v, fill, gate=None):
    runner.fill, runner.gate = fill, gate
    row = D.run_one(runner, v)
    if len(runner.images) > 1:
        raise X.Halt("dispatcher entered twice")
    other = "-"
    if runner.images:
        other = ",".join("+%#x" % i for i in runner.images[0]["other"]) or "none"
    return row[:-1] + ["%#x" % fill, other if runner.images else "no-call", "-"]


def dispatch_rows():
    lines = D.ORACLE.read_text().splitlines()
    head = lines[0].split("\t")
    return {f[0]: f for f in (line.split("\t") for line in lines[1:])}


def ranges(offs):
    out, start, prev = [], None, None
    for o in offs:
        if start is None:
            start = prev = o
        elif o == prev + 1:
            prev = o
        else:
            out.append((start, prev))
            start = prev = o
    if start is not None:
        out.append((start, prev))
    return ",".join("+%#x" % a if a == b else "+%#x..+%#x" % (a, b) for a, b in out)


def oracle_rows(runner, only=None):
    base = dispatch_rows()
    cases = {v[0]: v for v in D.vectors()}
    rows = []
    for v in D.vectors():
        if only and v[0] != only:
            continue
        pair = []
        for fill in FILLS:
            try:
                pair.append(adapter_row(runner, v, fill))
            except (X.Halt, R.Panic, T.Panic) as exc:
                raise SystemExit("%s fill %#x: %s" % (v[0], fill, exc))
        a, b = pair
        if a[:-3] != b[:-3]:
            raise SystemExit("%s: the stack fill changes the result" % v[0])
        if a[:-3] != base[v[0]][:-1]:
            raise SystemExit("%s: the adapter run differs from dispatch.tsv" % v[0])
        nc = sorted({int(x, 16) for r in pair for x in r[-2].replace("+", "").split(",") if r[-2] not in ("none", "no-call")})
        rows.append(a[:-3] + ["both", ranges(nc) or "none", "same"])
    for label, base_label, rec, b8, b9, own in gate_vectors():
        if only and label != only:
            continue
        v = cases[base_label]
        key = v[1]["caller"] if own else HV.OTHER
        try:
            r = adapter_row(runner, (label,) + v[1:], FILLS[0], (key, rec, b8, b9))
        except (X.Halt, R.Panic, T.Panic) as exc:
            raise SystemExit("%s: %s" % (label, exc))
        passed = r[COLUMNS.index("result")] != "0xf:0x185"
        if passed != gate_expected(rec, b8, b9, own):
            raise SystemExit("%s: gate %s, expected %s" % (label, passed, not passed))
        if passed and r[:-3][1:] != base[base_label][1:-1]:
            raise SystemExit("%s: passed the gate but differs from dispatch.tsv %s" % (label, base_label))
        if not passed and (r[COLUMNS.index("handler")] != "-" or r[COLUMNS.index("effect")] != "same"
                           or r[-2] != "no-call"):
            raise SystemExit("%s: refused but reached the dispatcher" % label)
        nc = r[-2] if r[-2] in ("none", "no-call") else ranges([int(x, 16) for x in r[-2].replace("+", "").split(",")])
        rows.append(r[:-3] + ["%#x" % FILLS[0], nc,
                              "same:" + base_label if passed else "-"])
    return rows


# -- schema rows (Some payload, dispatcher hooked) ---------------------------
SCHEMA_COLUMNS = ("label", "raw", "full_name", "value_cap", "image_cap", "fresh", "copied", "not_copied")


def schema_rows(runner, only=None):
    """A Some schema: String at value +8, then words +0x20..+0x3f with recognisable bytes."""
    out = []
    v = next(x for x in D.vectors() if x[0] == "raw1/one-row-300")
    for raw in (0, 1):
        for full in (b"", b"Example DEX"):
            label = "schema-raw%d-%s" % (raw, "empty" if not full else "named")
            if only and label != only:
                continue
            runner.fill, runner.gate = FILLS[0], None
            s, m = v[1], runner.mem
            c, pre = R.scenario([R._a(b"xyz:P%d" % i, px=b"%d" % (i + 1)) for i in range(s["pre"])],
                                main_assets=s["main_assets"], b9a_asset=s["kind"])
            runner.chain(c)
            runner.image(s, raw, v[3])
            fb = runner.own(full)
            runner.q(ACTION + 8, len(full) + CAP_BUMP), runner.q(ACTION + 0x10, fb), runner.q(ACTION + 0x18, len(full))
            m.put_bytes(ACTION + 0x20, bytes(range(0x61, 0x61 + 0x20)))
            value = m.bytes_at(ACTION, 0xA0)
            m.stack[:] = bytes([runner.fill]) * X.STACK_SIZE
            runner.images.clear()
            runner.hook_dispatch = True
            try:
                runner.vm.run(ADAPTER, {X.RDI: DOUT, X.RSI: ACTION, X.RDX: HV.CALLER, X.RCX: EXB})
            finally:
                runner.hook_dispatch = False
            if len(runner.images) != 1:
                raise SystemExit("%s: dispatcher not reached once" % label)
            img = runner.images[0]["raw"]
            cap, ptr, n = (int.from_bytes(img[8 + k:16 + k], "little") for k in (0, 8, 16))
            fresh = (ptr == 1 and n == 0) or (ptr != fb and m.bytes_at(ptr, n) == full)
            if img[0] != raw or n != len(full) or not fresh:
                raise SystemExit("%s: schema String not cloned" % label)
            copied = [i for i in range(0x20, 0x40) if img[i] == value[i]]
            missing = [i for i in range(0x20, 0x40) if img[i] != value[i]]
            out.append([label, str(raw), full.decode() or "-", "%d" % (len(full) + CAP_BUMP), "%d" % cap,
                        "yes" if fresh else "no", ranges(copied), ranges(missing) or "none"])
    return out


def render(rows, schema):
    return ("\t".join(COLUMNS) + "\n" + "".join("\t".join(r) + "\n" for r in rows) + "\n"
            + "\t".join(SCHEMA_COLUMNS) + "\n" + "".join("\t".join(r) + "\n" for r in schema))


MUTANTS = (  # (label, address, original byte, patched byte, vector label)
    ("arm 0 image tag 0 -> 1 at 0x294794d", 0x2947951, 0x00, 0x01, "raw0-b1/one-row-300"),
    ("arm 0 reads +0x75 for +0x74 at 0x294692d", 0x2946932, 0x74, 0x75, "raw0-b1/one-row-300"),
    ("gate: cmp $3 -> $5 at 0x294683c", 0x294683D, 0x03, 0x05, "raw1/one-row-300/gate-3-0-0"),
    ("gate: +0x7b8 -> +0x7b9 at 0x2946821", 0x2946824, 0xB8, 0xB9, "raw1/one-row-300/gate-4-1-0"),
)


def run_label(runner, label):
    cases = {v[0]: v for v in D.vectors()}
    if label in cases:
        return adapter_row(runner, cases[label], FILLS[0])
    for g in gate_vectors():
        if g[0] == label:
            v = cases[g[1]]
            return adapter_row(runner, (label,) + v[1:], FILLS[0], (v[1]["caller"], g[2], g[3], g[4]))
    raise SystemExit("no vector %s" % label)


def check_static():
    blob = IMG.blob
    for va, hexbytes, what in SITES:
        want = bytes.fromhex(hexbytes)
        if blob[IMG.offset(va):IMG.offset(va) + len(want)] != want:
            raise SystemExit("site %#x (%s) does not hold %s" % (va, what, hexbytes))
    for va, text in STRINGS_AT:
        if blob[IMG.offset(va):IMG.offset(va) + len(text)] != text:
            raise SystemExit("string %#x is not %r" % (va, text))
    for table, index, target in TABLES:
        if table + _i32(table + 4 * index) != target:
            raise SystemExit("table %#x[%d] is not %#x" % (table, index, target))
    for start, end in FDES.items():
        if IMG.fde(start) != (start, end):
            raise SystemExit("FDE %#x..%#x does not match %r" % (start, end, IMG.fde(start)))
    o = IMG.offset(FALLBACK)
    if IMG.blob[o + 0x3C] != 0:
        raise SystemExit("fallback record byte +0x3c is not 0 in the file")


def self_test(rows, schema):
    by = {r[0]: r for r in rows}
    for label, va, old, new, vec in MUTANTS:
        if IMG.blob[IMG.offset(va)] != old:
            raise SystemExit("mutant %s: byte at %#x is not %#x" % (label, va, old))
        try:
            got = run_label(Adapted({va: new}), vec)
            ri, hi = COLUMNS.index("result"), COLUMNS.index("handler")
            changed, what = got[:-3] != by[vec][:-3], "result %s %s" % (got[ri], got[hi])
        except (X.Halt, R.Panic, T.Panic, SystemExit) as exc:
            changed, what = True, "halt: %s" % str(exc)[:70]
        if not changed:
            raise SystemExit("mutant %s did not change %s" % (label, vec))
        print("mutant %-48s changes %s -> %s" % (label, vec, what))
    bad = [list(r) for r in rows]
    bad[0][COLUMNS.index("result")] = "0xf:0x185"
    if render(bad, schema) == render(rows, schema):
        raise SystemExit("corrupted oracle row was not detected")
    print("oracle corruption control: detected")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--only")
    args = ap.parse_args()
    D.CH.check_static(), T.check_static(), D.check_static(), check_static()
    runner = Adapted()
    if args.only:
        rows = oracle_rows(runner, args.only) or schema_rows(runner, args.only)
        print("\n".join("\t".join(r) for r in rows))
        return
    rows = oracle_rows(runner)
    schema = schema_rows(runner)
    text = render(rows, schema)
    if args.self_test:
        self_test(rows, schema)
    if args.write:
        ORACLE.write_text(text)
    elif args.check:
        if ORACLE.read_text() != text:
            raise SystemExit("adapter.tsv differs from the #115 run")
    else:
        sys.stdout.write(text)
    res = [r[COLUMNS.index("result")] for r in rows]
    print("%d adapter rows (%d dispatch vectors x 2 stack fills, %d gate rows): %d 0xe, %d 0xf:0x185; "
          "%d reached the handler; %d equal to dispatch.tsv; %d schema rows" % (
              len(rows), len(D.vectors()), len(gate_vectors()), res.count("0xe"), res.count("0xf:0x185"),
              sum(r[COLUMNS.index("handler")] != "-" for r in rows),
              sum(r[-1].startswith("same") for r in rows), len(schema)), file=sys.stderr)


if __name__ == "__main__":
    main()
