#!/usr/bin/env python3
"""Run the node #115 rmp-serde `MainOrHip3` reader 0x17b9270 offline on crafted records.

The reader (the per-DEX `Main` / `Hip3` envelope) and every function it reaches
run from the bytes of the pinned binary in tools/x86_115.py, with the stubs of
the RE-007-i3920-hip3-schema-reader packet (jemalloc entry points and libc
memcpy/memmove/memset/bcmp). The binary is never executed.

Thread-local reads: `RandomState::new` reads its key pair through %fs. The
interpreter has no segment base, so each %fs-prefixed instruction listed in
FS_SITES has its 0x64 prefix replaced by the ignored 0x2e prefix, the %fs base
is taken as 0 (so `%fs:0` reads 0) and the 0x20 bytes at %fs-0x450 are a
packet-local buffer holding keys k0/k1 and the initialized flag 1. No other
byte of the binary is changed.

    python3 -B research/work-items/RE-007-i3920-dex-metadata-reader/verify.py --check
    python3 -B research/work-items/RE-007-i3920-dex-metadata-reader/verify.py --write
    python3 -B research/work-items/RE-007-i3920-dex-metadata-reader/verify.py --self-test
"""
from __future__ import annotations

import argparse
import importlib.util
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
_spec = importlib.util.spec_from_file_location(
    "hip3_schema_reader", ROOT / "research/work-items/RE-007-i3920-hip3-schema-reader/verify.py")
R2 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(R2)
X = R2.X
IMG = R2.IMG

ORACLE = HERE / "oracle.tsv"
READER = (0x17B9270, 0x17B9505)  # MainOrHip3 enum reader
HIP3 = (0x1C31270, 0x1C34292)  # struct variant MainOrHip3::Hip3
MAIN = 0x1A568D0  # struct variant MainOrHip3::Main
CALLS = {0x17B937B: HIP3[0], 0x17B93BF: MAIN}
# (VA, the 0x64-prefixed instruction bytes there).
FS_SITES = [  # (VA, instruction bytes); FDE in the comment
    (0x1879457, "64488b042500000000"),  # mov %fs:0x0,%rax          [0x1879450, 0x187948c)
    (0x1879463, "6480791000"),  # cmpb $0x0,%fs:0x10(%rcx)
    (0x2B51E44, "64807b1000"),  # cmpb $0x0,%fs:0x10(%rbx)        [0x2b51e00, 0x2b5224c)
    (0x2B51E4B, "640f100b"),  # movups %fs:(%rbx),%xmm1
    (0x2B51E4F, "6448ff03"),  # incq %fs:(%rbx)
    (0x2B52283, "6441807c241000"),  # cmpb $0x0,%fs:0x10(%r12)   [0x2b52250, 0x2b52616)
    (0x2B52290, "64498b2c24"),  # mov %fs:(%r12),%rbp
    (0x2B52295, "644d8b6c2408"),  # mov %fs:0x8(%r12),%r13
    (0x2B5229F, "6449890424"),  # mov %rax,%fs:(%r12)
    (0x2B55A81, "6441807c241000"),  # cmpb $0x0,%fs:0x10(%r12)   [0x2b55a50, 0x2b55e99)
    (0x2B55A8E, "64410f100c24"),  # movups %fs:(%r12),%xmm1
    (0x2B55A94, "6449ff0424"),  # incq %fs:(%r12)
]
TLS_LO, TLS_SIZE = (1 << 64) - 0x450, 0x20
K0, K1 = 0x0123456789ABCDEF, 0xFEDCBA9876543210
ERR, MAIN_NICHE = 1 << 63 | 1, 1 << 63
NONE_SS = 1 << 63 | 1
TREE = 1 << 63


class Reader(R2.Reader):
    def __init__(self, patches=None):
        fs = {va: 0x2E for va, _ in FS_SITES}
        fs.update(patches or {})
        super().__init__(patches=fs)
        self.tls = bytearray(TLS_SIZE)
        inner = self.mem.locate

        def locate(addr, count):
            if TLS_LO <= addr and addr + count <= TLS_LO + TLS_SIZE:
                return self.tls, addr - TLS_LO
            return inner(addr, count)
        self.mem.locate = locate
        self.mem.statics[0] = 0  # %fs:0 holds the thread pointer; the base is 0 here

    def run(self, data: bytes) -> tuple[int, str]:
        self.tls[:] = struct.pack("<QQQQ", K0, K1, 1, 0)
        self.mem.reset()
        self.live, self.cursor = {}, X.HEAP_BASE + 0x2000
        out, de, buf = X.HEAP_BASE, X.HEAP_BASE + 0x400, X.HEAP_BASE + 0x800
        self.mem.put_bytes(out, bytes(0x140))
        self.mem.put_bytes(buf, data)
        self.mem.put_bytes(de, bytes(0x40))
        self.mem.write(de + 0x10, 8, buf)
        self.mem.write(de + 0x18, 8, len(data))
        self.mem.write(de + 0x20, 1, 1)
        self.mem.write(de + 0x22, 2, 1024)
        self.vm.run(READER[0], {X.RDI: out, X.RSI: de, X.RDX: 0})
        consumed = len(data) - self.mem.read(de + 0x18, 8)
        if self.mem.read(de + 0x10, 8) != buf + consumed:
            raise X.Halt("slice pointer and length disagree")
        word = self.mem.read(out, 8)
        if word == ERR:
            return consumed, self.error(out)
        owned = []
        text = self.main(out, owned) if word == MAIN_NICHE else self.hip3(out, owned)
        if sorted(owned) != sorted(self.live.items()):
            raise X.Halt("live allocations %s are not the record's %s" % (self.live, owned))
        return consumed, text

    # -- decoded record --------------------------------------------------------
    def u64s(self, at, n):
        return [self.mem.read(at + 8 * i, 8) for i in range(n)]

    def pairs(self, at, owned, signed=False):
        slots, buf = self.ring(at, 16)
        owned += buf
        out = []
        for s in slots:
            k, v = self.u64s(s, 2)
            if signed and v >> 63:
                v -= 1 << 64
            out.append("%d:%d" % (k, v))
        return ";".join(out)

    def main(self, out, owned):
        recent = self.pairs(out + 0x08, owned, signed=True)
        override = self.pairs(out + 0x28, owned)
        millis, last = self.u64s(out + 0x48, 2)
        root, height, n = self.u64s(out + 0x58, 3)
        keys = []
        if n:
            if height or self.mem.read(root + 0x62, 2) != n:
                raise X.Halt("open-interest set is not one leaf")
            owned.append((root, 0x68))
            keys = self.u64s(root + 8, n)
        return "main recent=%s override=%s guard=%d,%d set=%s" % (
            recent, override, last, millis, ",".join(map(str, keys)))

    def stamp(self, at):
        date, secs, nanos = (self.mem.read(at + 4 * i, 4) for i in range(3))
        if date >> 31:
            date -= 1 << 32
        return "%d.%d.%d.%d" % (date >> 13, (date >> 4) & 0x1FF, secs, nanos)

    def index_map(self, at, slot, owned):
        cap, ptr, n, ctrl, mask, growth, items = self.u64s(at, 7)
        if items != n or n > cap:
            raise X.Halt("index map at %#x: %d entries, %d indices" % (at, n, items))
        if cap:
            owned.append((ptr, cap * slot))
        if mask or items:
            buckets = mask + 1
            owned.append((ctrl - buckets * 8, buckets * 9 + 16))
        if (self.u64s(at + 0x38, 2)[1]) != K1:
            raise X.Halt("index map hasher")
        return [ptr + slot * i for i in range(n)]

    def schema(self, box, owned):
        owned.append((box, 0xB0))
        fields = []
        for at in (0x00, 0x18):
            text, buf = self.string(box + at)
            owned += [buf] if buf else []
            fields.append(text.hex())
        fields.append(self.mem.bytes_at(box + 0x70, 20).hex())
        for tag in (0x84, 0x99):
            flag = self.mem.read(box + tag, 1)
            if flag not in (0, 1):
                raise X.Halt("option tag %d" % flag)
            fields.append(self.mem.bytes_at(box + tag + 1, 20).hex() if flag else "-")
        fields.append(self.pairs(box + 0x30, owned))
        slots, buf = self.ring(box + 0x50, 32)
        owned += buf
        entries = []
        for s in slots:
            root, height, n = self.u64s(s + 8, 3)
            if n and (height or self.mem.read(root + 0xE6, 2) != n):
                raise X.Halt("address set is not one leaf")
            if n:
                owned.append((root, 232))
            keys = [self.mem.bytes_at(root + 8 + 20 * i, 20).hex() for i in range(n)]
            entries.append("%d:%s" % (self.mem.read(s, 1), "+".join(keys)))
        fields.append(";".join(entries))
        return ",".join(fields)

    def hip3(self, out, owned):
        daily, total, sz, ntl, under, users = self.u64s(out + 0xF8, 6)
        limits = "%d,%d,%d,%d,%d,%d" % (total, sz, ntl, under, daily, users)
        schema = self.schema(self.mem.read(out + 0x128, 8), owned)
        disabled, m = self.mem.read(out + 0xF0, 1), self.mem.read(out + 0xF1, 1)
        if m not in (0, 1) or disabled > 3:
            raise X.Halt("state bytes %d %d" % (disabled, m))
        state = "%s,%s,%d,%d,%d" % (self.stamp(out + 0xD8), self.stamp(out + 0xE4),
                                    self.mem.read(out + 0xD0, 8), disabled, m)
        backstop = ";".join("%s:%d" % (self.mem.bytes_at(e + 16, 20).hex(), self.mem.read(e + 8, 8))
                            for e in self.index_map(out, 40, owned))
        df = []
        for e in self.index_map(out + 0x48, 48, owned):
            gm = self.mem.read(e + 8, 1)
            if gm > 2:
                raise X.Halt("growth mode %d" % gm)
            lct = self.stamp(e + 16) if self.mem.read(e + 16, 4) else "-"
            df.append("%d:%016x/%d/%s" % (self.mem.read(e + 40, 8), self.mem.read(e, 8), gm, lct))
        if self.mem.read(out + 0x90, 8) == NONE_SS:
            ss = "-"
        else:
            slots, buf = self.ring(out + 0x90, 22)
            owned += buf
            approved = []
            for s in slots:
                r, b = self.mem.read(s + 20, 1), self.mem.read(s + 21, 1)
                if r == 2:
                    state_ = "-"
                elif r in (0, 1) and b in (0, 1):
                    state_ = "%d%d" % (r, b)
                else:
                    raise X.Halt("approved-user bytes %d %d" % (r, b))
                approved.append("%s:%s" % (self.mem.bytes_at(s, 20).hex(), state_))
            ss = "%s|%s" % (";".join(approved), self.pairs(out + 0xB0, owned))
        return "hip3 limits=%s schema=%s state=%s bs=%s ss=%s df=%s" % (
            limits, schema, state, backstop, ss, ";".join(df))


# -- MessagePack builders ------------------------------------------------------
s, u, arr, mp, addr = R2.s, R2.u, R2.arr, R2.mp, R2.addr
NIL, TRUE, FALSE = R2.NIL, R2.TRUE, R2.FALSE


def f64(v):
    return b"\xcb" + struct.pack(">d", v)


def i8(v):
    return b"\xd0" + struct.pack(">b", v)


T1, T2 = "2021-03-04T05:06:07", "2023-08-09T10:11:12.5"
HIP3_FIELDS = ["limits", "schema", "state", "hip3_backstop_liquidator_state", "ss", "df"]
LIMIT_FIELDS = ["total_oi_cap2", "oi_sz_cap_per_perp", "max_transfer_ntl2",
                "max_under_initial_margin_transfer_ntl2", "daily_px_range", "max_n_users_with_positions"]
STATE_FIELDS = ["last_settlement_time", "deploy_time", "n_reserve_deployments_used", "disabled_state", "m"]
MAIN_FIELDS = ["asset_to_recent_oi", "override_max_oi_per_second", "reset_recent_oi_bucket_guard",
               "assets_at_open_interest_cap"]
UNEXPECTED = [("nil", NIL), ("true", TRUE), ("u5", u(5)), ("neg1", b"\xff"), ("f1.5", f64(1.5)),
              ("str", s("abc")), ("bin", b"\xc4\x01a"), ("arr0", arr([])), ("map0", mp([]))]


def named(names, vals):
    return mp([(s(n), v) for n, v in zip(names, vals)])


def limits(vals=(0x11, 0x12, 0x13, 0x14, 0x15, 0x16)):
    return [u(v) for v in vals]


def state(lst=T1, dt=T2, n=0x77, ds="UserDisabled", m=TRUE):
    return [s(lst), s(dt), u(n), s(ds), m]


SCHEMA = arr(R2.base(1))
BACKSTOP = arr([arr([arr([addr(0x99), u(0x55)]), arr([addr(0x98), u(0x56)])])])
SS = arr([arr([arr([addr(0x77), arr([TRUE, FALSE])]), arr([addr(0x76), NIL])]), arr([arr([u(0x41), u(0x42)])])])
DF = arr([arr([u(0x31), arr([arr([f64(1.25), s("enabled")]), s(T1)])]),
          arr([u(0x32), arr([arr([f64(-2.5), s("blocked")]), NIL])])])


def hip3_vals():
    return [arr(limits()), SCHEMA, arr(state()), BACKSTOP, SS, DF]


def env(name, payload):
    return mp([(s(name), payload)])


def main_vals():
    return [arr([arr([u(3), i8(-2)]), arr([u(4), u(9)])]), arr([arr([u(5), u(6)])]), arr([u(1), u(2)]),
            arr([u(8), u(7), u(0x60)])]


# -- writer layouts (dex-registry encoders; optional records constructed here) --
def key(mode, name):
    return s(name) if mode == "map" else b""


def hdr(mode, n):
    return bytes([(0x80 if mode == "map" else 0x90) | n])


def w_limits(mode, vals=(0x11, 0x12, 0x13, 0x14, 0x15, 0x16)):
    return hdr(mode, 6) + b"".join(key(mode, n) + u(v) for n, v in zip(LIMIT_FIELDS, vals))


def w_schema(mode):
    vals = [s("xyz"), s("XYZ dex"), addr(0x11), NIL, addr(0x33), arr([arr([u(1), u(500)])]), arr([])]
    names = ["name", "full_name", "deployer", "oracle_updater", "fee_recipient", "asset_to_oi_cap", "sub_deployers"]
    return hdr(mode, 7) + b"".join(key(mode, n) + v for n, v in zip(names, vals))


def w_state(mode, lst=T1, dt="2023-08-09T10:11:12.500", n=0x77, ds="UserDisabled", m=TRUE):
    return hdr(mode, 5) + b"".join(key(mode, k) + v for k, v in zip(STATE_FIELDS, state(lst, dt, n, ds, m)))


def w_star(mode, approved, mes):
    body = b""
    if approved:
        items = []
        for a, flags in sorted(approved):
            if flags is None:
                rec = NIL
            else:
                rec = hdr(mode, flags[0] + flags[1]) + b"".join(
                    key(mode, k) + TRUE for k, on in zip("rb", flags) if on)
            items.append(arr([addr(a), rec]))
        body += key(mode, "as") + arr(items)
    if mes:
        body += key(mode, "mes") + arr([arr([u(k), u(v)]) for k, v in sorted(mes)])
    return hdr(mode, bool(approved) + bool(mes)) + body


def w_backstop(mode, pairs):
    return hdr(mode, 1) + key(mode, "user_to_deposit") + arr([arr([addr(a), u(v)]) for a, v in pairs])


def w_df(mode, rows):
    out = []
    for k, fs, gm, lct in rows:
        fee = hdr(mode, 2) + key(mode, "fs") + f64(fs) + key(mode, "gm") + s(gm)
        out.append(arr([u(k), hdr(mode, 2) + key(mode, "df") + fee + key(mode, "lct") + (s(lct) if lct else NIL)]))
    return arr(out)


BS_W = [(0x99, 0x55), (0x98, 0x56)]
SS_W = ([(0x77, (1, 0)), (0x76, None)], [(0x41, 0x42)])
DF_W = [(0x31, 1.25, "enabled", T1), (0x32, -2.5, "blocked", None)]


def w_hip3(mode, bs, ss, df, lst=T1):
    fields = [("limits", w_limits(mode)), ("schema", w_schema(mode)), ("state", w_state(mode, lst=lst))]
    if bs is not None:
        fields.append(("hip3_backstop_liquidator_state", w_backstop(mode, bs)))
    if ss is not None:
        fields.append(("ss", w_star(mode, *ss)))
    if df is not None:
        fields.append(("df", w_df(mode, df)))
    return b"\x81" + s("Hip3") + hdr(mode, len(fields)) + b"".join(key(mode, n) + v for n, v in fields)


def w_main(mode):
    recent = arr([arr([u(3), b"\xfe"]), arr([u(4), u(9)])])  # negative fixint, as write_i64
    override = arr([arr([u(5), u(6)])])
    guard = hdr(mode, 2) + key(mode, "last_bucket") + u(1) + key(mode, "bucket_millis") + u(2)
    vals = [recent, override, guard, arr([u(7), u(8), u(0x60)])]
    return b"\x81" + s("Main") + hdr(mode, 4) + b"".join(key(mode, n) + v for n, v in zip(MAIN_FIELDS, vals))


def vectors():
    rows = []

    def add(name, data):
        rows.append((name, data))

    full = hip3_vals()
    # Envelope.
    add("hip3-array6", env("Hip3", arr(full)))
    add("hip3-map6", env("Hip3", named(HIP3_FIELDS, full)))
    add("main-array4", env("Main", arr(main_vals())))
    add("main-map4", env("Main", named(MAIN_FIELDS, main_vals())))
    for tag, value in UNEXPECTED + [("str-Hip3", s("Hip3")), ("str-Main", s("Main")), ("ext", b"\xd4\x01\x02"),
                                    ("arr-Hip3", arr([s("Hip3"), arr(full)]))]:
        add("envelope-" + tag, value)
    add("envelope-empty-input", b"")
    add("envelope-map2", mp([(s("Hip3"), arr(full)), (s("Main"), arr(main_vals()))]))
    add("envelope-map16-1", b"\xde\x00\x01" + s("Hip3") + arr(full))
    add("envelope-map16-2", b"\xde\x00\x02" + s("Hip3") + arr(full))
    add("envelope-map32-1", b"\xdf\x00\x00\x00\x01" + s("Hip3") + arr(full))
    for tag, key in [("Foo", s("Foo")), ("hip3", s("hip3")), ("main", s("main")), ("empty", s("")),
                     ("int0", u(0)), ("int1", u(1)), ("int2", u(2)), ("bin-Hip3", b"\xc4\x04Hip3"),
                     ("nil", NIL), ("arr0", arr([])), ("neg1", b"\xff")]:
        add("variant-" + tag, mp([(key, arr(full))]))
    add("variant-int1-map", mp([(u(1), named(HIP3_FIELDS, full))]))
    add("variant-int0-main", mp([(u(0), arr(main_vals()))]))
    for tag, value in UNEXPECTED:
        add("hip3-payload-" + tag, env("Hip3", value))
        add("main-payload-" + tag, env("Main", value))
    # Hip3 struct: array lengths, map fields.
    for n in range(8):
        add("hip3-array-len%d" % n, env("Hip3", arr((full + [u(9)])[:n])))
    add("hip3-trailing", env("Hip3", arr(full)) + b"\x01\xc1")
    for i, n in enumerate(HIP3_FIELDS):
        add("hip3-map-missing-" + n, env("Hip3", named([m for j, m in enumerate(HIP3_FIELDS) if j != i],
                                                         [v for j, v in enumerate(full) if j != i])))
        pairs = [(s(m), v) for m, v in zip(HIP3_FIELDS, full)]
        pairs.insert(i + 1, (s(n), full[i]))
        add("hip3-map-duplicate-" + n, env("Hip3", mp(pairs)))
        add("hip3-map-duplicate-int-" + n, env("Hip3", mp([(s(m), v) for m, v in zip(HIP3_FIELDS, full)] + [(u(i), full[i])])))
        add("hip3-map-only-" + n, env("Hip3", named([n], [full[i]])))
    add("hip3-map-required-only", env("Hip3", named(HIP3_FIELDS[:3], full[:3])))
    add("hip3-map-reversed", env("Hip3", mp([(s(m), v) for m, v in reversed(list(zip(HIP3_FIELDS, full)))])))
    add("hip3-map-intkeys", env("Hip3", mp([(u(i), v) for i, v in enumerate(full)])))
    add("hip3-map-binkeys", env("Hip3", mp([(b"\xc4" + bytes([len(n)]) + n.encode(), v) for n, v in zip(HIP3_FIELDS, full)])))
    add("hip3-map-empty", env("Hip3", mp([])))
    for tag, key in [("str", s("extra")), ("int6", u(6)), ("int200", u(200)), ("case", s("Limits")), ("prefix", s("lim")),
                     ("main-field", s("asset_to_recent_oi"))]:
        payload = arr([mp([(s("a"), b"\xc4\x02ab")]), NIL, arr([arr([u(1)])]), s("deep")])
        add("hip3-unknown-key-" + tag, env("Hip3", mp([(key, payload)] + [(s(n), v) for n, v in zip(HIP3_FIELDS, full)])))
    for tag, key in [("nil", NIL), ("true", TRUE), ("neg1", b"\xff"), ("f1.5", f64(1.5)), ("arr0", arr([])), ("map0", mp([]))]:
        add("hip3-key-" + tag, env("Hip3", mp([(key, u(1))] + [(s(n), v) for n, v in zip(HIP3_FIELDS, full)])))
    for i, n in enumerate(HIP3_FIELDS):
        for tag, value in UNEXPECTED:
            changed = list(full)
            changed[i] = value
            add("hip3-type-%s-%s-array" % (n, tag), env("Hip3", arr(changed)))
            add("hip3-type-%s-%s-map" % (n, tag), env("Hip3", named(HIP3_FIELDS, changed)))
    # Records inside the variant: limits.
    lim_forms = [("map", named(LIMIT_FIELDS, limits())), ("zero-daily", arr(limits((1, 2, 3, 4, 0, 6)))),
                 ("zero-daily-map", named(LIMIT_FIELDS, limits((1, 2, 3, 4, 0, 6)))),
                 ("zero-others", arr(limits((0, 0, 0, 0, 1, 0)))), ("u64max", arr([b"\xcf" + b"\xff" * 8] * 6)),
                 ("u8-forms", arr([b"\xcc\x01", b"\xcd\x00\x02", b"\xce\x00\x00\x00\x03", b"\xcf" + bytes(7) + b"\x04", u(5), u(6)])),
                 ("i8", arr([i8(5)] + limits()[1:])), ("neg", arr([i8(-5)] + limits()[1:])),
                 ("daily-neg", arr(limits()[:4] + [i8(-1)] + limits()[5:])),
                 ("daily-i8", arr(limits()[:4] + [i8(9)] + limits()[5:])),
                 ("users-neg", arr(limits()[:5] + [i8(-1)]))]
    for k in range(8):
        lim_forms.append(("len%d" % k, arr((limits() + [u(9)])[:k])))
    for j, n in enumerate(LIMIT_FIELDS):
        lim_forms.append(("map-missing-" + n, named([m for i, m in enumerate(LIMIT_FIELDS) if i != j],
                                                    [v for i, v in enumerate(limits()) if i != j])))
        lim_forms.append(("map-duplicate-" + n, mp([(s(m), v) for m, v in zip(LIMIT_FIELDS, limits())] + [(s(n), u(1))])))
        for tag, value in [("nil", NIL), ("str", s("1")), ("f1.0", f64(1.0)), ("true", TRUE), ("arr0", arr([]))]:
            lim_forms.append(("type-%s-%s" % (n, tag), arr([value if i == j else v for i, v in enumerate(limits())])))
    lim_forms.append(("map-unknown", mp([(s("x"), u(1))] + [(s(n), v) for n, v in zip(LIMIT_FIELDS, limits())])))
    for tag, value in lim_forms:
        changed = list(full)
        changed[0] = value
        add("limits-" + tag, env("Hip3", arr(changed)))
    # state.
    st_forms = [("map", named(STATE_FIELDS, state())), ("na-false", arr(state(ds="Na", m=FALSE))),
                ("validator", arr(state(ds="ValidatorDisabled"))), ("m-label", arr(state(ds="m"))),
                ("M-label", arr(state(ds="M"))), ("unknown-label", arr(state(ds="Disabled"))),
                ("label-int0", arr(state()[:3] + [u(0), TRUE])), ("label-int3", arr(state()[:3] + [u(3), TRUE])),
                ("label-int4", arr(state()[:3] + [u(4), TRUE])), ("label-map", arr(state()[:3] + [mp([(s("Na"), NIL)]), TRUE])),
                ("label-nil", arr(state()[:3] + [NIL, TRUE])), ("m-int1", arr(state()[:4] + [u(1)])),
                ("m-nil", arr(state()[:4] + [NIL])), ("n-neg", arr(state()[:2] + [i8(-1)] + state()[3:])),
                ("n-u64max", arr(state()[:2] + [b"\xcf" + b"\xff" * 8] + state()[3:]))]
    for k in range(7):
        st_forms.append(("len%d" % k, arr((state() + [u(9)])[:k])))
    for j, n in enumerate(STATE_FIELDS):
        st_forms.append(("map-missing-" + n, named([m for i, m in enumerate(STATE_FIELDS) if i != j],
                                                   [v for i, v in enumerate(state()) if i != j])))
        st_forms.append(("map-duplicate-" + n, mp([(s(m), v) for m, v in zip(STATE_FIELDS, state())] + [(s(n), state()[j])])))
    st_forms.append(("map-only-last_settlement_time", named(STATE_FIELDS[:1], state()[:1])))
    for tag, text in [("date-only", "2021-03-04"), ("space", "2021-03-04 05:06:07"), ("zone", "2021-03-04T05:06:07Z"),
                      ("frac9", "2021-03-04T05:06:07.123456789"), ("frac1", "2021-03-04T05:06:07.1"),
                      ("frac10", "2021-03-04T05:06:07.1234567891"), ("leap", "2021-03-04T05:06:60"),
                      ("feb30", "2021-02-30T00:00:00"), ("hour24", "2021-03-04T24:00:00"), ("empty", ""),
                      ("garbage", "yesterday"), ("year5", "20210-03-04T05:06:07"), ("plus-year", "+2021-03-04T05:06:07"),
                      ("neg-year", "-0001-03-04T05:06:07"), ("no-seconds", "2021-03-04T05:06"),
                      ("one-digit", "2021-3-4T5:6:7"), ("trailing", "2021-03-04T05:06:07x"), ("epoch", "1970-01-01T00:00:00"),
                      ("max", "262143-12-31T23:59:59")]:
        st_forms.append(("time-" + tag, arr(state(lst=text))))
        st_forms.append(("deploy-time-" + tag, arr(state(dt=text))))
    for tag, value in [("int", u(5)), ("nil", NIL), ("bin", b"\xc4\x13" + T1.encode())]:
        st_forms.append(("time-type-" + tag, arr([value] + state()[1:])))
    for tag, value in st_forms:
        changed = list(full)
        changed[2] = value
        add("state-" + tag, env("Hip3", arr(changed)))
    # Optional records.
    bs_forms = [("empty", arr([arr([])])), ("map", mp([(s("user_to_deposit"), arr([arr([addr(1), u(2)])]))])),
                ("map-empty", mp([])), ("array0", arr([])), ("dup-user", arr([arr([arr([addr(1), u(2)]), arr([addr(1), u(3)])])])),
                ("order", arr([arr([arr([addr(3), u(1)]), arr([addr(1), u(2)]), arr([addr(2), u(3)])])])),
                ("inner-map", arr([mp([(s(addr_text), u(4)) for addr_text in ["0x" + "05" * 20]])])),
                ("short-pair", arr([arr([arr([addr(1)])])])), ("long-pair", arr([arr([arr([addr(1), u(2), u(3)])])])),
                ("neg-deposit", arr([arr([arr([addr(1), i8(-1)])])])), ("bad-user", arr([arr([arr([s("0x12"), u(1)])])])),
                ("nil-inner", arr([NIL])), ("array2", arr([arr([]), arr([])]))]
    for tag, value in bs_forms:
        changed = list(full)
        changed[3] = value
        add("backstop-" + tag, env("Hip3", arr(changed)))
    ss_forms = [("nil", NIL), ("empty-array", arr([])), ("empty-map", mp([])), ("map", mp([(s("as"), arr([arr([addr(5), NIL])])),
                                                                                           (s("mes"), arr([arr([u(1), u(2)])]))])),
                ("map-only-mes", mp([(s("mes"), mp([(u(9), u(8)), (u(3), u(4))]))])),
                ("approved-map", arr([arr([arr([addr(5), mp([(s("r"), TRUE)])]), arr([addr(4), mp([(s("b"), TRUE)])]),
                                           arr([addr(6), mp([])])])])),
                ("approved-short", arr([arr([arr([addr(5), arr([TRUE])])])])),
                ("dup-user", arr([arr([arr([addr(5), NIL]), arr([addr(5), NIL])])])),
                ("dup-mes", arr([arr([]), arr([arr([u(1), u(2)]), arr([u(1), u(3)])])])),
                ("mes-sorted", arr([arr([]), arr([arr([u(9), u(2)]), arr([u(1), u(3)])])])),
                ("array3", arr([arr([]), arr([]), u(1)]))]
    for tag, value in ss_forms:
        changed = list(full)
        changed[4] = value
        add("ss-" + tag, env("Hip3", arr(changed)))
    df_forms = [("empty", arr([])), ("map", mp([(u(1), arr([arr([f64(0.5), s("disabled")]), NIL]))])),
                ("dup-key", arr([arr([u(1), arr([arr([f64(0.5), s("enabled")]), NIL])])] * 2)),
                ("order", arr([arr([u(k), arr([arr([f64(k / 4), s("enabled")]), NIL])]) for k in (9, 2, 5)])),
                ("named", arr([arr([u(1), mp([(s("df"), mp([(s("fs"), f64(2.0)), (s("gm"), s("disabled"))])), (s("lct"), s(T2))])])])),
                ("named-no-lct", arr([arr([u(1), mp([(s("df"), mp([(s("fs"), f64(2.0)), (s("gm"), s("disabled"))]))])])])),
                ("gm-unknown", arr([arr([u(1), arr([arr([f64(1.0), s("paused")]), NIL])])])),
                ("gm-Enabled", arr([arr([u(1), arr([arr([f64(1.0), s("Enabled")]), NIL])])])),
                ("gm-int", arr([arr([u(1), arr([arr([f64(1.0), u(1)]), NIL])])])),
                ("fs-nan", arr([arr([u(1), arr([arr([b"\xcb\x7f\xf8" + bytes(6), s("enabled")]), NIL])])])),
                ("fs-str", arr([arr([u(1), arr([arr([s("1.0"), s("enabled")]), NIL])])])),
                ("fs-nil", arr([arr([u(1), arr([arr([NIL, s("enabled")]), NIL])])])),
                ("lct-bad", arr([arr([u(1), arr([arr([f64(1.0), s("enabled")]), s("now")])])])),
                ("record-short", arr([arr([u(1), arr([arr([f64(1.0), s("enabled")])])])])),
                ("fee-short", arr([arr([u(1), arr([arr([f64(1.0)]), NIL])])])),
                ("key-neg", arr([arr([i8(-1), arr([arr([f64(1.0), s("enabled")]), NIL])])])),
                ("nil", NIL)]
    for tag, value in df_forms:
        changed = list(full)
        changed[5] = value
        add("df-" + tag, env("Hip3", arr(changed)))
    # Main variant.
    mv = main_vals()
    for k in range(6):
        add("main-array-len%d" % k, env("Main", arr((mv + [u(9)])[:k])))
    for j, n in enumerate(MAIN_FIELDS):
        add("main-map-missing-" + n, env("Main", named([m for i, m in enumerate(MAIN_FIELDS) if i != j],
                                                         [v for i, v in enumerate(mv) if i != j])))
        add("main-map-duplicate-" + n, env("Main", mp([(s(m), v) for m, v in zip(MAIN_FIELDS, mv)] + [(s(n), mv[j])])))
    main_forms = [("guard-map", named(["last_bucket", "bucket_millis"], [u(1), u(2)])), ("guard-short", arr([u(1)])),
                  ("set-dup", arr([u(1), u(1)])), ("set-unsorted", arr([u(9), u(1), u(5)])), ("recent-dup", arr([arr([u(1), u(2)]), arr([u(1), u(3)])])),
                  ("recent-neg-key", arr([arr([i8(-1), u(2)])]))]
    for tag, value in main_forms:
        changed = list(mv)
        changed[{"g": 2, "s": 3, "r": 0}[tag[0]]] = value
        add("main-" + tag, env("Main", arr(changed)))
    add("main-empty", env("Main", arr([arr([]), arr([]), arr([u(0), u(0)]), arr([])])))
    # Writer output: records laid out as the #115 writer 0x2bc2700 lays them out
    # (dex-registry-main-hip3-state-codec-115): `Hip3` omits backstop, `ss`
    # and `df` when empty or None and counts only the fields it writes; array
    # mode has no keys. Inner records follow the dex-registry encoders.
    for mode in ("array", "map"):
        for combo in range(8):
            add("writer-%s-hip3-%d%d%d" % (mode, combo >> 2, combo >> 1 & 1, combo & 1),
                w_hip3(mode, BS_W if combo & 4 else None, SS_W if combo & 2 else None, DF_W if combo & 1 else None))
        for r in (0, 1):
            for b in (0, 1):
                add("writer-%s-ss-flags-%d%d" % (mode, r, b), w_hip3(mode, None, ([(0x51, (r, b))], []), None))
                add("writer-%s-bs-ss-flags-%d%d" % (mode, r, b), w_hip3(mode, BS_W, ([(0x51, (r, b))], []), None))
        add("writer-%s-ss-as-nil" % mode, w_hip3(mode, None, ([(0x51, None)], []), None))
        add("writer-%s-ss-mes-only" % mode, w_hip3(mode, None, ([], [(3, 4)]), None))
        add("writer-%s-bs-ss-mes-only" % mode, w_hip3(mode, BS_W, ([], [(3, 4)]), None))
        add("writer-%s-ss-empty" % mode, w_hip3(mode, None, ([], []), None))
        add("writer-%s-ss-df" % mode, w_hip3(mode, None, ([], [(3, 4)]), DF_W))
        for tag, text in (("leap", "2024-06-30T23:59:60"), ("year10000", "+10000-01-01T00:00:00"),
                          ("micro", "2024-01-01T00:00:00.000001"), ("milli", "2024-01-01T00:00:00.250")):
            add("writer-%s-time-%s" % (mode, tag), w_hip3(mode, None, None, None, lst=text))
        add("writer-%s-main" % mode, w_main(mode))
    # Truncations.
    for name, data in [("hip3", env("Hip3", arr(full))), ("hip3-map", env("Hip3", named(HIP3_FIELDS, full))),
                       ("main", env("Main", arr(mv)))]:
        for cut in range(len(data)):
            add("truncated-%s-%d" % (name, cut), data[:cut])
    names = [n for n, _ in rows]
    if len(names) != len(set(names)):
        raise SystemExit("duplicate vector names")
    return rows


def oracle_rows(reader):
    return [(name, data.hex(), *map(str, reader.run(data))) for name, data in vectors()]


def load_oracle():
    return [tuple(line.split("\t")) for line in ORACLE.read_text().splitlines()[1:]]


def check_extents():
    for lo, hi in (READER, HIP3):
        if IMG.exact_fde(lo) != (lo, hi):
            raise SystemExit("FDE extent of %#x" % lo)
    for site, target in CALLS.items():
        off = IMG.offset(site)
        rel, = struct.unpack_from("<i", IMG.blob, off + 1)
        if IMG.blob[off] != 0xE8 or site + 5 + rel != target or not READER[0] <= site < READER[1]:
            raise SystemExit("call %#x -> %#x" % (site, target))
    for va, raw in FS_SITES:
        off = IMG.offset(va)
        if IMG.blob[off:off + len(raw) // 2].hex() != raw:
            raise SystemExit("%%fs site %#x" % va)


# Single-byte code patches, each expected to change at least one non-truncation
# row: (description, VA, original instruction bytes, offset, new byte).
MUTATIONS = [
    ("envelope map length test: cmpl $0x1,%eax -> $0x2", 0x17B92D0, "83f801", 2, 0x02),
    ("Hip3 third-element test: cmpl $0x3,%r12d -> $0x2", 0x1C329E4, "4183fc03", 3, 0x02),
    ("Hip3 fourth-element test: cmpl $0x4,%r12d -> $0x5", 0x1C336F5, "4183fc04", 3, 0x05),
    ("missing-field `state` length: movq $0x5,0x28(%rsp) -> $0x4", 0x1C32E0E, "48c744242805000000", 5, 0x04),
    ("duplicate-field backstop length: movq $0x1e,0x28(%rsp) -> $0x1d", 0x1C33C59, "48c74424281e000000", 5, 0x1D),
]


def self_test(oracle):
    base_rows = {r[0]: r for r in oracle}
    sample = [r for r in vectors() if not r[0].startswith("truncated")]
    failures = 0
    for desc, va, original, at, byte in MUTATIONS:
        raw = bytes.fromhex(original)
        inside = READER[0] <= va < READER[1] or HIP3[0] <= va < HIP3[1]
        if IMG.blob[IMG.offset(va):IMG.offset(va) + len(raw)] != raw or not inside:
            raise SystemExit("original bytes differ for %r" % desc)
        reader = Reader(patches={va + at: byte})
        changed = 0
        for name, data in sample:
            try:
                row = (name, data.hex(), *map(str, reader.run(data)))
            except (X.Halt, X.EvidenceError, X.Panicked, KeyError):
                row = None
            changed += row != base_rows[name]
        print("mutation %-66s changed %3d of %d rows" % (desc, changed, len(sample)))
        failures += changed == 0
    return failures


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    check_extents()
    print("target %s reader FDE [%#x, %#x), Hip3 visitor FDE [%#x, %#x)" % (X.SHA256, *READER, *HIP3))
    if args.write:
        rows = oracle_rows(Reader())
        ORACLE.write_text("name\tinput\tconsumed\tresult\n" + "".join("\t".join(r) + "\n" for r in rows))
        print("wrote %d rows" % len(rows))
    if args.check:
        rows = oracle_rows(Reader())
        expected = load_oracle()
        bad = [(a, b) for a, b in zip(rows, expected) if a != b]
        if bad or len(rows) != len(expected):
            for a, b in bad[:10]:
                print("MISMATCH", a, b)
            raise SystemExit("%d of %d rows differ" % (len(bad), len(expected)))
        oks = sum(not r[3].startswith("err") for r in rows)
        print("check ok: %d vectors (%d ok, %d err) agree with oracle.tsv" % (len(rows), oks, len(rows) - oks))
    if args.self_test:
        failures = self_test(load_oracle())
        if failures:
            raise SystemExit("%d mutation controls changed nothing" % failures)
        print("self-test ok")


if __name__ == "__main__":
    main()
