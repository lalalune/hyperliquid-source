#!/usr/bin/env python3
"""Replay #115 RateBuckets::charge (0x59db3a0) and re-derive its key path.

Part A (static): each of the three charge callers and each of the five
Stream::new callers passes an IPv4 address that it took from a tested socket
tag. A V6 socket address is an error ("ip not v4") at all five stream sites.

Part B (executed): 0x59db3a0 runs under tools/x86_115.py with its real hash,
entry, map-insert and set-insert callees on scripted charges. Every row records
the result and the four tables. src/net-utils/tests/rate_charge_115.rs replays
vectors.tsv through RateBuckets. Byte mutations of 0x59db3a0 must change a row.

Usage: python3 -B verify.py [--write]
"""
import datetime
import hashlib
import ipaddress
import json
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as X  # noqa: E402
from capstone import CS_ARCH_X86, CS_MODE_64, Cs  # noqa: E402

CS = Cs(CS_ARCH_X86, CS_MODE_64)
CS.detail = True
CHARGE, CHARGE_END = 0x59DB3A0, 0x59DB6F4
STREAM_SLOT, STREAM_NEW = 0x64E7540, 0x4784D00
TRAFFIC_GET, LZ4_GET = 0x4781450, 0x4785A10


def insns(image, start):
    start, end = image.exact_fde(start)
    off = image.offset(start)
    out = list(CS.disasm(image.blob[off:off + end - start], start))
    if not out or out[-1].address + out[-1].size != end:
        raise X.EvidenceError("decode of %#x..%#x did not end on the boundary" % (start, end))
    return out


def text(row):
    return ("%s %s" % (row.mnemonic, row.op_str)).strip()


def expect(rows, start, wanted):
    got = [text(r) for r in rows if r.address >= start][:len(wanted)]
    if got != wanted:
        raise X.EvidenceError("sequence at %#x differs:\n%s" % (start, "\n".join(got)))


def direct_callers(image, target):
    base, code = image.text_bytes()
    hits, at = [], code.find(b"\xe8")
    while 0 <= at <= len(code) - 5:
        if base + at + 5 + struct.unpack_from("<i", code, at + 1)[0] == target:
            hits.append(base + at)
        at = code.find(b"\xe8", at + 1)
    return hits


def slot_callers(image, slot):
    base, code = image.text_bytes()
    hits, at = [], code.find(b"\xff\x15")
    while 0 <= at <= len(code) - 6:
        if base + at + 6 + struct.unpack_from("<i", code, at + 2)[0] == slot:
            hits.append(base + at)
        at = code.find(b"\xff\x15", at + 1)
    return hits


def rip_target(row):
    for op in row.operands:
        if op.type == 3:
            return row.address + row.size + op.mem.disp
    raise X.EvidenceError("no memory operand at %#x" % row.address)


# call: (function, V4 test, V6 literal lea, V4 block, instructions to the call)
STREAM_SITES = {
    0x2AFB7C7: (0x2AFAE20, 0x2AFB594, ["test r15b, 1", "je 0x2afb779"], 0x2AFB779,
                ["mov rbp, r15", "shr rbp, 0x10"], "mov edx, ebp"),
    0x2B7877D: (0x2B782E0, 0x2B78706, ["cmp byte ptr [rbx + 0x20], 0", "je 0x2b7874b"], 0x2B7874B,
                ["mov edx, dword ptr [rbx + 0x22]"], None),
    0x2CC0CBB: (0x2CC02D0, 0x2CC0A9A, ["test r15b, 1", "je 0x2cc0c6d"], 0x2CC0C6D,
                ["mov rbp, r15", "shr rbp, 0x10"], "mov edx, ebp"),
    0x5A60328: (0x5A5E290, 0x5A5FB16, ["test r14b, 1", "je 0x5a602c7"], 0x5A602C7,
                ["mov r13, r14", "shr r13, 0x10"], "mov edx, r13d"),
    0x5AB41C4: (0x5AB3B90, 0x5AB414D, ["cmp byte ptr [rbx + 0x20], 0", "je 0x5ab4192"], 0x5AB4192,
                ["mov edx, dword ptr [rbx + 0x22]"], None),
}


def static_evidence(image):
    out = {}
    if image.relative().get(STREAM_SLOT) != STREAM_NEW:
        raise X.EvidenceError("stream constructor slot moved")

    # RateBuckets::charge callers: tag byte 0 and the four IPv4 octets.
    callers = direct_callers(image, CHARGE)
    if callers != [0x5A5DE3C, 0x5A60018, 0x5A62FCF] or CHARGE in image.relative().values():
        raise X.EvidenceError("charge callers %s" % [hex(c) for c in callers])
    rows = insns(image, 0x5A5DBC0)
    expect(rows, 0x5A5DBFE, ["mov r15, qword ptr [rcx + 0x10]", "mov r13, rsi", "lea rdi, [rsi + 8]",
                             "mov esi, edx", "mov r12d, edx", "call 0x4fac7e0", "mov ecx, r12d"])
    expect(rows, 0x5A5DD01, ["mov dword ptr [rsp + 0x61], ecx", "mov byte ptr [rsp + 0x60], 0"])
    expect(rows, 0x5A5DE2C, ["lea rsi, [rsp + 0x60]", "mov ecx, 0x2710", "mov rdi, r12", "mov rdx, r15",
                             "call 0x59db3a0"])
    rows = insns(image, 0x5A628D0)
    expect(rows, 0x5A628E6, ["mov dword ptr [rsp + 0x14], esi"])
    expect(rows, 0x5A62E94, ["mov eax, dword ptr [rsp + 0x14]", "mov dword ptr [rsp + 0x19], eax",
                             "mov byte ptr [rsp + 0x18], 0"])
    expect(rows, 0x5A62FBD, ["lea rsi, [rsp + 0x18]", "mov edx, 1", "mov ecx, 1", "mov rdi, r14",
                             "call 0x59db3a0"])
    rows = insns(image, 0x5A5E290)
    expect(rows, 0x5A5FDF0, ["test byte ptr [rsp + 0x40], 1", "je 0x5a5feb4"])
    expect(rows, 0x5A5FEB4, ["mov ebp, dword ptr [rsp + 0x42]", "mov dword ptr [rsp + 0x90], ebp",
                             "mov byte ptr [rsp + 0x8f], 0"])
    expect(rows, 0x5A60003, ["lea rsi, [rsp + 0x8f]", "mov edx, 1", "mov ecx, 0x3e8", "mov rdi, r12",
                             "call 0x59db3a0"])
    out["charge_callers"] = {
        "0x5a5de3c": "tag 0 at rsp+0x60, octets from the u32 argument edx (0x5a5dd01); limit 0x2710",
        "0x5a60018": "tag 0 at rsp+0x8f, octets from a V4 socket address (0x5a5feb4); limit 0x3e8",
        "0x5a62fcf": "tag 0 at rsp+0x18, octets from the u32 argument esi (0x5a62e94); limit 1",
    }

    # The only RateBuckets<IpAddr> constructor stores no alert configuration.
    rows = insns(image, 0x4784130)
    expect(rows, 0x4784553, ["mov qword ptr [r14], 0"])
    if image.relative().get(0x64E7360) != 0x4784130 or direct_callers(image, 0x4784130):
        raise X.EvidenceError("constructor references")
    out["constructor"] = "0x4784130 stores alert tag 0 at 0x4784553 and exempt callback 0x4783530 (xor eax,eax; ret)"

    # Stream::new: the u32 address goes to both direction pairs of both registries.
    rows = insns(image, STREAM_NEW)
    calls = [r.op_str for r in rows if r.mnemonic == "call"][:4]
    if calls != ["%#x" % TRAFFIC_GET] * 2 + ["%#x" % LZ4_GET] * 2:
        raise X.EvidenceError("registry calls %s" % calls)
    expect(rows, 0x4784D0A, ["mov ebp, ecx", "mov r15d, edx"])
    if direct_callers(image, TRAFFIC_GET) != [0x4784D1C, 0x4784D30]:
        raise X.EvidenceError("traffic registry has another caller")
    if slot_callers(image, STREAM_SLOT) != sorted(STREAM_SITES) or direct_callers(image, STREAM_NEW):
        raise X.EvidenceError("stream constructor callers %s" % [hex(c) for c in slot_callers(image, STREAM_SLOT)])
    sites = {}
    for call, (function, test, tag, block, take, last) in STREAM_SITES.items():
        rows = insns(image, function)
        expect(rows, test, tag)
        expect(rows, block, take)
        index = {r.address: i for i, r in enumerate(rows)}
        lea = rows[index[test] + 2]
        length = rows[index[test] + 3]
        literal = rip_target(lea)
        off = image.offset(literal)
        if lea.mnemonic != "lea" or text(length) != "mov esi, 9" or bytes(image.blob[off:off + 9]) != b"ip not v4":
            raise X.EvidenceError("V6 arm at %#x" % lea.address)
        if last and text(rows[index[call] - 1]) != last:
            raise X.EvidenceError("argument before %#x" % call)
        # The V4 block is entered only by the tag test.
        into = [r.address for r in rows if (r.group(1) or r.group(7)) and r.operands
                and r.operands[0].type == 2 and block <= r.operands[0].imm < call]
        if into != [rows[index[test] + 1].address] or rows[index[block] - 1].mnemonic != "jmp":
            raise X.EvidenceError("V4 block %#x entered from %s" % (block, [hex(a) for a in into]))
        sites["%#x" % call] = "%#x V4 test; V6 arm %#x loads %#x 'ip not v4'" % (test, lea.address, literal)
    out["stream_new_callers"] = sites
    return out


# ---------------------------------------------------------------- part B
REAL = (0x4E527A0, 0x4ECEAD0, 0x4EF76E0, 0x4EF7FB0, 0x4EF8BB0)
START_TIME_SLOT, START_TIME = 0x64DFFE8, 0x14C2C50
DATE_SLOT, DATE = 0x64DFFF0, 0x1628F50
LOG_SLOT, LOG = 0x64E0B18, 0x150B310
WRITER = 0x4E3ECC0
NEVER_EXEMPT = 0x4783530
EXEMPT_HOOK = 0x1000
OWNER = X.HEAP_BASE + 0x1000
KEY = X.HEAP_BASE + 0x800
USAGE, WINDOW, EXEMPT, OVER, REJECTED, ALERTS = 0x128, 0x158, 0x168, 0x170, 0x1A0, 0x1D0
TABLES = {USAGE: (40, 0x10000), OVER: (32, 0x20000), REJECTED: (17, 0x30000), ALERTS: (32, 0x40000)}
SLOTS = 16
WIDTH = 60_000
BUCKET = 1_700_000_040_000 // WIDTH
U64 = (1 << 64) - 1
F = struct.Struct("<d")


def bits(value):
    return struct.unpack("<Q", F.pack(value))[0]


def key_bytes(ip):
    """IpAddr: tag 0 + 4 octets (the rest is padding, kept as 0xa5) or tag 1 + 16 octets."""
    address = ipaddress.ip_address(ip)
    packed = address.packed
    return (b"\0" + packed + b"\xa5" * 12) if address.version == 4 else b"\1" + packed


def key_text(raw):
    if raw[0] == 0:
        return str(ipaddress.IPv4Address(raw[1:5]))
    return ":".join("%x" % group for group in struct.unpack(">8H", raw[1:17]))


V4, MAPPED = "203.0.113.7", "::ffff:203.0.113.7"
SPELLINGS = [
    V4, MAPPED, "64:ff9b::203.0.113.7", "::ffff:0:203.0.113.7", "64:ff9b:1:cb00:71:700::",
    "2002:cb00:7107::", "2001:0:4136:e378:8000:63bf:34ff:8ef8", "2001:db8::5efe:cb00:7107",
    "fe80::cb00:7107", "::cb00:7107", "2001:db8::1",
]
NAN = 0x7FF8000000000000
MAX = U64
P53 = 1 << 53
# script: (name, alert threshold bits or None, multiplier or None, load error kept, observer, exempt keys, charges)
SCRIPTS = [
    ("spellings", None, None, 0, 1, [], [(ip, 10, 10) for ip in SPELLINGS] + [(ip, 1, 10) for ip in SPELLINGS]),
    ("mapped_first", None, None, 0, 1, [], [(MAPPED, 11, 10), (V4, 10, 10), (V4, 1, 10), (MAPPED, 1, 10)]),
    ("limit_edges", None, None, 0, 1, [], [(V4, 0, 0), (V4, 1, 0), (V4, 0, 1), (V4, 0, 0)]),
    ("rejected_once", None, None, 0, 1, [], [(V4, 11, 10), (V4, 1, 10), (V4, 0, 11), (V4, 0, 12)]),
    ("no_observer", None, None, 0, 0, [], [(V4, 11, 10), (V4, 1, 10)]),
    ("amount_saturates", None, None, 0, 1, [], [(V4, MAX - 1, MAX), (V4, 5, MAX), (V4, 1, MAX - 1), (V4, 0, 0)]),
    ("exempt", None, 2, 0, 1, [V4], [(V4, 100, 1), (MAPPED, 100, 1), (V4, MAX, 0)]),
    ("alert_strict", bits(2.0), None, 0, 1, [], [(V4, 20, 10), (V4, 1, 10), (V4, 1, 5), (V4, 0, 11), (MAPPED, 21, 10)]),
    ("alert_below_limit", bits(0.5), None, 0, 1, [], [(V4, 5, 10), (V4, 1, 10), (V4, 1, 100)]),
    ("alert_binary64", bits(1.0), None, 0, 1, [], [(V4, P53 + 1, P53), (V4, 1, P53)]),
    ("alert_nan", NAN, None, 0, 1, [], [(V4, 25, 10), (V4, MAX, 1)]),
    ("alert_negative", bits(-1.0), None, 0, 1, [], [(V4, 1, 10), (V4, 0, 0), (MAPPED, 0, 7)]),
    ("alert_zero", bits(0.0), None, 0, 1, [], [(V4, 0, 10), (V4, 1, 10)]),
    ("alert_infinite", bits(float("inf")), None, 0, 1, [], [(V4, MAX, 10), (MAPPED, 5, 0)]),
    ("alert_negative_infinite", bits(float("-inf")), None, 0, 1, [], [(V4, 1, 10), (MAPPED, 0, 0)]),
    ("multiplier", None, 2, 0, 1, [], [(V4, 20, 10), (V4, 1, 10), (V4, 0, 7), (V4, 0, 11)]),
    ("multiplier_zero", None, 0, 0, 1, [], [(V4, 0, 10), (V4, 1, 10)]),
    ("multiplier_overflow", None, 1 << 33, 0, 1, [], [(V4, MAX, 1 << 31), (MAPPED, MAX, (1 << 31) - 1)]),
    ("load_error_kept", None, 2, 1, 1, [], [(V4, 20, 10), (V4, 1, 10)]),
    ("all", bits(1.5), 3, 0, 1, ["10.0.0.1"], [(V4, 16, 10), ("10.0.0.1", 99, 1), (V4, 15, 10), (MAPPED, 31, 10)]),
]
COLUMNS = ("script step alert_bits multiplier load_error observer exempt ip amount limit | excess total requests "
           "alert_limit multiplier_limit reported logged entries").replace("| ", "").split()


# psubq register forms in the two insert callees, which tools/x86_115.py does not decode.
PSUBQ = {0x4EF81C2: (b"\x66\x0f\xfb\xc1", 0, 1), 0x4EF8D9F: (b"\x66\x0f\xfb\xc8", 1, 0)}


class Machine(X.Machine):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        for va, (code, left, right) in PSUBQ.items():
            if bytes(self.read_code(va, 4)) != code:
                raise X.EvidenceError("psubq at %#x" % va)
            self.cache[va] = X.Insn(va, 4, "psubq", ("x", left), ("x", right), 16)

    def step(self, row):
        if row.op != "psubq":
            return super().step(row)
        left, right = self.xmm[row.a[1]], self.xmm[row.b[1]]
        low = (left - right) & U64
        high = ((left >> 64) - (right >> 64)) & U64
        self.xmm[row.a[1]] = low | high << 64
        return row.next


class Run:
    def __init__(self, image, script, patches=None):
        self.name, alert, factor, error, observer, exempt, self.charges = script
        self.image = image
        self.exempt = {key_bytes(ip) for ip in exempt}
        self.m = m = Machine(image, patches)
        rel = image.relative()
        for slot, target in ((START_TIME_SLOT, START_TIME), (DATE_SLOT, DATE), (LOG_SLOT, LOG)):
            if rel.get(slot) != target:
                raise X.EvidenceError("slot %#x -> %#x" % (slot, rel.get(slot, 0)))
            m.memory.statics[slot] = target
        m.real = frozenset(REAL + (START_TIME, DATE, NEVER_EXEMPT))
        m.calls[WRITER] = self.write
        m.slots[LOG] = self.log
        m.slots[EXEMPT_HOOK] = self.is_exempt
        mem = m.memory
        mem.put_bytes(OWNER, bytes(0x200))
        if alert is not None:
            mem.put_bytes(OWNER, struct.pack("<QQ", 1, alert))
        # Source: the word at +0x28 is the i64::MIN niche when absent; factor +0x40, kept error +0x60.
        mem.put_bytes(OWNER + 0x28, struct.pack("<Q", 0 if factor is not None else 1 << 63))
        mem.put_bytes(OWNER + 0x40, struct.pack("<Q", factor or 0))
        mem.put_bytes(OWNER + 0x60, struct.pack("<Q", 0x7000 if error else 0))
        mem.put_bytes(OWNER + 0x78, struct.pack("<Q", 0 if observer else 1 << 63))
        mem.put_bytes(OWNER + WINDOW, struct.pack("<QQQ", WIDTH, BUCKET, EXEMPT_HOOK if exempt else NEVER_EXEMPT))
        for at, (stride, off) in TABLES.items():
            ctrl = X.HEAP_BASE + off + 0x400
            mem.put_bytes(ctrl, b"\xff" * (SLOTS + 16))
            mem.put_bytes(OWNER + at, struct.pack("<QQQQQQ", ctrl, SLOTS - 1, 14, 0, 0x0706050403020100, 0x0F0E0D0C0B0A0908))
        self.events, self.logs = [], 0

    def is_exempt(self, m):
        m.regs[X.RAX] = POISON_HIGH | (self.key_at(m.regs[X.RDI]) in self.exempt)

    def key_at(self, address):
        raw = self.m.memory.bytes_at(address, 17)
        return raw if raw[0] else raw[:5] + b"\xa5" * 12

    def write(self, m):
        if m.regs[X.RSI] != OWNER + 0x78:
            raise X.EvidenceError("writer owner")
        record = m.memory.bytes_at(m.regs[X.RDX], 29)
        date, secs, frac = struct.unpack_from("<iII", record)
        # chrono 0.4.38 NaiveDate: year << 13 | ordinal << 4 | flags.
        day = datetime.date(date >> 13, 1, 1).toordinal() + (date >> 4 & 0x1FF) - 1 - datetime.date(1970, 1, 1).toordinal()
        self.events.append("%d@%s" % ((day * 86400 + secs) * 1000 + frac // 1_000_000, key_text(record[12:])))

    def log(self, m):
        self.logs += 1

    def table(self, at):
        stride, _ = TABLES[at]
        ctrl, mask, growth, items = struct.unpack("<QQQQ", self.m.memory.bytes_at(OWNER + at, 32))
        tags = self.m.memory.bytes_at(ctrl, SLOTS)
        out = {}
        for i, tag in enumerate(tags):
            if tag < 0x80:
                slot = self.m.memory.bytes_at(ctrl - stride * (i + 1), stride)
                out[key_text(slot)] = struct.unpack_from("<QQ", slot, 24) if at == USAGE else \
                    struct.unpack_from("<Q", slot, 24)[0] if stride == 32 else True
        if len(out) != items or growth != 14 - items or mask != SLOTS - 1:
            raise X.EvidenceError("table %#x bookkeeping" % at)
        return out

    def rows(self):
        out = []
        for step, (ip, amount, limit) in enumerate(self.charges):
            self.m.memory.put_bytes(KEY, key_bytes(ip))
            self.events, self.logs = [], 0
            result = self.m.run(CHARGE, {X.RDI: OWNER, X.RSI: KEY, X.RDX: amount, X.RCX: limit}) & 0xFF
            if self.m.memory.bytes_at(KEY, 17) != key_bytes(ip) or result > 1 or len(self.events) > 1:
                raise X.EvidenceError("key written or result %d" % result)
            usage, alerts, over, rejected = (self.table(t) for t in (USAGE, ALERTS, OVER, REJECTED))
            ip = key_text(key_bytes(ip))
            total, requests = usage.get(ip, ("-", "-"))
            out.append((self.name, step) + self.config() + (
                ip, amount, limit, result, total, requests, alerts.get(ip, "-"), over.get(ip, "-"),
                self.events[0] if self.events else "-", self.logs,
                "%d/%d/%d/%d" % (len(usage), len(alerts), len(over), len(rejected))))
        return out

    def config(self):
        script = next(s for s in SCRIPTS if s[0] == self.name)
        _, alert, factor, error, observer, exempt, _ = script
        return ("-" if alert is None else "%016x" % alert, "-" if factor is None else factor, error, observer,
                ",".join(exempt) or "-")


POISON_HIGH = 0xA5A5A5A5A5A5A500


def emulate(image, patches=None):
    out, seen = [], set()
    for script in SCRIPTS:
        run = Run(image, script, patches)
        try:
            out.extend(run.rows())
        except (X.Halt, X.Panicked, X.EvidenceError) as exc:
            if not patches:
                raise
            out.append((script[0], "halt", type(exc).__name__))
        seen |= run.m.seen
    return out, seen


# (name, {address: byte}) single-instruction mutations of 0x59db3a0.
MUTATIONS = [
    ("exempt_jne_to_je", {0x59DB3DA: 0x84}),
    ("amount_saturation_cmovae_first", {0x59DB4D7: 0x42}),
    ("alert_tag_1_to_2", {0x59DB4E0: 0x02}),
    ("alert_jbe_to_jb", {0x59DB52F: 0x72}),
    ("alert_jbe_to_ja", {0x59DB52F: 0x77}),
    ("alert_threshold_offset", {0x59DB52A: 0x10}),
    ("multiplier_jbe_to_jb", {0x59DB604: 0x72}),
    ("multiplier_overflow_jo_to_jno", {0x59DB5FF: 0x71}),
    ("limit_jbe_to_jb", {0x59DB62D: 0x72}),
    ("report_jne_to_je", {0x59DB655: 0x74}),
    ("usage_key_tag_not_copied", {0x59DB3EE: 0x90, 0x59DB3EF: 0x90, 0x59DB3F0: 0x90, 0x59DB3F1: 0x90}),
]


def main():
    write = "--write" in sys.argv[1:]
    image = X.load_image()
    if image.exact_fde(CHARGE) != (CHARGE, CHARGE_END):
        raise X.EvidenceError("charge FDE")
    never = bytes(image.blob[image.offset(NEVER_EXEMPT):image.offset(NEVER_EXEMPT) + 3])
    if never != b"\x31\xc0\xc3":
        raise X.EvidenceError("exempt callback %s" % never.hex())
    static = static_evidence(image)
    rows, seen = emulate(image)
    body = [r.address for r in insns(image, CHARGE)]
    missed = [a for a in body if a not in seen]
    controls = []
    for name, patch in MUTATIONS:
        got, _ = emulate(image, patch)
        changed = len(set(rows) - set(got))
        controls.append({"mutation": name, "patch": {"%#x" % k: "%#04x" % v for k, v in patch.items()},
                         "rows_changed": changed})
    tsv = "\t".join(COLUMNS) + "\n" + "".join("\t".join(map(str, r)) + "\n" for r in rows)
    doc = {
        "target": {"path": "artifacts/node/115/hl-node", "sha256": X.SHA256},
        "static_key_path": static,
        "charge": {"fde": "%#x..%#x" % (CHARGE, CHARGE_END), "executed_callees": ["%#x" % r for r in REAL],
                   "scripts": len(SCRIPTS), "rows": len(rows), "instructions": len(body),
                   "instructions_executed": len(body) - len(missed),
                   "not_executed": ["%#x" % a for a in missed], "controls": controls},
        "vectors_sha256": hashlib.sha256(tsv.encode()).hexdigest(),
    }
    blob = json.dumps(doc, indent=1, sort_keys=True) + "\n"
    if write:
        (HERE / "vectors.tsv").write_text(tsv)
        (HERE / "records.json").write_text(blob)
    elif (HERE / "vectors.tsv").read_text() != tsv or (HERE / "records.json").read_text() != blob:
        raise X.EvidenceError("retained vectors.tsv/records.json differ from the re-derivation")
    killed = sum(1 for c in controls if c["rows_changed"])
    print("static: 3 charge callers and 5 Stream::new callers key on IPv4 octets OK")
    print("charge rows=%d instructions=%d/%d controls_killed=%d/%d vectors_sha256=%s" % (
        len(rows), len(body) - len(missed), len(body), killed, len(controls), doc["vectors_sha256"]))
    if killed != len(controls):
        print([c["mutation"] for c in controls if not c["rows_changed"]])
        sys.exit(1)


if __name__ == "__main__":
    main()
