#!/usr/bin/env python3
"""RE-012 #11361: the userFees reply of node #115 (selector arm 21, constructor 0x2ef9110).

Interprets the reply selector 0x2f00c30 from the pinned ELF with tools/x86_115.py (read as data,
never run) for userFees payloads built in memory, the way RE-015-i3921-info-reply-bytes-115 runs
its 25 arms; the machine, allocator and payload helpers are imported from that packet. Every
function the arm reaches runs from #115 bytes: the constructor, the Serialize impls 0x2ed6f70,
0x2ed7210, 0x2ed6cd0, the row writers, serde_json, the f64 text helper and chrono's NaiveDate
Display 0x1628bc0. Only jemalloc malloc/realloc/sdallocx and libc memcpy/memmove/memset are served.

Each run must free every payload block with its exact size (the arm's own drop), so the vector
strides and positions below are tied to the node's drop code as well as to its writers.

    python3 verify.py --write      # regenerate replies.tsv
    python3 verify.py --check      # recompute, compare with replies.tsv, run mutation controls
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import x86_115 as X  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    're015_reply_bytes', ROOT / 'research/work-items/RE-015-i3921-info-reply-bytes-115/verify.py')
R = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(R)

OUT_TSV = HERE / 'replies.tsv'
ARM, CTOR = 21, 0x2EF9110
WRITERS = {  # address -> (expected first bytes check is done through the run; listed for the record)
    0x2ED6F70: 'UserFees', 0x2ED7210: 'feeSchedule', 0x2ED6CD0: 'tiers', 0x2ED6B50: 'vip row',
    0x2ED6A30: 'mm row', 0x2ED6910: 'staking discount tier', 0x2ED7620: 'daily volume row',
    0x2ED6DF0: 'trial', 0x2ED73C0: 'stakingLink',
}

# Payload layout. userFees is the dataful variant of the reply enum: a first word below 2 selects
# arm 21 (cmovae at 0x2f00c4b) and the arm copies 0x120 bytes from the reply start (0x2f011ac).
TRIAL_TAG, TRIAL = 0x00, 0x08          # u64 tag (0 None, 1 Some); 5 words: 4 f64 rates, u64 endTimestamp
NEXT_TRIAL = 0x30                      # Option<u64>: tag u64 (1 Some), value u64
DAILY = 0x40                           # Vec of 0x20-B rows: f64 userCross, userAdd, exchange; NaiveDate
VIP, MM, STAKE_TIERS = 0x58, 0x70, 0x88  # Vec rows 0x28 (5 f64), 0x10 (2 f64), 0x10 (2 f64)
SCHEDULE_RATES = 0xA0                  # f64 cross, add, spotCross, spotAdd, referralDiscount
USER_RATES = 0xC8                      # f64 userCross, userAdd, userSpotCross, userSpotAdd,
                                       # activeReferralDiscount, feeTrialEscrow
ACTIVE_STAKE = 0xF8                    # f64 bpsOfMaxSupply, discount
LINK_TAG, LINK_ADDR = 0x108, 0x109     # u8 tag (3 None; 0 requested, 1 tradingUser, 2 stakingUser)
PAYLOAD_SIZE = 0x120

# Reader 0x297b000 (called by the timed closure 0x2a41e60 of request 20): where each payload field
# comes from. Read, not interpreted; verify.py checks the bytes.
ANCHORS = [
    (0x2F00C4B, '480f43c8', 'selector: a first word below 2 keeps index 0x15 (cmovae)'),
    (0x2F011AC, 'ba20010000', 'arm 21 copies 0x120 bytes of payload'),
    (0x297B02F, '48b800000000' + '0e000000', 'dailyUserVlm range 0..=14 (start 0, end 14)'),
    (0x297B07B, 'e81015a0ff', 'dailyUserVlm collector 0x237c590 (rows by 0x2c81080, newest last)'),
    (0x297B08A, 'e821321f00', 'per-user record 0x2b6e2b0(exchange + 0x13f8, user)'),
    (0x297B0BD, 'ff158db9b603', 'user rates and trial through slot 0x64e6a50(exchange + 0x1348, user)'),
    (0x297B125, 'ff1575bcb603', 'feeSchedule through slot 0x64e6da0(exchange + 0x1348)'),
    (0x297B13F, '4d8ba6104c0000', 'stakingLink map at exchange + 0x4c10'),
    (0x297B20A, 'c644240f03', 'no link: tag 3 (None)'),
    (0x297B251, 'ff1551bbb603', 'activeReferralDiscount through slot 0x64e6da8(exchange + 0x1348, user)'),
    (0x297B30D, '4d8ba7a0000000', 'feeTrialEscrow: balance map at record + 0xa0'),
    (0x297B44D, '0fb64949', 'feeTrialEscrow: divided by the power of ten of the token decimals (+0x49)'),
    (0x297B492, 'be5a000000', 'nextTrialAvailableTimestamp: record + 0xc0 date plus 90 days'),
    (0x297B497, 'ff150356b603', 'NaiveDate add-days through slot 0x64e0aa0'),
    (0x297B540, '498bb680130000', 'activeStakingDiscount: stake tiers at exchange + 0x1380, last row at or below'),
    (0x297B5AE, '0f114340', 'store dailyUserVlm at +0x40'),
    (0x297B5D2, '0f114358', 'store feeSchedule from +0x58'),
    (0x297B61A, '0f1183c8000000', 'store user rates from +0xc8'),
    (0x297B639, 'f20f1183e8000000', 'store activeReferralDiscount at +0xe8'),
    (0x297B641, '48892b', 'store trial tag at +0'),
    (0x297B65C, '4c896b28', 'store trial endTimestamp (ms) at +0x28'),
    (0x297B665, 'f20f1183f0000000', 'store feeTrialEscrow at +0xf0'),
    (0x297B66D, '48894330', 'store nextTrialAvailableTimestamp tag at +0x30'),
    (0x297B671, '48894b38', 'store nextTrialAvailableTimestamp value at +0x38'),
    (0x297B67A, '888308010000', 'store stakingLink tag at +0x108'),
    (0x297B69C, 'f20f1183f8000000', 'store activeStakingDiscount.bpsOfMaxSupply at +0xf8'),
    (0x297B6AA, 'f20f118300010000', 'store activeStakingDiscount.discount at +0x100'),
    (0x2C810A6, 'f7deff15f2f98503', 'daily row: date = today - i days (negl; add-days slot 0x64e0aa0)'),
]
SLOTS = (0x64E6A50, 0x64E6DA0, 0x64E6DA8, 0x64E0AA0, 0x64E1158)


def naive_date(day: int) -> int:
    """chrono NaiveDate for a day number since 1970-01-01: year << 13 | ordinal << 4 | flags.
    flags: bit 3 set for a common year, low bits the weekday delta of 1 January
    (chrono's YearFlags; only the ordinal and the leap bit decide the text)."""
    year = civil(day)[0]
    jan1 = days_from_civil(year, 1, 1)
    leap = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
    w = (jan1 + 3) % 7  # Monday 0; 1970-01-01 was a Thursday
    delta = (w - 1) % 7 or 7
    return (year << 13) | ((day - jan1 + 1) << 4) | (0 if leap else 8) | delta


def days_from_civil(y, m, d):
    y -= m <= 2
    era = y // 400
    yoe = y - era * 400
    doy = (153 * (m + (-3 if m > 2 else 9)) + 2) // 5 + d - 1
    return era * 146097 + yoe * 365 + yoe // 4 - yoe // 100 + doy - 719468


def civil(z):
    z += 719468
    era = z // 146097
    doe = z - era * 146097
    yoe = (doe - doe // 1460 + doe // 36524 - doe // 146096) // 365
    doy = doe - (365 * yoe + yoe // 4 - yoe // 100)
    mp = (5 * doy + 2) // 153
    m = mp + (3 if mp < 10 else -9)
    return yoe + era * 400 + (m <= 2), m, doy - (153 * mp + 2) // 5 + 1


def date_text(day):
    y, m, d = civil(day)
    return ('%04d' % y if 0 <= y <= 9999 else '%+05d' % y) + '-%02d-%02d' % (m, d)


def fill(args, b):
    """args: (daily, vip, mm, stake_tiers, schedule5, user6, trial, next_trial, active2, link)."""
    daily, vip, mm, stake, schedule, user, trial, next_trial, active, link = args
    p = R.REPLY
    mem = b.m.memory
    mem.put_bytes(p, b'\xa5' * PAYLOAD_SIZE)
    if trial is None:
        mem.write(p + TRIAL_TAG, 8, 0)
    else:
        mem.write(p + TRIAL_TAG, 8, 1)
        mem.put_bytes(p + TRIAL, struct.pack('<4dQ', *trial))
    mem.put_bytes(p + NEXT_TRIAL, struct.pack('<QQ', 0, 0) if next_trial is None else struct.pack('<QQ', 1, next_trial))
    b.vec(p + DAILY, [struct.pack('<3di', c, a, e, naive_date(day)) + b'\xa5' * 4 for day, c, a, e in daily], 0x20)
    b.vec(p + VIP, [struct.pack('<5d', *r) for r in vip], 0x28)
    b.vec(p + MM, [struct.pack('<2d', *r) for r in mm], 0x10)
    b.vec(p + STAKE_TIERS, [struct.pack('<2d', *r) for r in stake], 0x10)
    mem.put_bytes(p + SCHEDULE_RATES, struct.pack('<5d', *schedule))
    mem.put_bytes(p + USER_RATES, struct.pack('<6d', *user))
    mem.put_bytes(p + ACTIVE_STAKE, struct.pack('<2d', *active))
    if link is None:
        mem.write(p + LINK_TAG, 1, 3)
    else:
        mem.write(p + LINK_TAG, 1, link[0])
        mem.put_bytes(p + LINK_ADDR, R.addr(link[1]))
    return ARM


SCHEDULE = (0.00045, 0.00015, 0.0007, 0.0004, 0.04)
USER0 = (0.00045, 0.00015, 0.0007, 0.0004, 0.0, 0.0)
VIP_ROWS = [(5000000.0, 0.0004, 0.00012, 0.0006, 0.0002), (25000000.0, 0.00035, 0.00008, 0.0005, 0.00016),
            (100000000.0, 0.0003, 0.00004, 0.0004, 0.00012), (500000000.0, 0.00028, 0.0, 0.00035, 0.0001),
            (2000000000.0, 0.00026, 0.0, 0.0003, 0.00008), (7000000000.0, 0.00024, 0.0, 0.00025, 0.00006)]
MM_ROWS = [(0.005, -0.00001), (0.015, -0.00002), (0.03, -0.00003)]
STAKE_ROWS = [(0.0001, 0.05), (0.001, 0.1), (0.01, 0.15), (0.1, 0.2), (1.0, 0.3), (5.0, 0.4)]
A = R.A
B = R.B
C = R.C
DAY = 20_000  # 2024-10-04

CASES = [
    # empty: no volume, no rows, no trial, no link
    ([], [], [], [(0.0, 0.0)], SCHEDULE, USER0, None, None, (0.0, 0.0), None),
    # a full schedule, 14 days of volume
    ([(DAY - i, 1234.5 * i, 99.25 * i, 1e9 + i) for i in range(14)], VIP_ROWS, MM_ROWS,
     [(0.0, 0.0)] + STAKE_ROWS, SCHEDULE, (0.0004, 0.00012, 0.0006, 0.0002, 0.04, 0.0), None, None,
     (0.001, 0.1), (0, A)),
    # a trial, the next trial time and the other two link tags
    ([(0, 0.0, 0.0, 0.0)], VIP_ROWS[:1], MM_ROWS[:1], STAKE_ROWS[:1], SCHEDULE, USER0,
     (0.0003, 0.0001, 0.0005, 0.0003, 1710000000000), 1712592000000, (0.0, 0.0), (1, B)),
    ([(DAY, 5e-11, -0.0, 2.0 ** 70)], [], [], [], (0.0, -0.0, 1e21, float('inf'), float('nan')),
     (-6e-11, 999.99999999999, 1.23456789016, 123456.78, 0.5, 12.25), None, 0,
     (float('inf'), -0.0), (2, C)),
    # days at the edges of the formatter: leap days, a year end, years 9999, 10000, 0 and -1
    ([(d, 1.0, 2.0, 3.0) for d in (-1, 59, 789, 10956, 11016, 11017, 2932896, 2932897, -719528, -719529)],
     [], [], [(0.0, 0.0)], SCHEDULE, USER0, (0.0, 0.0, 0.0, 0.0, 0), 18446744073709551615,
     (0.0, 0.0), None),
]


def run_case(img, args, patches=None):
    m, heap = R.machine(img, patches)
    b = R.Builder(m, heap)
    m.memory.put_bytes(R.REPLY, b'\0' * 0x200)
    index = fill(args, b)  # the trial tag (0 or 1) is the reply's niche discriminant (0x2f00c4b)
    payload_blocks = dict(heap.live)
    rax = m.run(R.SELECTOR, {X.RDI: R.OUT, X.RSI: R.REPLY})
    R.need(rax == R.OUT, 'selector returned %#x' % rax)
    R.need(all(a not in heap.live for a in payload_blocks), 'payload blocks still live: %s' % heap.live)
    rd = lambda o: m.memory.read(R.OUT + o, 8)  # noqa: E731
    status = m.memory.read(R.OUT + R.STATUS, 2)
    R.need(rd(R.HDR_ENTRIES_LEN) == 1, 'header entries')
    body = m.memory.bytes_at(rd(R.BODY_PTR), rd(R.BODY_LEN))
    shared = rd(R.BODY_DATA)
    cap = m.memory.read(shared + 8, 8)
    expected_live = {rd(R.BODY_PTR): cap, shared: 24, rd(R.HDR_ENTRIES_PTR): rd(R.HDR_ENTRIES_CAP) * 0x68,
                     rd(R.HDR_INDICES_PTR): rd(R.HDR_INDICES_LEN) * 4}
    R.need(heap.live == expected_live, 'live blocks after the reply: %s' % {hex(a): s for a, s in heap.live.items()})
    return index, status, body


def encode(v):
    if v is None:
        return '-'
    if isinstance(v, float):
        return 'f%016x' % R.f64(v)
    if isinstance(v, int):
        return str(v)
    if isinstance(v, str):
        return 'a' + v
    if isinstance(v, (list, tuple)):
        return '[' + ','.join(encode(x) for x in v) + ']'
    raise R.Fail('encode %r' % (v,))


def generate(img, patches=None):
    rows = []
    for args in CASES:
        try:
            index, status, body = run_case(img, args, patches)
            out = (str(index), str(status), body.decode('utf-8'))
        except (R.Fail, X.Halt, X.EvidenceError, X.Panicked, UnicodeDecodeError) as e:
            out = ('-', '-', 'FAIL: %s' % e)
        rows.append(('userFees', encode(args)) + out)
    return rows


def tsv(rows):
    return 'kind\tinput\tarm\tstatus\tbody\n' + ''.join('\t'.join(r) + '\n' for r in rows)


def static_checks(img):
    from x86_115 import decode
    read = lambda va, n: bytes(img.blob[img.offset(va):img.offset(va) + n])  # noqa: E731
    off = img.offset(R.TABLE)
    arm = (R.TABLE + struct.unpack_from('<i', img.blob, off + 4 * ARM)[0]) & X.MASK[8]
    va = arm
    for _ in range(16):
        row = decode(read, va)
        if row.op == 'call':
            R.need(row.target == CTOR, 'arm %d at %#x calls %#x' % (ARM, arm, row.target))
            break
        va = row.next
    else:
        raise R.Fail('arm %d: no call' % ARM)
    R.need(read(CTOR + 0x51, 5) == b'\xe8' + struct.pack('<i', 0x2ED6F70 - (CTOR + 0x56)), 'ctor calls 0x2ed6f70')
    for va, hexbytes, what in ANCHORS:
        raw = bytes.fromhex(hexbytes)
        R.need(read(va, len(raw)) == raw, 'anchor %#x (%s) is %s' % (va, what, read(va, len(raw)).hex()))
        print('anchor %#x %-18s %s' % (va, hexbytes, what))
    rel = img.relative()
    for slot in SLOTS:
        print('slot %#x -> %#x' % (slot, rel[slot]))
    return arm


CONTROLS = [  # (label, kind, address, original byte, new byte)
    ('stakingLink None tag 3 -> 2 (0x2ebd698)', 'code', 0x2EBD698, 0x03, 0x02),
    ('feeSchedule referralDiscount slot +0x68 -> +0x60', 'code', 0x2ED7314, 0x68, 0x60),
    ('vip row stride 0x28 -> 0x20 (0x2ec0cd5)', 'code', 0x2EC0CD5, 0x28, 0x20),
    ('daily row date slot +0x18 -> +0x10 (0x2ed765a)', 'code', 0x2ED765A, 0x18, 0x10),
    ('key activeStakingDiscount a -> x (0x641c53)', 'data', 0x641C53, ord('a'), ord('x')),
    ('trial tag test cmpb $0 -> $1 (0x2ec7018)', 'code', 0x2EC7018, 0x00, 0x01),
]


def mutated(img, kind, at, orig, new):
    R.need(img.blob[img.offset(at)] == orig, 'control byte at %#x is %#x' % (at, img.blob[img.offset(at)]))
    if kind == 'code':
        return img, {at: new}
    blob = bytearray(img.blob)
    blob[img.offset(at)] = new
    return X.Image(bytes(blob)), None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--check', action='store_true')
    a = ap.parse_args()
    img = X.load_image()
    arm = static_checks(img)
    rows = generate(img)
    text = tsv(rows)
    fails = [r for r in rows if r[-1].startswith('FAIL')]
    if a.write:
        OUT_TSV.write_text(text, encoding="utf-8")
    print('arm %d at %#x calls %#x -> 0x2ed6f70' % (ARM, arm, CTOR))
    if OUT_TSV.read_text(encoding="utf-8") != text:
        raise SystemExit('replies.tsv differs from the interpreted #115 replies')
    print('OK: %d userFees replies interpreted from #115 (%d failed); replies.tsv sha256 %s'
          % (len(rows), len(fails), hashlib.sha256(text.encode()).hexdigest()))
    if fails:
        for r in fails:
            print('  ', r[-1])
        raise SystemExit(1)
    if a.check:
        rejected = 0
        for label, kind, at, orig, new in CONTROLS:
            mimg, patches = mutated(img, kind, at, orig, new)
            changed = sum(1 for x, y in zip(generate(mimg, patches), rows) if x != y)
            print('  control %-50s changes %d/%d replies' % (label, changed, len(rows)))
            rejected += changed > 0
        if rejected != len(CONTROLS):
            raise SystemExit('a mutation control left every reply unchanged')
        print('OK: %d/%d mutation controls change the replies' % (rejected, len(CONTROLS)))


if __name__ == '__main__':
    main()
