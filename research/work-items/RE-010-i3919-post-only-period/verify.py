"""The post-only period of node #115: who sets it (begin_block 0x54a9c70), what it hangs on, and who asks for it.

  python3 -B verify.py          # compare with the vectors, then the controls
  python3 -B verify.py --save   # rewrite the vectors

tools/x86_115.py interprets the bytes of the target. Nothing of the target is executed.
"""
import itertools
import re
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x  # noqa: E402

VECTORS = ROOT / "src/exchange/tests/data/post_only_period_115.tsv"
RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI = range(8)
R12, R13, R14, R15 = 12, 13, 14, 15
STATE, OUT, USER = x.HEAP_BASE + 0x1000, x.HEAP_BASE + 0x8000, x.HEAP_BASE + 0x9000
FRAME = x.STACK_TOP - 0x4000
NOW, HEIGHT, INITIAL = 0x60, 0x28, 0x10
CANCEL, UNTIL, UNTIL_HEIGHT = 0x4DF8, 0x4E04, 0x4D98
DAY, EPOCH, TOP = 0xFD0026, 0xF6401A, 2**64 - 1
MAX_TIME = (0x7FFFD6DE, 86399, 999_999_999)
# duration from seconds (0x64e0f70), time + duration (0x64e0f78), date + days (0x64e0aa0), the HLP addresses
SLOTS = {0x64E0F70: 0x15ED960, 0x64E0F78: 0x162A9A0, 0x64E0AA0: 0x16290D0, 0x64E5AE8: 0x421A520, 0x64E6A80: 0x421A3C0}

# The instructions that touch the three words, by function: (site, function, displacement). The twins are the
# same functions on the layout whose fields are 0xb70 lower.
READERS = {
    0x54A9C70: "begin_block: sets the end, asks for the TWAP slices, asks for the repetition of an update",
    0x55FF970: "the leaf of orders, modifications and TWAP orders",
    0x5597A60: "withdraw3",
    0x5A21ED0: "a triggered or trailing order",
    0x2B7C760: "the exchangeStatus reply, the time only",
}
TWINS = {0x54A9C70: (0x2BDF8F0, 0x54B66B0), 0x55FF970: (0x2C6F290, 0x55FF9E0), 0x5597A60: (0x2C3EDB0, 0x559E320),
         0x5A21ED0: (0x2D3A160, 0x5A21510), 0x55687E0: (0x2C2C470, 0x5568930), 0x556F2C0: (0x2C2F7D0, 0x556F420)}
LEAF_CALLS = {0x517BEB5, 0x517C70D, 0x57CAE80, 0x57CB44B}


def clock(t):
    return "/".join(map(str, t))


def machine(image, patches=None):
    m = x.Machine(image, patches)
    m.real = frozenset(SLOTS.values())
    m.regs[RSP] = FRAME
    return m


def put(m, at, words):
    for i, word in enumerate(words):
        m.memory.write(at + 4 * i, 4, word)


def words(m, at):
    return tuple(m.memory.read(at + 4 * i, 4) for i in range(3))


def go(m, pc, ends):
    """Interpret from `pc` to the first of `ends`."""
    for _ in range(4000):
        if pc in ends:
            return pc
        pc = m.step(x.decode(m.read_code, pc))
    raise SystemExit("the code did not end")


def renew(image, case, patches=None):
    """0x54ae08f..0x54ae38a. The words before are 7/7/7 and 7, so that a step that leaves them is seen."""
    chain, now, last, height = case
    m = machine(image, patches)
    put(m, STATE + NOW, now)
    put(m, STATE + CANCEL, last)
    put(m, STATE + UNTIL, (7, 7, 7))
    m.memory.write(STATE + HEIGHT, 8, height)
    m.memory.write(STATE + UNTIL_HEIGHT, 8, 7)
    m.memory.write(FRAME + 0x3B8, 1, chain)
    m.memory.write(FRAME + 0x18, 8, STATE)
    m.memory.write(FRAME + 0x208, 8, STATE + NOW)
    go(m, 0x54AE08F, (0x54AE38A,))
    if words(m, STATE + CANCEL) != last or words(m, STATE + NOW) != now:
        raise SystemExit("another word changed")
    at, until = words(m, STATE + UNTIL), m.memory.read(STATE + UNTIL_HEIGHT, 8)
    if (at == (7, 7, 7)) != (until == 7):
        raise SystemExit("only one of the words is set")
    return "-" if until == 7 else f"{clock(at)} {until}"


def renew_cases():
    now = (DAY, 100, 500)
    lasts = [(DAY, 70, 500), (DAY, 70, 499), (DAY, 70, 501), (DAY, 69, 900_000_000), (DAY, 71, 0), now, (DAY + 16, 0, 0),
             (EPOCH, 0, 0), (DAY - 16, 86399, 0)]
    rows = [(chain, now, last, 1000) for chain in range(4) for last in lasts]
    rows += [(3, (DAY, 5, 0), (DAY - 16, s, n), 1000) for s in (86374, 86375, 86376) for n in (0, 1)]
    rows += [(2, (DAY, s, 0), (EPOCH, 0, 0), h) for s in (86279, 86280, 86399) for h in (0, TOP - 201, TOP - 200, TOP - 199, TOP)]
    # Leap seconds, and the last time that there is.
    rows += [(2, (DAY, 89, 0), (DAY, 59, n), 1000) for n in (999_999_999, 1_000_000_000, 1_500_000_000)]
    rows += [(2, (DAY, 59, 1_500_000_000), (EPOCH, 0, 0), 1000), (2, MAX_TIME, (EPOCH, 0, 0), 1000),
             (2, MAX_TIME, MAX_TIME, 1000), (2, MAX_TIME, (MAX_TIME[0], 86369, 999_999_998), 1000),
             (2, MAX_TIME, (MAX_TIME[0], 86369, 999_999_999), 1000)]
    return list(dict.fromkeys(rows))


CANCELS = {0x55687E0: (0x55688C0, 0x5B2FA90), 0x556F2C0: (0x556F3AC, 0x5B31050)}


def addresses(image):
    """The addresses of 0x421a520 and 0x421a3c0, 20 bytes each: two constants per comparison."""
    out = []
    for entry in (0x421A520, 0x421A3C0):
        start, end = image.exact_fde(entry)
        code = image.blob[image.offset(start):image.offset(end)]
        found = {1: [], 0: []}
        for hit in re.finditer(rb"\x66\x0f\x74([\x05\x0d])(....)", code, re.S):
            at = start + hit.end() + struct.unpack("<i", hit[2])[0]
            found[hit[1] == b"\x0d"].append(image.blob[image.offset(at):image.offset(at) + 16])
        out += [head + tail[:4] for head, tail in zip(found[0], found[1], strict=True)]
    return out


def cancel(image, entry, user, count, patches=None):
    """A whole start of the two cancel functions: the list is made by a stub. Returns the time that is kept."""
    end, make_list = CANCELS[entry]
    m = machine(image, patches)
    now, before = (DAY, 100, 500), (DAY, 1, 2)
    put(m, STATE + NOW, now)
    put(m, STATE + CANCEL, before)
    m.memory.write(STATE + 0x16C0, 8, 0)
    m.memory.put_bytes(USER, user)
    arg = OUT + 0x100
    for at, word in ((0, 0), (8, 8), (16, count), (24, 0)):
        m.memory.write(arg + at, 8, word)

    def rows(m):
        for i, word in enumerate((0, 8, count)):
            m.memory.write(m.regs[RDI] + 8 * i, 8, word)

    m.calls[make_list] = rows
    m.regs[RDI], m.regs[RSI], m.regs[RDX], m.regs[RCX] = OUT, STATE, USER, arg
    m.push(x.RETURN_SENTINEL)
    pc = go(m, entry, (end, x.RETURN_SENTINEL))
    kept = words(m, STATE + CANCEL)
    if kept not in (now, before):
        raise SystemExit("another time")
    tag = m.memory.read(OUT, 2) if pc != end else 0
    return f"{'now' if kept == now else 'before'} {tag:#x}"


def state(image, case, patches=None):
    now, until, height, until_height, initial = case
    m = machine(image, patches)
    put(m, STATE + NOW, now)
    put(m, STATE + UNTIL, until)
    for at, word in ((HEIGHT, height), (INITIAL, initial), (UNTIL_HEIGHT, until_height), (0x4D90, 0)):
        m.memory.write(STATE + at, 8, word)
    return m


def leaf(image, case, patches=None):
    m = state(image, case, patches)
    m.regs[RDI] = STATE
    m.push(x.RETURN_SENTINEL)
    go(m, 0x55FF970, (x.RETURN_SENTINEL,))
    return m.regs[RAX] & 0xFF


def tagged(m, at=OUT):
    return f"{m.memory.read(at, 2):#x}:{m.memory.read(at + 2, 1)}"


def order(image, case, perp, kind, tif, patches=None):
    """0x517beac and 0x517c706: `kind` is byte 9 of the row, 2 for a limit order, and `tif` byte 0."""
    m = state(image, case, patches)
    m.real = m.real | {0x55FF970}
    m.regs[RBX] = OUT
    if perp:
        m.regs[R14] = kind
        m.memory.write(FRAME + 0x16, 1, tif)
        m.memory.write(FRAME + 0x48, 8, STATE)
        pc = go(m, 0x517BEAC, (0x517BEE0, 0x517B83C))
        return "ok" if pc == 0x517BEE0 else tagged(m)
    m.regs[RBP], m.regs[R13] = kind, STATE
    m.memory.write(FRAME + 0xE, 1, tif)
    pc = go(m, 0x517C706, (0x517C72F, 0x517C37A))
    return "ok" if pc == 0x517C72F else tagged(m)


def twap(image, case, perp, patches=None):
    m = state(image, case, patches)
    m.real = m.real | {0x55FF970}
    m.regs[RBX], m.regs[RBP] = STATE, STATE
    m.memory.write(FRAME + 0x18, 8, OUT)
    start, end = (0x57CB44B, 0x57CB096) if perp else (0x57CAE7D, 0x57CAA81)
    m.regs[RDI] = STATE
    go(m, start, (end,))
    out = tagged(m)
    return "ok" if out.startswith("0x1a2:") else out


def withdraw(image, case, patches=None):
    """The start of withdraw3, with short texts and no other reason to refuse before 0x5597b44."""
    m = state(image, case, patches)
    request = OUT + 0x100
    for i in range(12):
        m.memory.write(request + 8 * i, 8, 0)
    m.memory.write(STATE + 0x58, 8, 0)
    m.regs[RDI], m.regs[RSI], m.regs[RDX], m.regs[RCX] = OUT, USER, request, STATE
    m.push(x.RETURN_SENTINEL)
    pc = go(m, 0x5597A60, (0x5597B44, x.RETURN_SENTINEL))
    return "ok" if pc == 0x5597B44 else tagged(m)


def triggered(image, case, patches=None):
    m = state(image, case, patches)
    m.regs[RBX], m.regs[RDX] = OUT, STATE
    m.memory.write(FRAME + 0x28, 8, 0)
    pc = go(m, 0x5A224D2, (0x5A22586, 0x5A22438))
    return "ok" if pc == 0x5A22586 else tagged(m, OUT + 0x10)


def slices(image, case, patches=None):
    """The byte that begin_block gives to the TWAP slices (0x54aeeba, 0x54af12e)."""
    m = state(image, case, patches)
    m.memory.write(FRAME + 0x18, 8, STATE)
    go(m, 0x54AED34, (0x54AED85,))
    return m.memory.read(FRAME + 0x550, 1)


def gate_cases():
    now = (DAY, 100, 500)
    times = [now, (DAY, 100, 499), (DAY, 100, 501), (DAY, 99, 900), (DAY, 101, 0), (DAY - 16, 86399, 0), (DAY + 16, 0, 0),
             (0, 0, 0)]
    heights = [(h, u, i) for i in (0, 7, TOP - 4999) for h in (0, 5006, 5007, TOP) for u in (0, h, min(h + 1, TOP))]
    return list(dict.fromkeys((now, until, *row) for until, row in itertools.product(times, heights)))


def repeat(image, case, patches=None):
    """0x54b0caa..0x54b0fe3 on an open state: is the update of the first DEX old, and which period is kept?"""
    block, now, updated, last = case
    m = state(image, (now, (EPOCH, 0, 0), 9, 0, 0), patches)
    dex = OUT
    m.calls[0x44E0810] = lambda m: None
    put(m, FRAME + 0x210, block)
    put(m, dex + 0x4FC, updated)
    for at, word in ((0x1340, 1), (0x1338, dex), (0x4528, 1000), (0x4530, last), (0x4478, 1), (0x4480, x.to_bits(10.0))):
        m.memory.write(STATE + at, 8, word)
    m.memory.write(FRAME + 0x18, 8, STATE)
    m.memory.write(FRAME + 0x220, 8, FRAME + 0x2F0)
    m.regs[RBX] = STATE
    pc = go(m, 0x54B0CAA, (0x54B0FE3, 0x54B1582, 0x54B15A2))
    return f"{'due' if pc == 0x54B0FE3 else '-'} {m.memory.read(STATE + 0x4530, 8)}"


def repeat_cases():
    times = [(DAY, s, 0) for s in (99, 109, 110, 111, 120)]
    period = 1_704_153_600 + 110
    return [(block, now, (DAY, 100, 0), last) for block in times for now in times if block <= now
            for last in (0, period - 1, period, period + 5)]


def check_readers(image, cases, codes):
    for case, code in zip(cases, codes, strict=True):
        refused = "ok" if code == 2 else f"0x78:{code}"
        for perp, kind, tif in itertools.product((True, False), range(3), range(5)):
            want = "ok" if (kind, tif) == (2, 0) else refused
            if order(image, case, perp, kind, tif) != want:
                raise SystemExit(f"order {case} {perp} {kind} {tif}")
        if not twap(image, case, True) == twap(image, case, False) == triggered(image, case) == refused:
            raise SystemExit(f"twap or trigger {case}")
        if withdraw(image, case) != refused.replace("0x78", "0x79"):
            raise SystemExit(f"withdraw {case}")
        if slices(image, case) != (code != 2):
            raise SystemExit(f"slices {case}")


def static(image):
    for slot, target in SLOTS.items():
        if image.relative()[slot] != target:
            raise SystemExit(f"{slot:#x}")
    base, text = image.text_bytes()

    def functions(displacements):
        out = {}
        pattern = b"|".join(re.escape(struct.pack("<I", d)) for d in displacements)
        for hit in re.finditer(pattern, text):
            at = base + hit.start()
            # An operand with a base register and a 32-bit displacement, of cmp, mov or lea.
            for back in (2, 3):
                raw = text[hit.start() - back:hit.start()]
                if raw[-1] >> 6 == 2 and raw[-1] & 7 != 4 and raw[-2] in (0x39, 0x3B, 0x89, 0x8B, 0x8D):
                    out.setdefault(image.fde(at)[0], set()).add(struct.unpack("<I", hit[0])[0])
                    break
        return out

    full = functions((CANCEL, CANCEL + 8, UNTIL, UNTIL + 4, UNTIL + 8, UNTIL_HEIGHT))
    known = set(READERS) | set(CANCELS)
    # They hand the address of the fields to a codec: the named and the compact form, and the hash.
    codecs = {0x4E34320, 0x5481900, 0x55FC350}
    if set(full) != known | codecs:
        raise SystemExit("functions: " + " ".join(map(hex, sorted(set(full) ^ (known | codecs)))))
    low = functions(tuple(d - 0xB70 for d in (CANCEL, UNTIL, UNTIL + 4, UNTIL + 8, UNTIL_HEIGHT)))
    for of, twins in TWINS.items():
        for twin in twins:
            if twin not in low or not {d + 0xB70 for d in low[twin]} <= full[of] | {CANCEL + 4}:
                raise SystemExit(f"twin {twin:#x}")
    calls = {base + h.start() for h in re.finditer(rb"\xe8", text) if h.start() + 5 <= len(text)
             and base + h.start() + 5 + struct.unpack_from("<i", text, h.start() + 1)[0] == 0x55FF970}
    if calls != LEAF_CALLS:
        raise SystemExit("calls of the leaf")
    print(f"static: {len(known)} functions use the words, {len(codecs)} encode them, {sum(map(len, TWINS.values()))} twins")


def main():
    image = x.load_image()
    static(image)
    # The loader fills the slots of these calls.
    blob = bytearray(image.blob)
    for slot, target in SLOTS.items():
        blob[image.offset(slot):image.offset(slot) + 8] = target.to_bytes(8, "little")
    image = x.Image(bytes(blob))
    renewals = [(case, renew(image, case)) for case in renew_cases()]
    users = addresses(image)
    if len(set(users)) != 16:
        raise SystemExit("the addresses")
    others = [bytes(20), bytes([1] * 20)] + [u[:19] + bytes([u[19] ^ 1]) for u in users] + [bytes([u[0] ^ 1]) + u[1:] for u in users]
    cancels = []
    for user, count in [(u, 1) for u in users + others] + [(users[0], n) for n in (0, 10_000, 10_001)]:
        both = {cancel(image, entry, user, count) for entry in CANCELS}
        if len(both) != 1:
            raise SystemExit("the two cancels differ")
        cancels.append((user, count, both.pop()))
    cases = gate_cases()
    codes = [leaf(image, case) for case in cases]
    check_readers(image, cases, codes)
    lines = ["# renew: chain, now, last_hlp_cancel_time, height, what 0x54ae08f..0x54ae38a sets"]
    lines += ["\t".join(["renew", str(c), clock(n), clock(l), str(h), out]) for (c, n, l, h), out in renewals]
    lines += ["# cancel: user, rows, the kept time and the tag of 0x55687e0 and 0x556f2c0"]
    lines += ["\t".join(["cancel", u.hex(), str(n), out]) for u, n, out in cancels]
    lines += ["# code: now, post_only_until_time, height, post_only_until_height, initial_height, al of 0x55ff970"]
    lines += ["\t".join(["code", clock(n), clock(u), str(h), str(uh), str(i), str(code)])
              for (n, u, h, uh, i), code in zip(cases, codes)]
    repeats = [(case, repeat(image, case)) for case in repeat_cases()]
    lines += ["# repeat: block time, clock +0x60, time of the update, last period, what 0x54b0caa..0x54b0fe3 decides"]
    lines += ["\t".join(["repeat", clock(b), clock(n), clock(u), str(l), out]) for (b, n, u, l), out in repeats]
    text = "\n".join(lines) + "\n"
    if "--save" in sys.argv:
        VECTORS.write_text(text)
    if VECTORS.read_text() != text:
        raise SystemExit("the vectors differ")
    print(f"renew: {len(renewals)} states, {sum(out != '-' for _, out in renewals)} set the end")
    print(f"cancel: {len(cancels)} cases in 2 functions, {sum(o.startswith('now') for *_, o in cancels)} keep the time")
    print(f"code: {len(cases)} states, codes 0/1/2: {[codes.count(k) for k in range(3)]}; orders, TWAP orders, "
          "triggered orders, withdraw3 and the slices agree")

    print(f"repeat: {len(repeats)} cases, {sum(out.startswith('due') for _, out in repeats)} due")
    behind = [(b, b, u, l) for (b, _, u, l), _ in repeats]
    if [repeat(image, case) for case in behind] != [out for _, out in repeats]:
        raise SystemExit("the clock changes the age")
    controls(image, renewals, cancels, cases, codes)


def controls(image, renewals, cancels, cases, codes):
    def count(va, old, new, what, changed):
        if image.blob[image.offset(va)] != old:
            raise SystemExit(f"{va:#x} is not {old:#x}")
        n = changed({va: new})
        print(f"{va:#x} {old:#04x} -> {new:#04x}: {n} cases change ({what})")
        if not n:
            raise SystemExit("a control changes nothing")

    def renewed(p):
        return sum(renew(image, case, p) != out for case, out in renewals)

    def coded(p):
        return sum(leaf(image, case, p) != code for case, code in zip(cases, codes))

    count(0x54AE08F + 7, 2, 1, "the chain is at least 2", renewed)
    count(0x54AE206 + 1, 0x86, 0x82, "30 seconds exactly are not enough", renewed)
    count(0x54AE364 + 3, 0x38, 0x37, "200 blocks", renewed)
    count(0x54AE36B, 0x72, 0xEB, "the sum of the height stops at the largest number", renewed)
    count(0x458CD8 + 6, 0x3E, 0x3F, "it is 30 seconds", lambda _: renewed_with(image, renewals, 0x458CD8 + 6, 0x3F))
    count(0x4593A8 + 6, 0x5E, 0x5F, "it is 120 seconds", lambda _: renewed_with(image, renewals, 0x4593A8 + 6, 0x5F))
    for entry, at in ((0x55687E0, 0x55688A8), (0x556F2C0, 0x556F394)):
        count(at, 0x74, 0x75, "a cancel by another address keeps no time",
              lambda p: sum(cancel(image, entry, u, n, p) != out for u, n, out in cancels))
    count(0x55FF999, 0x73, 0x77, "the exact time is reached", coded)
    count(0x55FF9AA, 0x73, 0x77, "the exact height is reached", coded)
    count(0x55FF9B3 + 3, 0x78, 0x77, "it is 5,000 blocks", coded)
    closed = next(case for case, code in zip(cases, codes) if code == 0)
    count(0x517BEAC + 3, 2, 3, "only a limit order can be post-only", lambda p: int(order(image, closed, True, 2, 0, p) != "ok"))
    count(0x517C706 + 3, 2, 3, "the same for spot", lambda p: int(order(image, closed, False, 2, 0, p) != "ok"))
    count(0x5597AF3, 0x73, 0x77, "withdraw3 at the exact height",
          lambda p: sum((withdraw(image, case, p) == "ok") != (code == 2) for case, code in zip(cases, codes)))
    count(0x5A22514, 0x73, 0x77, "a triggered order at the exact height",
          lambda p: sum((triggered(image, case, p) == "ok") != (code == 2) for case, code in zip(cases, codes)))


def renewed_with(image, renewals, va, new):
    """The same with one byte of a constant changed in a copy of the image."""
    blob = bytearray(image.blob)
    blob[image.offset(va)] = new
    changed = x.Image(bytes(blob))
    return sum(renew(changed, case) != out for case, out in renewals)


main()
