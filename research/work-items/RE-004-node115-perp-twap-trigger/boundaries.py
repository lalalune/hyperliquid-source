"""Static interpreter checks on the authenticated #115 body, with synthetic inputs."""
from collections import Counter
import struct

from census import VA, END, DIGEST, check, ref

x = ref.x
OUT, STATE, META = ref.OUT, ref.STATE, ref.META
ROWS = ref.H + 0x1000
NAME, BUFFER = ref.H + 0x51000, ref.H + 0x52000
COPY = 0x64df508  # private hook ID, not a resolved implementation address


RUNNING = 0x2a81a70


def case(m, index, pdi, length, decimals, lots, level, limit, seconds, text, fail=False,
         notional=None, price_panic=0x2a81edb):
    running = notional is not None
    start = RUNNING if running else VA
    mem = m.memory
    mem.reset(0x53000)
    m.seen.clear()
    mem.write(META + 8, 8, ROWS)
    mem.write(META + 16, 8, length)
    mem.write(META + 80, 8, pdi)
    group, slot = divmod(index, 10000)
    valid = group == pdi and slot < length
    row = ROWS + slot * 32
    mem.write(row, 8, len(text) + 10)
    mem.write(row + 8, 8, NAME)
    mem.write(row + 16, 8, len(text))
    mem.write(row + 29, 1, decimals)
    mem.put_bytes(NAME, text)
    if running:
        mem.put_bytes(STATE, struct.pack("<QQdQBBB5xQQQ20x20s", index, lots, seconds, limit,
                                         1, 0, 1, 1234, level, notional, ref.USER))
    else:
        mem.put_bytes(STATE, struct.pack("<QB7xQQdQBBB5xQ20s", level, index & 1, index, lots,
                                         seconds, limit, 1, 0, 1, 1234, ref.USER))
    calls = []

    def alloc(cpu):
        check(cpu.regs[x.RDI] == len(text) > 0, "allocation")
        cpu.regs[x.RAX] = 0 if fail else BUFFER
        calls.append("alloc")

    def copy(cpu):
        check(tuple(cpu.regs[r] for r in (x.RDI, x.RSI, x.RDX)) == (BUFFER, NAME, len(text)),
              "memcpy arguments")
        mem.put_bytes(BUFFER, mem.bytes_at(NAME, len(text)))
        cpu.regs[x.RAX] = BUFFER
        calls.append("copy")

    def trap(name, arg):
        def stop(cpu):
            check(cpu.regs[x.RDI] == arg, "panic argument")
            if name == "oom":
                check(cpu.regs[x.RSI] == len(text), "failed allocation size")
            raise x.Panicked(name)
        return stop

    m.slots = {ref.ALLOC: alloc, COPY: copy, ref.ALLOC_ERROR: trap("oom", 1),
               ref.UNWRAP: trap("missing", 0x64768a8), ref.OVERFLOW: trap("precision", 0x6478258)}
    try:
        ptr = m.run(start, {x.RDI: OUT, x.RSI: STATE, x.RDX: META})
        check(ptr == OUT, "return")
        result = "ok"
    except x.Panicked as error:
        result = str(error)
    needs_size = lots or (running and level)
    needs_price = not running or limit
    expected = ("missing" if not valid and (needs_size or needs_price) else
                "oom" if valid and text and fail else
                "precision" if needs_price and decimals > 6 else "ok")
    check(result == expected, "status")
    check(calls == ([] if not valid or not text else ["alloc"] if fail else ["alloc", "copy"]),
          "name copy sequence")
    if result == "missing" and running:
        check((0x2a81c32 in m.seen) == bool(needs_size)
              and (price_panic in m.seen) == (not needs_size), "missing metadata panic site")
    if result == "missing" and not running:
        check((0x2a812dd in m.seen) == bool(lots) and (0x2a814fc in m.seen) == (lots == 0),
              "missing metadata panic site")
    if result == "ok" and running:
        if not valid:
            text = b""
        want = bytearray([x.STACK_MARK] * 128)
        ms = ref.round_half_away(seconds * 1000.0)
        value = float(limit) / 10 ** (6-decimals) if limit else ms
        struct.pack_into("<QdQQQ", want, 0, int(limit != 0), value, len(text),
                         BUFFER if text else 1, len(text))
        want[48] = 2
        divisor = 1.
        for _ in range(decimals):
            divisor *= 10.
        struct.pack_into("<dddQQ20sBBB", want, 56, float(lots)/divisor, float(level)/divisor,
                         float(notional)/1e6, ref.minutes_from_ms(ms), 1234, ref.USER, 1, 1, 0)
        check(mem.bytes_at(OUT, 128) == want and mem.bytes_at(BUFFER, len(text)) == text,
              "running output/canary")
    if result == "ok" and not running:
        # Include all untouched padding and eight bytes after the output.
        want = bytearray([x.STACK_MARK] * 128)
        scale = 10 ** (6-decimals)
        struct.pack_into("<QdQQQdB", want, 0, int(limit != 0), float(limit)/scale,
                         len(text), BUFFER if text else 1, len(text), float(level)/scale, index & 1)
        ms = ref.round_half_away(seconds * 1000.0)
        struct.pack_into("<dddQQ20sBBB", want, 56, float(lots)/(10 ** decimals), 0., 0.,
                         ref.minutes_from_ms(ms), 1234, ref.USER, 1, 1, 0)
        check(mem.bytes_at(OUT, 128) == want and mem.bytes_at(BUFFER, len(text)) == text,
              "output/canary")
    return result


def main():
    image = x.load_image(expected=DIGEST)
    m = ref.machine_for(image)
    m.memory.statics[COPY] = COPY
    counts = Counter()
    seen = set()

    def run(*args):
        counts[case(m, *args)] += 1
        seen.update(pc for pc in m.seen if VA <= pc < END)

    for d in range(256):
        for lots, limit, text in [(0, 0, b""), (ref.MAX, ref.MAX, b"row-17")]:
            run(19999, 1, 10000, d, lots, ref.MAX-1, limit, 59.9995, text)
    for index in [0, 9999, 10000, 10001, ref.MAX]:
        group, slot = divmod(index, 10000)
        for lots in [0, 1]:
            for pdi, length in [(group+1, slot+1), (group, slot)]:
                run(index, pdi, length, 0, lots, 21, 22, 60., b"absent")
            for duration in [0., 59.9994, 59.9995, 60., -1., 1e23, float("nan"), float("inf")]:
                run(index, group, slot+1, 3, lots, 21, 22, duration, b"TEST")
            run(index, group, slot+1, 7, lots, 0, 0, 60., b"oom", True)
    print("running", running_cases(m))
    # A plausible but incorrect transfer of the spot notional divisor.
    site = 0x2a81e17
    field = site + 4
    check(ref.blob_at(image, site, 4) == bytes.fromhex("f20f5e15"), "divsd")
    wrong = struct.pack("<i", 0x458cd0 - field - 4)
    mutant = ref.machine_for(image, dict(enumerate(wrong, field)))
    mutant.memory.statics[COPY] = COPY
    try:
        case(mutant, 0, 0, 1, 0, 0, 0, 0, 60., b"", notional=1234567)
    except ValueError as error:
        check(str(error) == "running output/canary", "wrong failure")
        check(mutant.memory.bytes_at(OUT + 72, 8) == struct.pack("<d", 1234567 / 1e8),
              "spot divisor control")
        print("spot notional divisor rejected at output +72")
    else:
        raise AssertionError("accepted spot divisor")
    print("static cases", sum(counts.values()), dict(counts), "instructions reached", len(seen))


def running_cases(m, price_panic=0x2a81edb):
    counts = Counter()
    seen = set()

    def run(*args, **kwargs):
        counts[case(m, *args, price_panic=price_panic, **kwargs)] += 1
        seen.update(pc for pc in m.seen if RUNNING <= pc < 0x2a81f22)

    for d in range(256):
        for name in [b"", b"ABC"]:
            for lots, done, limit in [(0, 0, 0), (0, ref.MAX, 0), (1, 0, 0),
                                      (ref.MAX, ref.MAX-1, 0), (0, 1, ref.MAX)]:
                run(19999, 1, 10000, d, lots, done, limit, 59.9995, name, notional=ref.MAX)
    for idx in [0, 9999, 10000, 10001, ref.MAX]:
        group, slot = divmod(idx, 10000)
        for lots in [0, 1]:
            for done in [0, 1]:
                for limit in [0, 1]:
                    for pdi, n in [(group+1, slot+1), (group, slot)]:
                        run(idx, pdi, n, 9, lots, done, limit, 60., b"absent", notional=1)
                    for t in [0., 59.9994, 59.9995, 60., -1., 1e23, float("nan"), float("inf")]:
                        run(idx, group, slot+1, 3, lots, done, limit, t, b"TEST", notional=1234567)
                    run(idx, group, slot+1, 7, lots, done, limit, 60., b"oom", True, 0)
    return dict(counts), len(seen)


if __name__ == "__main__":
    main()
