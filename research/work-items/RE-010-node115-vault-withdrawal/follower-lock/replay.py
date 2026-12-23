"""#3925. Interpret the #115 follower's duration and round calls in the existing fixture rig."""
import hashlib
import math
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "research/work-items/RE-001-node115-vaults-behavior-followers"))
import verify as follower  # noqa: E402
from vault_withdraw_gate_115 import model_duration  # noqa: E402

x = follower.x
ROUND = 0x63EFE40
DURATION = 0x15ED960


class Native(follower.LockupUntilRig):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        del self.slots[DURATION]
        self.real |= {DURATION, ROUND}
        self.memory.statics[0x64E1890] = ROUND

    def step(self, row):
        if row.va == DURATION:
            self.dur_calls += 1
        elif row.va == 0x44ACF1E:
            self.converted = self.regs[x.RAX], self.regs[x.RDX] & 0xFFFFFFFF
        return super().step(row)

    def expiry(self, case):
        self.converted = None
        # Inherited setup still takes two dummy hook outputs. No hook reads them.
        return self.lockup_until(*case, 0, 0)


def epoch(value, tree=False):
    kind = ("btree", follower.leaf(1), 0) if tree else ("deque", 2, 0)
    return kind, 7, ((7, 0xF6401A, 0, 0),), follower.bits(value)


def log(message):
    print(message, file=sys.stderr)


def conversion_inputs():
    def neighbors(value):
        yield follower.bits(math.nextafter(value, -math.inf))
        yield follower.bits(value)
        yield follower.bits(math.nextafter(value, math.inf))

    for whole in (0, 1, 3600, 2**20):
        for odd in range(1, 1024, 2):
            yield from neighbors(whole + odd / 1024)
    for sign in (0, 1):
        for exponent in range(2048):
            for mantissa in (0, 1, 1 << 51, (1 << 52) - 1):
                yield (sign << 63) | (exponent << 52) | mantissa
    for value in (0, 1e-9, 1e-6, 0.9999999995, 1, 2.0**64, sys.float_info.max / 1e6):
        yield from neighbors(value)
    random_bits = random.Random(18140)
    for _ in range(4096):
        yield random_bits.getrandbits(64)


def check_duration(image):
    machine = x.Machine(image)
    machine.memory.statics[0x64E1890] = ROUND
    machine.real = frozenset({ROUND})
    for count, bits in enumerate(conversion_inputs(), 1):
        machine.xmm[0] = bits
        machine.run(DURATION, {})
        result = machine.regs[x.RAX], machine.regs[x.RDX] & 0xFFFFFFFF
        if result != model_duration(bits):
            raise x.EvidenceError(f"model disagreement at {bits:#018x}")
    log(f"{count} conversions, 0 model disagreements")
    for start, end in ((DURATION, 0x15EDB81), (ROUND, 0x63EFEB1)):
        body = list(x.decode_range(image, start, end))
        reached = sum(row.va in machine.seen for row in body)
        log(f"{start:#x} reached {reached}/{len(body)} instructions")


def replay():
    image = x.load_image()
    log(f"target {hashlib.sha256(image.blob).hexdigest()}")
    for slot, target in ((0x64E0F70, DURATION), (0x64E1890, ROUND), (0x64E0F78, 0x162A9A0),
                         (0x64E0AA0, 0x16290D0)):
        if image.relative().get(slot) != target:
            raise x.EvidenceError(f"RELATIVE slot moved at {slot:#x}")
    for start, end in ((0x44ACDC0, 0x44AD02C), (DURATION, 0x15EDB81), (ROUND, 0x63EFEB1),
                       (0x45578E0, 0x4557ACC), (0x162A9A0, 0x162AB02), (0x16290D0, 0x16292FC)):
        if image.exact_fde(start) != (start, end):
            raise x.EvidenceError(f"changed FDE at {start:#x}")
        offset = image.offset(start)
        log(f"{start:#x}..{end:#x} {hashlib.sha256(image.blob[offset:offset + end - start]).hexdigest()}")

    check_duration(image)
    native = Native(image)
    hooked = follower.LockupUntilRig(image)
    hits = changed = differing_inputs = 0
    print("row\tdate_raw\tsecs\tnanos")
    for index, (*case, secs, nanos) in enumerate(follower.lockup_cases(), 1):
        expected = hooked.lockup_until(*case, secs, nanos)
        date, sec, ns, called = native.expiry(case)
        if called != expected[3] or native.converted != (model_duration(case[3]) if called else None):
            raise x.EvidenceError(f"duration mismatch at input {index}")
        hits += called
        differing_inputs += int(called and native.converted != (secs, nanos))
        if (date, sec, ns) != expected[:3]:
            changed += 1
            print(f"{index}\t{date:#010x}\t{sec}\t{ns}")
    log(f"{index} inputs, {hits} hits, {index-hits} misses, {differing_inputs} different durations, {changed} different expiries")

    ties = 0
    for whole in (0, 1, 20, 3600):
        for odd in range(1, 1024, 2):
            case = epoch(whole + odd / 1024, whole % 2)
            lower = odd * 10**9 // 1024
            if native.expiry(case) != (0xF6401A, whole, lower + lower % 2, 1):
                raise x.EvidenceError(f"tie at {whole} + {odd}/1024")
            ties += 1
    edges = (-1.0, -math.inf, math.nan, math.inf, sys.float_info.max, 2.0**64)
    for value in edges:
        case = epoch(value)
        stamp = (0x11AC659, 85636, 854775807, 1) if value == 2.0**64 else (0xF6401A, 0, 0, 1)
        if native.expiry(case) != stamp or native.converted != model_duration(case[3]):
            raise x.EvidenceError(f"retry at {value}")
    log(f"{ties} exact ties, {len(edges)} retries")
    for va, old, new, value in (
        (0x44ACF17, 0x78, 0x70, 20),
        (0x15EDACF, 0xF8, 0xC0, 3 / 1024),
        (0x15EDB4F, 0xF0, 0xC0, 1 + 3 / 1024),
        (0x15ED9A5, 0x7F, 0x7E, 2.0**64),
        (0x44ACF48, 0x48, 0x40, 2.0**64),
    ):
        case = epoch(value)
        good = native.expiry(case)
        bad = Native(image, {va: new}).expiry(case)
        if image.blob[image.offset(va)] != old or good == bad:
            raise x.EvidenceError(f"ineffective control at {va:#x}")
        log(f"{va:#x} {old:02x}->{new:02x} input={value} {good} -> {bad}")


if __name__ == "__main__":
    replay()
