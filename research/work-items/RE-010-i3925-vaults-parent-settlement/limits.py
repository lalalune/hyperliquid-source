"""RE-010 #3925. Follow the two checked additions and the leader's net in #115."""
from commission import AMOUNT, LEADER, Paid, p, read_map, v, x

MAX = (1 << 63) - 1
TOTAL = 10_000_000_000


def run(image, count, initial, patches=None):
    rig = Paid(image, patches)
    rig.height, rig.kind, rig.bad_length, rig.global_start = -1, "plain", False, initial
    rig.before, rig.after = [TOTAL], [TOTAL - AMOUNT]
    keys = [p.KEY(i + 1) for i in range(count - 1)] + [LEADER]
    weight, commission = (.5, 2.) if count == 2 else (1e14, .125)
    rig.entries = [(key, v.bits(weight), 0, 0) for key in keys]
    result = rig.call_dist(AMOUNT, TOTAL, AMOUNT, AMOUNT, v.bits(commission), rig.entries, leader_wd=MAX)
    p.require(result[:2] == ("ok", "0x1a2"), result)
    tree, deltas = read_map(rig.memory)
    p.require(not tree and set(deltas) == {*keys, p.VAULT}, "unexpected map")
    net = [v.s64(rig.memory.read(ptr + 16, 8)) for _, ptr in rig.fol_ptrs]
    total = v.s64(rig.memory.read(x.HEAP_BASE + 0x14a8, 8))
    return [deltas[k] for k in keys + [p.VAULT]], net, total, rig.seen


def control(image, count, initial, pc, index):
    # Invert CMOVNO to CMOVO in the overflow tail, selecting the wrapped sum.
    p.require(image.blob[image.offset(pc)] == 0x41, "cmovno opcode")
    normal = run(image, count, initial)
    altered = run(image, count, initial, {pc: 0x40})
    p.require(pc - 2 in altered[-1] and altered[index] != normal[index], "undetected change")
    print(hex(pc), "inverted condition rejected", altered[index])


if __name__ == "__main__":
    image = x.load_image(expected=p.TARGET)
    print(p.TARGET)
    for headroom in (10_000_001, 10_000_000, 9_999_999):
        delta, net, total, seen = run(image, 2, MAX - headroom)
        p.require(delta == [-5_000_000, 15_000_000, -10_000_000], "signed deltas")
        p.require(net == [5_000_000, 5_000_000], "follower net")
        p.require(total == min(MAX, MAX - headroom + 10_000_000), "final counter")
        p.require((0x44aabdb in seen) == (headroom < 10_000_000), "counter overflow branch")
        print("headroom", headroom, delta, net, total, "overflow", 0x44aabdb in seen)
    delta, net, total, seen = run(image, 3, 0)
    credit = MAX - (1 << 60)
    p.require({0x44aa74f, 0x44aaba8} <= seen, "leader overflows")
    p.require(delta == [credit, credit, AMOUNT, -AMOUNT], "leader delta")
    p.require(net == [-credit, -credit, -1-MAX] and total == AMOUNT, "net and counter")
    print("large shares", delta, net, total)
    control(image, 2, MAX - 9_999_999, 0x44aac00, 2)
    control(image, 3, 0, 0x44aa774, 0)
