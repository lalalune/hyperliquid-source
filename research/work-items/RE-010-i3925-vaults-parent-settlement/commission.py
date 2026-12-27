"""Read the leader delta and stored net separately after promotion on node #115."""
from delta_tree import Distribution, AMOUNT, read_map, p, v, x

LOOKUPS = {v.FN_DIST_FOL_GET, v.FN_DIST_DMAP_GET, 0x45578e0}
LEADER = bytes([0xbb])*20


class Paid(Distribution):
    def prepare_map(self):
        super().prepare_map()
        self.real |= LOOKUPS
        for va in LOOKUPS:
            self.calls.pop(va, None)


def case(image, count, paid, patches=None):
    r = Paid(image, patches)
    r.height, r.kind, r.bad_length, r.global_start = -1, "plain", False, 0
    r.before, r.after = [20_000_000], [20_000_000 - AMOUNT]
    keys = [p.KEY(i+1) for i in range(count-1)] + [LEADER]
    # Total weight is deliberately 5/4 to force an over-allocation.
    r.entries = [(k, v.bits(1.25/count), 0, 0) for k in keys]
    gross = 5 * AMOUNT // (4 * count)
    fee = gross // 8
    credit = gross - fee
    deficit = count * gross - AMOUNT
    balance = deficit if paid else deficit - 1
    outcome = r.call_dist(AMOUNT, r.before[0], AMOUNT, AMOUNT, v.bits(0.125), r.entries, leader_wd=balance)
    p.require(outcome[:2] == ("ok", "0x1a2"), outcome)
    tree, result = read_map(r.memory)
    p.require(tree == (count == 64), "promotion")
    p.require((r.seen & LOOKUPS) == (LOOKUPS if paid else set()), "leader lookup")
    expected = dict.fromkeys(keys, credit)
    expected[p.VAULT] = -AMOUNT
    expected[LEADER] += fee * count - (deficit if paid else 0)
    p.require(result == expected, "leader delta")
    aggregate = v.s64(r.memory.read(x.HEAP_BASE+0x14a8, 8))
    p.require(aggregate == sum(result.values()) == (0 if paid else deficit), "aggregate")
    nets = [v.s64(r.memory.read(ptr+16, 8)) for _, ptr in r.fol_ptrs]
    p.require(nets == [-credit]*(count-1) + [-credit - (deficit if paid else 0)], "leader net")
    print(count, "tree" if tree else "ring", balance, deficit, credit, fee, result[LEADER], nets[-1], aggregate)


if __name__ == "__main__":
    image = x.load_image(expected=p.TARGET)
    print(p.TARGET)
    for start in sorted(LOOKUPS):
        print("lookup", *map(hex, image.exact_fde(start)))
    print("followers map available deficit credit fee leader_delta leader_net aggregate")
    for count in (63, 64):
        for paid in (False, True):
            case(image, count, paid)
        for pc, reason in ((0x44aaa7b, "leader delta"), (0x44aaaf7, "leader net")):
            p.require(image.blob[image.offset(pc)] == 0x29, "expected SUB")
            try:
                case(image, count, True, {pc: 0x01})
            except x.EvidenceError as exc:
                p.require(str(exc) == reason, str(exc))
            else:
                raise ValueError("accepted ADD in place of SUB")
    print("four independent SUB to ADD controls rejected")
