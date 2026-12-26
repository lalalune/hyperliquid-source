"""RE-001 #3925 supplementary, offline #115 vault FDE vectors."""
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path.cwd()
BASE = ROOT / "research/work-items/RE-001-node115-vaults-behavior-vectors"
sys.path.insert(0, str(BASE))
import verify as v
from verify import x

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
M = 2**63 - 1
MIN = -M - 1
VAULT = b"\xaa" * 20
ITER = 0x4505330
KEY = v.dist_addr


def require(test, detail):
    if not test:
        raise x.EvidenceError(str(detail))


def header(mem, addr, *words):
    for i, word in enumerate(words):
        mem.write(addr + 8*i, 8, word)


def children(mem, vault, height):
    """Height 0 or 1 is a complete set. Taller projections probe unrolled paths only."""
    count = 0
    front = x.HEAP_BASE + 0x9000

    def node(h, parent, index):
        nonlocal front, count
        ptr = front
        front += 0x148
        mem.write(ptr, 8, parent)
        mem.write(ptr + 0xe4, 2, index)
        n = 1 if h == height and h else (0 if h else 5)
        mem.write(ptr + 0xe6, 2, n)
        for i in range(n+1):
            if h:
                mem.write(ptr + 0xe8 + 8*i, 8, node(h-1, ptr, i))
            if i < n:
                count += 1
                mem.put_bytes(ptr + 8 + 20*i, KEY(count))
        return ptr

    root = node(height, 0, 0) if height >= 0 else 0
    header(mem, vault, 2, root, max(height, 0), count)
    return count


def depositors(mem, vault, entries, kind):
    """Returns the logical (key, value) pointers, independent of physical order."""
    ptr = x.HEAP_BASE + 0x5000
    parts = []
    if kind == "tree":
        require(len(entries) <= 11, "leaf capacity")
        header(mem, vault + 0x50, 2**63, ptr, 0, len(entries))
        mem.write(ptr + 0x210, 8, 0)
        mem.write(ptr + 0x2f6, 2, len(entries))
        parts = [(ptr + 0x218 + i*20, ptr+i*48) for i in range(len(entries))]
    elif kind == "empty":
        require(not entries, "empty map")
        header(mem, vault + 0x50, 2**63, 0, 0, 0)
    else:
        head = 3 if kind == "wrapped" else 1
        header(mem, vault + 0x50, 4, ptr, head, len(entries))
        for i in range(len(entries)):
            key = ptr + ((head+i) % 4)*72
            parts.append((key, key+24))
    for (key, val), (a, w, basis, net) in zip(parts, entries):
        mem.put_bytes(key, a)
        header(mem, val, w, basis, net, 0, 0, 0)
    return parts


class Parent:
    def h_amount(self, m):
        key = m.memory.bytes_at(m.regs[x.RSI], 20)
        index = 0 if key == VAULT else int.from_bytes(key, "big")
        seq = self.after if getattr(self, "debited", False) else self.before
        self.trace.append(index)
        m.regs[x.RAX] = seq[index] & v.M64

    def prepare(self, vault):
        self.trace = []
        self.n = children(self.memory, vault, self.height)
        if self.bad_length:
            self.memory.write(vault + 24, 8, self.n + 1)


class Maximum(Parent, v.MaxWithdrawableRig):
    def run(self, entry, args):
        self.prepare(args[x.RDI])
        self.memory.statics[v.LAZY_PERPS_STATE] = 1
        self.margin_users = []
        # One separator with two five-key leaves, including interior and exterior misses.
        base = x.HEAP_BASE + 0x4000
        mem = self.memory
        if self.query is None:
            depositors(mem, args[x.RDI], [], "empty")
        else:
            mem.put_bytes(args[x.RDX], KEY(self.query))
            mem.put_bytes(args[x.RDI]+0xa0, KEY(12))
            for j, numbers in enumerate(([12], range(2, 12, 2), range(14, 24, 2))):
                ptr = base + 0x360*j
                header(mem, ptr+0x210, base if j else 0)
                mem.write(ptr+0x2f4, 2, max(0, j-1))
                mem.write(ptr+0x2f6, 2, len(numbers))
                for i, k in enumerate(numbers):
                    mem.put_bytes(ptr+0x218+i*20, KEY(k))
                    header(mem, ptr+i*48, v.bits(self.share if k == self.query else 0.01), 0, 0, 0, 0, 0)
            header(mem, base+0x2f8, base+0x360, base+0x6c0)
            header(mem, args[x.RDI]+0x50, 2**63, base, 1, 11)
        return super().run(entry, args)

    def h_addr_lookup(self, m):
        m.regs[x.RAX] = 0

    def h_perps_tot(self, m):
        self.margin_users.append(hex(m.regs[x.RSI]))
        super().h_perps_tot(m)


class Distribution(Parent, v.DistributeRig):
    def run(self, entry, args):
        self.vault = args[x.RSI]
        self.prepare(self.vault)
        self.real = frozenset({ITER})
        del self.calls[ITER]
        self.memory.statics[v.DIST_LAZY_FLAG] = 1
        self.memory.write(x.HEAP_BASE+0x14a8, 8, self.global_start)
        self.fol_ptrs = depositors(self.memory, self.vault, self.entries, self.kind)
        return super().run(entry, args)

    def h_errnew(self, m):
        # Preserve the diagnostic outside the original TSV formatter, which
        # deliberately rejects a short leader balance. Inspect raw effects below.
        self.diagnostic = m.memory.read(m.regs[x.RDI], 2)

    def h_fmt(self, m):
        super().h_fmt(m)
        m.memory.write(m.regs[x.RAX], 8, 16)
        m.memory.write(m.regs[x.RAX]+8, 8, x.HEAP_BASE+0x7400)

    def step(self, row):
        if row.va == 0x44aa836:
            self.iter_done = True
        return super().step(row)


def amounts(h, own, first=0, second=0):
    return [own, first, second] + [0]*((5 if h == 0 else 11)-2) if h >= 0 else [own]


def maximum(image, h, query, own, first, second, share, *, bad=False, patches=None):
    r = Maximum(image, patches)
    r.height, r.query, r.share, r.bad_length = h, query, share, bad
    r.before = amounts(h, own, first, second)
    try:
        result = r.call_max_wd(own, True, v.bits(share), False, M)
    except x.Panicked:
        result = "panic"
    return r, dict(answer=result, lookups=r.trace, margin_users=r.margin_users, overflow=r.overflows)


def distribution(image, h, kind, post, *, bad=False, patches=None, weights=(0.25, 0.75),
                 global_start=0, commission=0.1, initial_net=12_000_000, basis=4_000_000,
                 pre=(11_000_000, 2_000_000, -1_000_000), leader=M):
    r = Distribution(image, patches)
    r.height, r.kind, r.bad_length = h, kind, bad
    r.global_start = global_start
    r.entries = [(KEY(i+101), v.bits(w), basis, initial_net) for i, w in enumerate(weights)]
    if kind == "empty":
        r.entries = []
    r.before = amounts(h, *pre)
    r.after = amounts(h, *post)
    result = r.call_dist(10_000_000, r.before[0], 12_000_000, 12_000_000,
                         v.bits(commission), r.entries, leader_wd=leader)
    if hasattr(r, "diagnostic"):
        result = (result[0], result[1], "logged", hex(r.diagnostic), r.residual_leader_debit,
                  r.distributed_usd, r.payout_transfers, r.payout_comms)
    return r, dict(answer=result, lookups=r.trace, closed=r.memory.read(r.vault+0xb4, 1),
                   counter=v.s64(r.memory.read(x.HEAP_BASE+0x14a8, 8)), overflow=r.overflows)


def checks(image):
    rows = []
    coverage = {"max_withdrawable": {}, "distribute": {}}

    def record(name, label, category, run):
        rig, output = run
        coverage[name].setdefault(category, set()).update(rig.seen)
        rows.append([label, category, output])
        return output

    for h, q, own, first, second, share, want in [
        (-1, None, 1, 0, 0, 1, 0), (0, 2, 100, 6, -2, 0.5, 52),
        (1, 12, 1_000_000_000, 20, -10, 0.5, 400_000_005),
        (1, 22, 100, 20, -10, 0.5, 55), (1, 3, 200, 0, 0, 1, 0),
        (1, 23, 200, 0, 0, 1, 0), (1, 18, M, 1, -4095, 1, 2**63-4096),
        (1, 12, M, 0, 0, -2, 0), (1, 12, MIN, 0, 0, -2, M-100_000_000),
        (8, 2, 100, 6, -2, 0.5, 52), (9, 4, 100, 6, -2, 0.5, 52),
    ]:
        case = (h, q, own, first, second, share)
        group = "projection" if h >= 8 else "fixture"
        out = record("max_withdrawable", case, group, maximum(image, *case))
        require(out["answer"] == want, (case, out, want))
        require(out["lookups"] == list(range(len(amounts(h, own)))), out)
        require(out["margin_users"] == ([] if q in (None, 3, 23) else ["0x64fda80"]), out)

    for h, kind, post, closed, extra in [
        (0, "wrapped", (1_000_000, 2_000_000, -3_000_000), 1, {}),
        (1, "tree", (0, 1, 0), 0, {}),
        (1, "plain", (M, 5, -1), 0, {"global_start": MIN}),
        (1, "empty", (0, 0, 0), 1, {}),
        (1, "tree", (0, 0, 0), 1, {"weights": [0.0, 1.0]}),
        (1, "tree", (0, 0, 0), 1, {"initial_net": MIN}),
        (1, "tree", (0, 0, 0), 1, {"weights": [1.0e15, 1.0e15], "commission": 2.0,
                                    "global_start": M}),
        (1, "tree", (0, 0, 0), 1, {"pre": [M, 5, -10]}),
        (1, "tree", (0, 0, 0), 1, {"weights": [0.75, 0.5], "leader": 2_499_999}),
        (1, "tree", (0, 0, 0), 1, {"weights": [0.75, 0.5], "leader": 2_500_000}),
        (1, "tree", (0, 0, 0), 1, {"weights": [1e15, 1.0], "commission": 0, "global_start": M}),
        (1, "tree", (0, 0, 0), 1, {"weights": [-1e15], "commission": -0.1}),
        (8, "tree", (0, 0, 0), 1, {}),
        (9, "wrapped", (0, 0, 0), 1, {}),
    ]:
        group = "projection" if h >= 8 else "fixture"
        out = record("distribute", [h, kind, post, extra], group,
                     distribution(image, h, kind, post, **extra))
        require(out["lookups"] == list(range(len(amounts(h, 0))))*2, out)
        status = "panic" if extra.get("commission") == -0.1 else "ok"
        require(out["closed"] == closed and out["answer"][0] == status, out)
        if extra.get("leader") == 2_499_999:
            require(out["answer"][1:5] == ("0x1a2", "logged", "0x34", None)
                    and out["counter"] == 2_500_000, out)
        if extra.get("leader") == 2_500_000:
            require(out["answer"][5] == "-2500000" and out["counter"] == 0, out)
        if not extra and kind != "empty":
            require(out["counter"] == 0 and out["answer"][2:5] ==
                    ("10000000", "10000000", "416666"), out)

    for name, run in [
        ("max_withdrawable", maximum(image, 0, 2, 100, 6, -2, 0.5, bad=True)),
        ("distribute", distribution(image, 0, "tree", (0, 0, 0), bad=True)),
    ]:
        out = record(name, "overstated child count", "malformed", run)
        require(out["answer"] == "panic" or out["answer"][0] == "panic", out)

    mutated = []
    for va, old, new, run, key, expect in [
        (0x44ac1de, 0x01, 0x29, lambda p: maximum(image, 0, 2, 100, 6, -2, 0.5, patches=p), "answer", 48),
        (0x44a9f32, 0x75, 0x74, lambda p: distribution(image, 1, "tree", (0, 1, 0), patches=p), "closed", 1)
    ]:
        require(image.blob[image.offset(va)] == old, hex(va))
        original, changed = run({})[1][key], run({va: new})[1][key]
        require(original != changed and changed == expect, (original, changed))
        mutated.append([hex(va), hex(old), hex(new), key, original, changed])
    return coverage, rows, mutated


EXPECTED_VERIFICATION_SHA256 = '9eec6be41843ca600ee3a0dbfa34a10bd87a8e5a197d522e4db92cec5f3643da'

def verification_exact_mismatch(content):
    return None if hashlib.sha256(content).hexdigest() == EXPECTED_VERIFICATION_SHA256 else 'verification.json'

def main():
    _packet_exact = Path(__file__).resolve().parent
    require(not verification_exact_mismatch((_packet_exact / 'verification.json').read_bytes()), 'verification.json exact mismatch')

    image = x.load_image(expected=TARGET)
    coverage, rows, mutations = checks(image)
    sections = json.loads((BASE/"verification.json").read_text())["sections"]
    metrics = {}
    for name, generate in (("max_withdrawable", v.maxwd_rows), ("distribute", v.dist_rows)):
        sec = sections[name]
        start, end = int(sec["start"], 16), int(sec["end"], 16)
        require(image.exact_fde(start) == (start, end), name)
        offset = image.offset(start)
        sha = hashlib.sha256(image.blob[offset:offset+end-start]).hexdigest()
        require(sha == sec["body_sha256"], name)
        body = {r.va for r in x.decode_range(image, start, end)}
        body -= {int(a, 16) for a in sec["unwind_landing_pad_instructions"]}
        sink = []
        original = list(generate(image, None, sink))
        require(original == (ROOT/sec["rows"]["path"]).read_text().splitlines()[1:], name)
        seen = sink[0].seen & body
        require(body - seen == {int(a, 16) for a in sec["not_executed"]}, name)
        data = dict(start=hex(start), end=hex(end), sha256=sha, baseline=len(seen),
                    denominator=len(body), original_rows=len(original))
        for category in ("fixture", "projection", "malformed"):
            new = (coverage[name][category] & body) - seen
            data[category] = dict(additional=len(new), vas=list(map(hex, sorted(new))))
            seen |= new
        data["remaining"] = list(map(hex, sorted(body-seen)))
        metrics[name] = data
    require(image.exact_fde(ITER) == (ITER, 0x4505584), "iterator")
    body = {r.va for r in x.decode_range(image, ITER, 0x4505584)}
    metrics["iterator"] = [len(coverage["distribute"]["fixture"] & body), len(body)]
    xrefs = {}
    relative = image.relative()
    for va, target in [(0x44aba41, v.MAXWD), (0x2bddda6, v.DIST), (0x54a569f, v.DIST), (0x54a62df, v.DIST)]:
        offset = image.offset(va)
        raw = image.blob[offset:offset+6]
        slot = va+6+int.from_bytes(raw[2:], "little", signed=True)
        require(raw[:2] == b"\xff\x15" and relative[slot] == target, hex(va))
        xrefs[hex(va)] = [raw.hex(), hex(slot), hex(target)]
    require(relative[0x64eaae0] == v.MAXWD, "max slot")
    print(json.dumps(dict(target=TARGET, xrefs=xrefs, coverage=metrics, rows=rows, mutations=mutations), indent=2))


if __name__ == "__main__":
    main()
