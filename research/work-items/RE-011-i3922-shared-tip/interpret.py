"""RE-011 #3922. Drive both node #115 polls through the shared state read. MIT."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

if not __debug__:
    raise SystemExit("run without -O to preserve target checks")

HERE = Path(__file__).resolve().parent
PACKETS = Path("research/work-items")
sys.path[:0] = [str(PACKETS / "RE-011-node115-fee-history-whole-future"),
                str(PACKETS / "RE-011-i3922-get-logs-scan")]
import verify as fees
import scan as logs

x = fees.x
limits = logs.limits
HOLDER = x.HEAP_BASE + 0x300000
STATE = HOLDER + 0x10
LEDGER = HOLDER + 0x10000
TIP = LEDGER + 0x39d8
LOCK = STATE + 0x6a8
CALLBACK, CLOCK = 0x2a3eb60, 0x5c842e0
READ_SITES = (0x2a3ec3d, 0x2a3ed26)
WRAPPERS = (0x2a21c70, 0x2a06710)
TAGS = ["latest", "finalized", "safe", "earliest", "pending"]
XADD = {0x2a3ec4b: "f0480fc183a8060000", 0x2a3ee16: "f0480fc101"}
CONVERT = (0x2a3ec69, 0x2a3ee84)
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def check_image(image):
    fdes = {fees.FUTURE: 0x2a21c6d, logs.POLL: 0x2a2f0c7, CALLBACK: 0x2a3f072,
            WRAPPERS[0]: 0x2a225bd, WRAPPERS[1]: 0x2a07039}
    for start, end in fdes.items():
        assert image.exact_fde(start) == (start, end)

    def read(va, count):
        pos = image.offset(va)
        return image.blob[pos:pos + count]

    for site, dest in [(0x2a1fed0, WRAPPERS[0]), (0x2a2ce79, WRAPPERS[1]),
                       (0x2a21d2d, CALLBACK), (0x2a067c5, CALLBACK)]:
        assert read(site, 5) == b"\xe8" + struct.pack("<i", dest-site-5)
    pinned = {0x2a21c84: "4c8bae d8030000", 0x2a2ce72: "498bbf d8030000",
              0x2a3ec36: "488b83 000b0000", 0x2a3ed1f: "488b83 000b0000",
              READ_SITES[0]: "4c8bb0 d8390000", READ_SITES[1]: "488b80 d8390000",
              0x2a3ebc6: "f0490fb14d00", **XADD, **{a: "f20f2a442410" for a in CONVERT}}
    for site, expected in pinned.items():
        raw = bytes.fromhex(expected)
        assert read(site, len(raw)) == raw, (hex(site), read(site, len(raw)).hex())
    print("Verified two complete poll extents, both wrappers, callback, four calls and", len(pinned), "sites")


class SharedRead:
    def connect(self):
        m = self.m
        m.calls.pop(WRAPPERS[1], None)  # replace the old getLogs head hook with target interpretation
        m.calls[CLOCK] = self.clock
        hooks = frozenset(m.slots) | frozenset(m.calls)
        assert not hooks.intersection([*WRAPPERS, CALLBACK])

        class Native:
            def __contains__(self, va):
                return va not in hooks

        m.real = Native()
        # Two local instruction forms are unsupported by the shared decoder.
        # The uncontended read has a single thread, so xadd has a unique order.
        for pc, raw in XADD.items():
            encoding = bytes.fromhex(raw)
            assert m.read_code(pc, len(encoding)) == encoding
            m.cache[pc] = x.Insn(pc, len(encoding), "xadd")
        previous = m.step

        def step(row):
            if row.va in CONVERT:
                nanos = m.memory.read(m.regs[x.RSP] + 0x10, 4)
                assert nanos < 1_000_000_000
                m.set_low(0, x.to_bits(float(nanos)))
                return row.next
            if row.va in XADD:
                dst = m.regs[x.RCX] if row.va == 0x2a3ee16 else m.regs[x.RBX] + 0x6a8
                assert dst == LOCK and m.regs[x.RAX] == fees.U64 - 15
                old = m.memory.read(dst, 8)
                assert old == 16
                m.memory.write(dst, 8, m.add_sub(old, m.regs[x.RAX], 0, 8, False))
                m.regs[x.RAX] = old
                return row.next
            if row.va == CALLBACK:
                assert m.regs[x.RDI] == STATE
            if row.va in READ_SITES:
                assert m.regs[x.RAX] == LEDGER and m.memory.read(LOCK, 8) == 16
            if row.va in (*WRAPPERS, CALLBACK, *READ_SITES):
                self.trace.append(row.va)
            return previous(row)

        m.step = step

    def install(self, context, fill, tip, timed):
        self.trace, self.nanos, self.timed = [], 0, timed
        mem = self.m.memory
        mem.write(context + 0x3d8, 8, HOLDER)
        mem.put_bytes(HOLDER, bytes([fill]) * 0xc00)
        mem.write(HOLDER + 0x160, 1, 0)  # untracked wrapper path
        mem.write(LOCK, 8, 0)
        mem.write(STATE + 0xb20, 1, 0)
        mem.write(STATE + 0x118, 8, 0)
        mem.write(STATE + 0x120, 8, 999)
        mem.write(STATE + 0x128, 4, 0 if timed else 1_000_000_000)
        mem.write(STATE + 0xb00, 8, LEDGER)
        mem.put_bytes(TIP - 8, bytes([fill]) * 24)
        mem.write(TIP, 8, tip)

    def clock(self, m):
        site = m.memory.read(m.regs[x.RSP], 8)
        if not CALLBACK < site < 0x2a3f072:
            assert isinstance(self, logs.Scan)
            return logs.Scan.clock(self, m)
        assert m.regs[x.RDI] == 1
        m.keep_rdx = True
        m.regs[x.RAX], m.regs[x.RDX] = 1000, self.nanos
        self.nanos += 100

    def check(self, expected):
        assert not self.m.memory.read(LOCK, 8)
        trace = [expected, CALLBACK, READ_SITES[self.timed]] if expected else []
        assert self.trace == trace, (self.trace, trace)
        assert self.nanos == ((400 if self.timed else 300) if expected else 0)


class History(SharedRead, fees.Run):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.connect()

    def request(self, q, fill, timed, suspend):
        blocks = [fees.block(h, 100 + h, 10, 20) for h in q["archive"]]
        tag = TAGS.index(q["selector"]) if q["selector"] in TAGS else 5
        number = int(q["selector"], 16) if tag == 5 else int.from_bytes(bytes([fill]) * 8, "little")
        case = fees.case(q["name"], q["count"], number, blocks, q.get("rewards"))
        self.fresh(case, fill, ["pending", "scan"] if suspend else ["scan"])
        self.install(fees.STORE, fill, q["tip"], timed)
        fees.put_future(self, case)
        m = self.m
        m.memory.write(fees.ST, 8, tag)
        pending = []
        while True:
            m.memory.put_bytes(fees.OUT, bytes([fill]) * 0x80)
            res = fees.call(self, fees.FUTURE, {x.RDI: fees.OUT, x.RSI: fees.ST, x.RDX: fees.CX})
            assert res["outcome"] == "ok", res
            word = m.memory.read(fees.OUT, 8)
            if word != fees.PENDING_WORD:
                break
            states = [m.memory.read(fees.ST + offset, 1) for offset in (0x2f0, 0x2e8, 0x2e0)]
            assert suspend and not pending and states == [3, 3, 3]
            pending.append(states)
            m.memory.write(TIP, 8, q["tip"] ^ 0x100)
        assert m.memory.read(fees.ST + 0x2f0, 1) == 1
        if word == fees.ERR_WORD:
            result = {"error": self.converted[-1][0]}
        else:
            assert not self.bad_frees
            result = fees.fee_history(self)
        need = tag != 5 and q["count"] and result.get("error") != 23
        self.check(WRAPPERS[0] if need else None)
        ranges = [list(struct.unpack_from("<QQ", data, 0x28)) for data, _ in self.closures]
        assert len(ranges) <= 1 and bool(pending) == (suspend and bool(ranges))
        return dict(result=result, ranges=ranges, pending=pending)


class LogScan(SharedRead, logs.Scan):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.connect()
        run = self.m.run

        def resumed(entry, args, *rest):
            while True:
                value = run(entry, args, *rest)
                if entry != logs.POLL or self.m.memory.read(limits.OUT, 8) != 4:
                    return value
                states = [self.m.memory.read(limits.STATE + offset, 1) for offset in (0x790, 0x581)]
                assert states in ([3, 3], [3, 4]) and len(self.pending) < 8
                self.pending.append(states)
                self.m.memory.write(TIP, 8, self.case["tip"] ^ 0x100)

        self.m.run = resumed

    def lookup(self, m):
        self.install(limits.CTX, self.fill, self.case["tip"], self.request_timed)
        super().lookup(m)

    def permit(self, m):
        if self.suspend and not self.pending:
            m.memory.write(m.regs[x.RDI], 1, 0x29)
            return
        super().permit(m)

    def store_range(self, m):
        lo = m.memory.read(m.regs[x.RSI] + 0xd0, 8)
        if self.suspend and lo not in self.suspended:
            self.suspended.add(lo)
            m.memory.write(m.regs[x.RDI], 1, 0x29)
            return
        super().store_range(m)

    def request(self, q, fill, timed, suspend):
        self.fill, self.request_timed, self.suspend = fill, timed, suspend
        self.pending, self.suspended = [], set()
        blocks = {str(n): {"receipts": [[{"address": 1}]]} for n in q["archive"]}
        result = self.run(dict(q, blocks=blocks, permit="acquired"))
        self.check(WRAPPERS[1])
        if result["outcome"] == "logs":
            value = {"heights": [log["block_number"] for log in result["logs"]]}
        else:
            assert result["outcome"] == "error", result
            value = {"code": result["code"], "message": result["message"]}
        stages = [[3, 3]] * result["permit_polls"] + [[3, 4]] * len(result["chunks"])
        assert self.pending == (stages if suspend else [])
        return dict(result=value, ranges=result["chunks"], pending=self.pending,
                    released=result["released"], charge=result["charge"])


def cases():
    def fee(name, tip, selector, count=2, **extra):
        return dict(name=name, method="eth_feeHistory", tip=tip, selector=selector, count=count, **extra)

    def scan(name, tip, start=None, end=None):
        return {"name": name, "method": "eth_getLogs", "tip": tip, "from": start, "to": end}

    cases = [fee("fee-" + name, 12, name) for name in TAGS]
    cases += [
        fee("fee-archive-behind", 16, "latest"),
        fee("fee-genesis", 0, "earliest", 4),
        fee("fee-explicit-ahead", 12, "0xf"),
        fee("fee-no-tip", fees.U64, "0x4"),
        fee("fee-overflow", fees.U64, "safe"),
        fee("fee-pending-one", 12, "pending", 1),
        fee("fee-pending-capped", 12, "pending", 7, rewards=[]),
        fee("fee-invalid-rewards", 12, "latest", 1, rewards=[50, 10]),
        fee("fee-zero", 12, "pending", 0, rewards=[50, 10]),
        scan("logs-default", 12),
        scan("logs-last-two", 12, 11, "latest"),
        scan("logs-archive-behind", 16, "safe", "finalized"),
        scan("logs-explicit-ahead", 12, 14, 15),
        scan("logs-chunks", 12, 0, "safe"),
        scan("logs-permit-edge", 12, 7, "latest"),
        scan("logs-no-permit-edge", 12, 8, "latest"),
        scan("logs-reversed", 12, 13, "latest"),
        scan("logs-earliest", 12, "earliest", 1),
        scan("logs-pending", 12, "pending", "latest"),
    ]
    return [dict(q, archive=list(range(16))) for q in cases]


def request_json(q):
    if q["method"] == "eth_feeHistory":
        params = [hex(q["count"]), q["selector"]]
        if "rewards" in q:
            params.append(q["rewards"])
    else:
        params = [{k + "Block": hex(q[k]) if isinstance(q[k], int) else q[k]
                   for k in ("from", "to") if q[k] is not None}]
    return dict(jsonrpc="2.0", id=7, method=q["method"], params=params)


def controls(image, samples):
    def reject(index, patches, timed=False):
        q, reference = cases()[index], samples[index]
        runner = History if q["method"] == "eth_feeHistory" else LogScan
        result = runner(image, patches).request(q, 0x5a, timed, True)
        assert result["result"] != reference["result"], (q["name"], patches)
        print("Rejected", q["name"], "mutation", {hex(k): hex(v) for k, v in patches.items()})

    for i in (0, 14):
        for timed, site in enumerate(READ_SITES):
            reject(i, {site + 3: 0xd0}, bool(timed))  # adjacent stored word
    reject(11, {0x2a1feba + 3: 0xfe})  # pending subtracts two after cap
    reject(18, {0x2a2dbb5 + 3: 3})  # omit the fifth height of each chunk


def main():
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("--write", action="store_true")
    opts = args.parse_args()
    blob = Path("artifacts/node/115/hl-node").read_bytes()
    assert hashlib.sha256(blob).hexdigest() == DIGEST
    print("Linux x86-64 node #115", DIGEST, "Python", sys.version.split()[0])
    image = x.Image(blob)
    check_image(image)
    h, s = History(image), LogScan(image)
    samples = []
    for q in cases():
        run = h if q["method"] == "eth_feeHistory" else s
        reference = run.request(q, 0x5a, False, True)
        trace = run.trace
        for timed, fill, suspend in [(True, 0xc3, True), (False, 0xc3, False), (True, 0x5a, False)]:
            other = run.request(q, fill, timed, suspend)
            assert other == (reference if suspend else dict(reference, pending=[])), q["name"]
        samples.append(dict(name=q["name"], archive=q["archive"], tip=q["tip"],
                            request=request_json(q), reads=[hex(a) for a in trace], **reference))
        result = reference["result"]
        summary = result.get("base", result.get("heights", result))
        print(q["name"], "tip", q["tip"], "ranges", reference["ranges"],
              "pending", reference["pending"], "value", summary)
    controls(image, samples)
    output = "".join(json.dumps(r, sort_keys=True, separators=(",", ":")) + "\n" for r in samples)
    dest = HERE / "vectors.jsonl"
    if opts.write:
        dest.write_text(output)
    assert dest.read_text() == output
    print(len(samples), "requests across four schedules", sum(len(v["pending"]) for v in samples),
          "suspensions per suspended pass")
    print("vectors sha256", hashlib.sha256(output.encode()).hexdigest())


if __name__ == "__main__":
    main()
