"""Offline, whole-call node #115 linked perpetual modifications. Run at repository root."""
import argparse
import collections
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(Path("research/work-items/RE-008-i3919-order-batch-emulation-115").resolve()))
import verify as base
from verify import CLOID_1, CLOID_2, CLOID_3, lim, trig, require, x

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXTRA_FDES = {
    0x58E2A80: 0x58E36C0,  # nonrecursive removal
    0x58F87F0: 0x58F8D2E,  # live replacement
    0x58EC190: 0x58EC477,  # child presence
    0x58ED7A0: 0x58ED8BE,  # rejected replacement
    0x593A7A0: 0x593B2E3,  # journal
}


# E8 call instruction VAs and absolute destinations, verified before replay.
CALLS = {
    0x555D66F: 0x58F9900,
    0x555DCE0: 0x58E2A80,
    0x555DD26: 0x593A7A0,
    0x555DF7A: 0x5593810,
    0x555E0D9: 0x58F87F0,
    0x555E1F0: 0x58ED7A0,
    0x555E226: 0x593A7A0,
    0x58ED7FB: 0x58E0280,
    0x58F8893: 0x58EC190,
    0x58F88F1: 0x58EC190,
    0x58F8969: 0x58EDB20,
    0x58F8C43: 0x58E48E0,
    0x58F8C6E: 0x58EDB20,
}


def batch(*rows, user="A", grouping="na"):
    return dict(op="batch", user=user, grouping=grouping, bid=0, rows=list(rows))


def modify(oid, row, always=False):
    return dict(op="modify", user="A", target=oid, row=row, always=always)


def cancel(oid):
    return dict(op="cancel", user="A", oid=oid)


def scenarios():
    parent = lim(0, 50000, 300, cloid=CLOID_1)
    take = trig(1, 55000, 300, 55000, cloid=CLOID_2)
    stop = trig(1, 45000, 300, 45000, trigger_kind=1, cloid=CLOID_3)
    group = batch(parent, take, stop, grouping="normalTpsl")
    pair = batch(trig(1, 55000, 0, 55000), trig(1, 45000, 0, 45000, trigger_kind=1),
                 grouping="positionTpsl")
    offer = batch(lim(1, 50100, 300), user="B")
    cap = dict(op="set_opened", user="A", count=1001)
    return {
        "rest": [group, modify(100, lim(0, 49900, 350)), cancel(103)],
        "partial": [group, offer, modify(100, lim(0, 50100, 550), True), cancel(104)],
        "full": [group, offer, modify(100, lim(0, 50100, 300), True), cancel(101)],
        "post_only": [group, offer, modify(100, lim(0, 50100, 550))],
        "low_notional": [group, modify(100, lim(0, 49900, 10))],
        "risk": [group, dict(op="set_cash", user="A", cash=10), modify(100, lim(0, 49900, 350))],
        "ioc": [group, modify(100, lim(0, 49900, 350, tif=1)),
                modify(100, lim(0, 49900, 350, tif=1), True)],
        "child_restrictions": [group, modify(101, trig(0, 56000, 300, 56000)),
                               modify(101, trig(1, 56000, 300, 55500, reduce_only=False), True),
                               modify(101, lim(1, 56000, 300, reduce_only=True), True), cancel(100)],
        "child_cloids": [group, modify(CLOID_2, trig(1, 56000, 350, 55500, cloid=CLOID_2)),
                         modify(CLOID_3, trig(1, 45500, 300, 45500, trigger_kind=1)), cancel(100)],
        "child_cap": [group, cap, modify(101, trig(1, 55500, 300, 55500)), cancel(100)],
        "peer_cap": [pair, cap, modify(100, trig(1, 55500, 300, 55500))],
        "peer_only": [pair, modify(100, trig(1, 55500, 0, 55500)), cancel(101)],
        "peer_limit_failure": [pair, modify(100, lim(1, 55500, 300, reduce_only=True), True)],
        "peer_rest": [batch(lim(1, 50000, 300), user="B"), batch(lim(0, 50000, 300)), pair,
                      modify(102, lim(1, 51000, 300, reduce_only=True), True),
                      modify(104, trig(1, 55500, 300, 55500), True)],
        "one_child": [group, cancel(101), modify(100, lim(0, 49600, 300)), cancel(103)],
        "stored_parent": [group, modify(CLOID_1, trig(0, 45000, 300, 45000, reduce_only=False), True),
                          modify(103, lim(0, 49000, 300), True), cancel(104)],
        "mixed": [group, modify(101, trig(1, 56000, 0, 55500)), modify(100, lim(0, 49900, 400)),
                  modify(103, trig(1, 54000, 300, 54000, trigger_kind=1)), cancel(104)],
        # A is short 300. Closing exactly 300 cancels both detached reduce-only children
        # during the match, leaving the replacement with 200 resting and no children.
        "flat": [batch(lim(0, 50000, 300), user="B"), batch(lim(1, 50000, 300)), group, offer,
                 modify(102, lim(0, 50100, 500), True)],
        # The remainder has already claimed the first child's client ID.
        "flat_reuse": [batch(lim(0, 50000, 300), user="B"), batch(lim(1, 50000, 300)),
                       group, offer, modify(102, lim(0, 50100, 500, cloid=CLOID_2), True)],
    }


class LinkedWorld(base.OrderBatchWorld):
    """Read-only taps in the modify call. All original steps still run."""

    def run_modify(self, *args):
        self.trace = []
        reply = super().run_modify(*args)
        self.traces.append(self.trace)
        self.trace = None
        return reply

    def step(self, row):
        if self.trace is not None:
            r = self.regs
            if row.va in (0x58F9900, 0x58E2A80, 0x5593810, 0x58F87F0, 0x58ED7A0):
                self.trace.append([hex(row.va)])
            if row.va in (0x58F8898, 0x58F88F6):
                self.trace.append([hex(row.va), r[x.RDX] & 255])
            if row.va == 0x58ED7FB:
                self.trace.append([hex(row.va), r[x.RDX], r[x.R9] & 255])
            if row.va in (0x555DD26, 0x555E226):
                vec = r[x.RDI]
                ptr, n = self.q(vec + 8), self.q(vec + 16)
                require(n <= self.q(vec), "invalid journal")
                journal = []
                for i in range(n):
                    event = ptr + 0x2B8 * i
                    tag = self.q(event)
                    if tag == 2:
                        journal.append([tag, self.q(event + 8), self.q(event + 48)])
                    elif tag == 3 and self.q(event + 8) == base.LIMIT:
                        d = event + 16
                        journal.append([tag, self.u(d + 0x100, 1), self.q(d + 0x70)])
                    else:
                        journal.append([tag])
                self.trace.append([hex(row.va), journal])
        return super().step(row)


def replay(image, got, name, ops, patches=None):
    world = LinkedWorld(image, got, patches=patches)
    world.trace, world.traces = None, []
    users = ["A", "B"]
    world.build(users)
    rows = []
    for op in ops:
        kind = op["op"]
        if kind == "set_opened":
            world.set_opened(op["user"], op["count"])
            rows.append(op)
            continue
        if kind == "set_cash":
            world.set_cash(op["user"], op["cash"])
            rows.append(op)
            continue
        if kind == "batch":
            out = dict(items=world.run_batch(op["user"], op["grouping"], op["bid"], op["rows"]))
        elif kind == "modify":
            out = dict(reply=world.run_modify(op["user"], op["target"], op["row"], op["always"]))
            out["removals"] = [
                event for entry in world.traces[-1] if entry[0] in ("0x555dd26", "0x555e226")
                for event in entry[1]
            ]
        elif kind == "cancel":
            out = dict(code=world.run_cancel(op["user"], op["oid"]))
        else:
            raise ValueError(kind)
        rows.append(dict(op, expected=dict(out, state=world.snapshot())))
    record = dict(scenario=name, users=users, ops=rows, cash=100_000_000, hype_balance=100_000_000_000,
                  priority_alo=False, halted=False, activated=True, oracle_px=50_000)
    return record, world


# Guard changes in interpreter memory only. Require a different reply or state.
MUTANTS = (
    ("allow_limit_child", "child_restrictions", 0x58F9F0C, 0x75, 0xEB),
    ("skip_relink", "rest", 0x555E094, 0x74, 0x75),
    ("skip_cleanup", "risk", 0x555E1AA, 0x74, 0x75),
    ("skip_child_loop", "low_notional", 0x58ED7CB, 0x74, 0x75),
    ("child_status", "risk", 0x58ED7F7, 0x02, 0x03),
    ("skip_parent", "child_cloids", 0x58F8922, 0x75, 0x74),
    ("skip_peer", "peer_only", 0x58F8974, 0x84, 0x85),
    ("retain_absent", "flat", 0x58F889B, 0x74, 0x75),
)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = x.load_image(expected=DIGEST)
    print(f"RE-010-i3919-pair23-A-exchange target={DIGEST}")
    base.verify_fdes_and_table(image)
    for start, end in EXTRA_FDES.items():
        require(image.exact_fde(start) == (start, end), f"FDE mismatch {start:#x}")
    for va, target in CALLS.items():
        raw = base.image_bytes(image, va, 5)
        require(raw[0] == 0xE8 and va + 5 + int.from_bytes(raw[1:], "little", signed=True) == target,
                f"bad direct call at {va:#x}")
        print(f"{va:#x} {raw.hex()} call {target:#x}")
    got = base.dynamic_imports(image)
    cases = scenarios()
    vectors, traces = {}, {}
    steps, calls, hits = 0, collections.Counter(), set()
    for name, ops in cases.items():
        result, world = replay(image, got, name, ops)
        vectors[name] = result
        traces[name] = world.traces
        hits.update(world.real.hit)
        steps += world.steps
        calls.update(op["op"] for op in ops)
        print(f"{name} steps={world.steps} modify={len(world.traces)}")
    require(EXTRA_FDES.keys() <= hits, "expected helper not called")
    for name, case, va, before, after in MUTANTS:
        require(base.image_bytes(image, va, 1) == bytes([before]), f"bad original {va:#x}")
        changed, _ = replay(image, got, case, cases[case], {va: after})
        require(changed != vectors[case], f"surviving ELF mutant {name}")
        if name == "child_status":
            first = changed["ops"][-1]["expected"]
            clean = vectors[case]["ops"][-1]["expected"]
            require(first["state"] == clean["state"] and first["reply"] == clean["reply"] and
                    first["removals"] != clean["removals"], "expected isolated journal difference")
        print(f"rejected {name} {va:#x} {before:02x}->{after:02x} different output")
    raw = "".join(json.dumps(v, sort_keys=True, separators=(",", ":")) + "\n" for v in vectors.values())
    summary = dict(target=DIGEST, scenarios=len(cases), operations=dict(calls), steps=steps,
                   modify_traces=traces, vectors_sha256=hashlib.sha256(raw.encode()).hexdigest())
    for filename, data in (("vectors.jsonl", raw), ("trace.json", json.dumps(summary, indent=2, sort_keys=True) + "\n")):
        path = HERE / filename
        if args.write:
            path.write_bytes(data.encode())
        require(path.read_bytes() == data.encode(), f"drift in {filename}")
    print(f"verified scenarios={len(cases)} {dict(calls)} steps={steps} vectors={summary['vectors_sha256']}")


if __name__ == "__main__":
    main()
