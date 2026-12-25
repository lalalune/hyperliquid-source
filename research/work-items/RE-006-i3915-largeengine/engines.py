"""RE-006 #3915. Compare whole placements and ordered in-call observations."""
from collections import Counter
import sys

from common import (
    COPY_LENGTHS, FILL_COPIES, HERE, LargePerp, LargeSpot, PERP, PHASES, SPOT, SHA,
    World, cr, digest, image, require, s, save, v, x,
)


def trace_type(base, index):
    copies = dict(zip(FILL_COPIES[index], COPY_LENGTHS, strict=True))
    at = {starts[index]: name for name, starts in PHASES.items()}
    other = {a for starts in PHASES.values() for a in starts} - set(at)

    class Observed(base):
        def __init__(self, *args):
            super().__init__(*args)
            self.events_seen = []
            self.edges = Counter()
            self.absent_cursor = Counter()

        def transact(self, op):
            self.events_seen.append(("op", op))
            return super().transact(op)

        def step(self, row):
            # At entries, read values only. No patching of interpreter state.
            role = at.get(row.va)
            if role:
                regs = self.regs
                fields = ()
                if role in ("perp", "spot"):
                    order = regs[x.RDX]
                    fields = (self.name(self.b(order + 0xc8, 20)), self.q(order + 0x48),
                              self.q(order + 0x90), self.q(order + 8),
                              self.u(order + 0xb2, 1), self.u(order + 0xdc, 1))
                elif role == "add":
                    require(regs[x.RDX] == self.S, "wrong exchange in add")
                    fields = (self.name(self.b(regs[x.RDI], 20)), regs[x.RSI])
                elif role.endswith("-remove"):
                    require(regs[x.RDI] == self.S, "wrong exchange in removal")
                    fields = (self.name(self.b(regs[x.RSI], 20)), regs[x.RDX], regs[x.RCX])
                elif role.endswith("-link"):
                    require(regs[x.R8] == self.B + 0x118, "book total pointer")
                    tag = self.u(regs[x.R9] + 0x20, 1)
                    cursor = self.q(regs[x.R9] + 0x28)
                    if not tag:
                        self.absent_cursor[hex(cursor)] += 1
                    fields = (self.q(regs[x.RSP] + 8), tag, cursor if tag else None)
                self.events_seen.append((role, *fields))
            if row.op in ("call", "calli"):
                require(row.target not in other or row.op != "call", "cross-specialization call")
            if row.op == "calli" and row.va in copies:
                require(self.get(row.a, 8) == 0x64df508, "wrong memcpy slot")
                require(self.regs[x.RDX] == copies[row.va], "wrong copy size")
                self.events_seen.append(("spot-copy", copies[row.va]))
            target = super().step(row)
            if row.op in ("jcc", "call", "calli", "jmpi") and (
                    PERP[index] <= row.va < self.image.fde_ends[PERP[index]]
                    or SPOT[index] <= row.va < self.image.fde_ends[SPOT[index]]):
                self.edges[(row.va, target)] += 1
            return target

    return Observed


def run_family(im, name, cases, vector, runner, kinds, engines, op_index):
    blocks = cr.blocks(vector.read_text().splitlines())
    ref = []
    record = {"vectors": digest(vector.read_bytes()), "sequences": len(cases),
              "ops": sum(len(c[op_index]) for c in cases), "lines": sum(map(len, blocks)),
              "engines": {}}
    for index, (base, entry) in enumerate(zip(kinds, engines, strict=True)):
        kind = trace_type(base, index)
        fdes = set()
        hit = set()
        steps = 0
        stubs = Counter()
        events = []
        edges = Counter()
        absent = Counter()
        for case, want in zip(cases, blocks, strict=True):
            w, lines, *_ = runner(im, case, kind=kind)
            require(lines == want, f"{entry:#x} {case[0]} lines differ")
            require(not w.logs, "unexpected diagnostic")
            steps += w.steps
            hit |= w.seen
            fdes |= w.real.hit
            stubs.update(w.stubbed)
            edges.update(w.edges)
            absent.update(w.absent_cursor)
            events.extend([("case", case[0]), *w.events_seen])
        require(hit.intersection(PERP + SPOT) == {entry}, f"{entry:#x} entry isolation")
        if not ref:
            ref = events
        if events != ref:
            i = next((k for k, (p, q) in enumerate(zip(ref, events)) if p != q), min(len(ref), len(events)))
            raise ValueError(f"{name} {entry:#x} event {i}: {ref[max(i-4,0):i+3]} vs {events[max(i-4,0):i+3]}")
        counts = Counter(e[0] for e in events)
        require(counts["op"] == record["ops"], "operation count")
        require(counts["add"] and counts[name + "-remove"] and counts[name + "-link"], "paths")
        addresses = sorted(p for p in hit if entry <= p < im.fde_ends[entry])
        if name == "spot":
            require(set(FILL_COPIES[index]) <= hit, "unobserved spot copies")
        controls = {}
        for code in ("add", name + "-remove"):
            controls[code] = dict(sorted(Counter(str(e[-1]) for e in events if e[0] == code).items()))
        rec = {
            "wrapper": hex(base.ENTRY), "instructions": steps, "callee_starts": len(fdes),
            "interpreted_callees": [hex(a) for a in sorted(fdes)], "stubs": dict(stubs),
            "unique_engine_instructions": len(addresses),
            "engine_sites_sha256": digest("".join(f"{p:x}\n" for p in addresses).encode()),
            "edge_counts": {f"{a:x}>{b:x}": n for (a, b), n in sorted(edges.items())},
            "absent_cursor_payloads": dict(absent),
            "ordered_events": dict(counts), "codes": controls,
            "event_sha256": digest("".join(f"{e!r}\n" for e in events).encode()),
        }
        record["engines"][hex(entry)] = rec
        print(name, hex(entry), steps, "instructions", len(addresses), "engine sites",
              len(fdes), "callees", len(events), "observations", rec["event_sha256"], flush=True)
    print(name, record["sequences"], record["ops"], record["lines"], "lines", record["vectors"],
          dict(sorted(counts.items())), controls)
    return record


def main():
    im = image()
    print(HERE.name, SHA, sys.version.split()[0])
    p = run_family(im, "perp", list(v.scenarios.all_scenarios()), v.VECTORS, v.run,
                   (LargePerp, World, cr.Copy), PERP, 2)
    q = run_family(im, "spot", s.scenarios(), s.VECTORS, s.run,
                   (LargeSpot, s.Spot, s.SpotCopy), SPOT, 3)
    save("engines.json", {"sha256": SHA, "perp": p, "spot": q})


if __name__ == "__main__":
    main()
