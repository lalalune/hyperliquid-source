"""Trace #115 cleanup after a supplied unwind at an actual worker call.

The exception provider is synthetic. No Rust unwinder or operating system
handler is invoked. Only transfers specified by the worker LSDA are used.
"""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from interpret import FRAME, OBJECTS, OWNER, POLL, Stopped, Worker, demand, key, x
from vectors import CLOSED, PENDING, cases, image_checks, line
import unwind_compare_115 as elf

PAIR, PAYLOAD, RESUME = 0x4F33710, 0x4F33DA0, 0x63F0A50
EXCEPTION = x.HEAP_BASE + 0x2F00
RECEIVE, WRITE = 0x4FAFAB4, 0x4FAFC80
PRE_TRANSFER = (0x4FAFB9D, 0x4FAFBAC, 0x4FAFBD7, 0x4FAFBF4, WRITE,
                0x4FAFEAC, 0x4FAFEC0, 0x4FAFECD)
POST_TRANSFER = (0x4FAFD20, 0x4FAFD99)
FINISH = (0x4FAFE13, 0x4FAFE26, 0x4FAFE3A, 0x4FAFE51)


class Exit(Exception):
    pass


class WithUnwind(x.Machine):
    def __init__(self, image, patches):
        super().__init__(image, patches)
        frame = elf.Image(image.blob).frame(POLL)
        demand(frame["filters"] == {1: (-1,)} and len(frame["sites"]) == 20, "worker LSDA")
        self.sites = frame["sites"]
        self.faults = []
        self.edges = []

    def step(self, row):
        if not self.faults or row.va != self.faults[0]:
            return super().step(row)
        demand(row.op in ("call", "calli"), "not an invoke")
        # Dispatch for the last byte of the throwing call. The model is at
        # its caller's stack depth because we have not entered the callee.
        pc = row.next - 1 - POLL
        (pad, action), = [(p, a) for lo, n, p, a in self.sites if lo <= pc < lo+n]
        demand(pad and action == int(bool(self.edges)), "wrong cleanup action")
        self.edges.append((self.faults.pop(0), pad+POLL))
        self.stub(lambda _: None)
        self.regs[x.RAX] = EXCEPTION
        self.regs[x.RDX] = 0
        return POLL + pad


class Failure(Worker):
    machine = WithUnwind

    def __init__(self, image):
        super().__init__(image)
        demand(image.exact_fde(PAIR) == (PAIR, PAIR+103), "store pair extent")
        self.m.real |= {PAIR}
        self.m.calls.update({PAYLOAD: self.discard, RESUME: self.resume})
        demand(image.relative()[0x64DF4C0] == 0x1680CAB, "panic_in_cleanup")
        self.mem.statics[0x64DF4C0] = 0x1680CAB
        self.m.slots[0x1680CAB] = self.double_panic

    def discard(self, m):
        tag, ident, token, _ = self.current
        p = m.regs[x.RDI]
        demand(self.mem.read(p, 1) == tag and self.mem.bytes_at(p+1, 32) == key(ident)
               and self.mem.read(p+40, 8) == token, "unapplied payload")
        self.events.append(("discard", tag))
        self.current = None

    def resume(self, m):
        demand(m.regs[x.RDI] == EXCEPTION and self.mem.read(FRAME+128, 1) == 2,
               "exception or poison state")
        raise Exit("resume")

    def double_panic(self, m):
        raise Exit("panic_in_cleanup")

    def run_case(self, site, tag=1, again=None, contended=False):
        self.reset(cold=True, contended=contended, refs=1)
        self.m.edges = []
        self.m.faults = [site] + ([again] if again else [])
        inputs = [CLOSED] if site in FINISH else [(tag, 7, 0), CLOSED]
        try:
            self.poll(inputs)
        except Exit as end:
            demand(not self.m.faults, "fault not reached")
            demand(end.args == (("panic_in_cleanup",) if again else ("resume",)), "wrong exit")
        else:
            raise ValueError("unexpected normal return")
        if not again:
            drops = [e[1] for e in self.events if e[0] == "discard"]
            demand(drops == ([tag] if site in PRE_TRANSFER else []), "ownership at failure")
            # A failure inside the receiver destructor transfers responsibility
            # to that destructor. Its internal releases are outside this run.
            live = [self.mem.read(p, 8) for p in OBJECTS]
            demand(live == ([1, 1, 0, 0, 0] if site == FINISH[0] else [0]*5), "Arc releases")
            if site == RECEIVE:
                demand([self.mem.read(FRAME+i, 1) for i in (112, 120)] == [2, 2], "nested poison")
            if site == WRITE:
                demand(self.mem.read(OWNER+16, 1) == 0, "unlock on failed report")
        return self.m.edges, self.events



SECOND = ((FINISH[1], 0x4FAFF0F), (FINISH[0], 0x4FAFF24),
          (FINISH[0], 0x4FAFF37), (WRITE, 0x4FAFF58),
          (WRITE, 0x4FAFF82), (WRITE, 0x4FAFF8A),
          (WRITE, 0x4FAFF93), (WRITE, 0x4FAFFA6))


def saved_states(w):
    """Raw state controls only. Never manufacture a damaged Rust future."""
    seen = set()
    for field, loc in ((128, 0x649FA88), (120, 0x649FF28), (112, 0x649FC60)):
        for state in (0, 1, 2, 3):
            w.reset()
            w.m.edges, w.m.faults = [], []
            w.poll([PENDING])
            w.mem.write(FRAME+field, 1, state)
            try:
                status, words, _ = w.poll([PENDING])
            except Stopped as error:
                demand(state in (1, 2) and error.args == (0x1681E60 if state == 1 else 0x1681E80, loc),
                       "wrong resume panic or Location")
            else:
                demand(state in (0, 3) and status == 1 and words == (3, 3, 3), "re-entry")
            seen.update(w.m.seen)
    # If these panic helpers unwind, the nested states also select landing pads.
    for field, call in ((120, 0x4FAFA5D), (112, 0x4FAFA7B)):
        w.reset()
        w.m.edges, w.m.faults = [], []
        w.poll([PENDING])
        w.mem.write(FRAME+field, 1, 1)
        w.m.faults = [call]
        try:
            w.poll([PENDING])
        except Exit as end:
            demand(end.args == ("resume",) and not w.m.faults, "nested cleanup")
        else:
            raise ValueError("nested resume unexpectedly returned")
        seen.update(w.m.seen)
    return seen


def coverage(image):
    w = Failure(image)
    seen = set()
    rows = ["site\tpad\tsecond\tsecond_pad\tinput\tevents"]

    def trace(site, tag, again=None, contended=True):
        edges, events = w.run_case(site, tag, again, contended)
        second = [hex(n) for n in edges[1]] if again else ["-", "-"]
        rows.append("\t".join([hex(site), hex(edges[0][1]), *second, str(tag), line(events)]))
        seen.update(w.m.seen)

    for tag in (0, 1):
        for site in (RECEIVE, *PRE_TRANSFER):
            trace(site, tag)
        trace(WRITE, tag, contended=False)
        trace(POST_TRANSFER[1-tag], tag)
    for site in FINISH:
        trace(site, 2)
    for site, again in SECOND:
        trace(site, 1 if site == WRITE else 2, again)
    print(len(rows)-1, "injected unwinds including", len(SECOND), "secondary failures")
    return "\n".join(rows) + "\n", seen


def main():
    image = x.load_image()
    image_checks(image)
    table, seen = coverage(image)
    output = Path(__file__).with_name("cleanup.tsv")
    if sys.argv[1:] == ["--write"]:
        output.write_text(table)
    demand(output.read_text() == table, "changed cleanup")
    control = saved_states(Failure(image))
    regular = set()
    worker = Worker(image)
    for name, batches in cases():
        worker.reset(cold=name == "edges", contended=name == "edges")
        for batch in batches:
            worker.poll(batch)
        regular.update(worker.m.seen)
    instructions = {op.va for op in x.decode_range(image, POLL, POLL+1537)}
    missed = sorted(instructions - regular - seen - control)
    print("Union of ordinary schedules, supplied unwinds and saved-state controls",
          len(instructions) - len(missed), "of", len(instructions))
    print("Not reached", ", ".join(map(hex, missed)))


if __name__ == "__main__":
    main()
