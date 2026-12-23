#!/usr/bin/env python3
"""RE-009 #3923. Interpret sampled apply_block from #115 as data only."""
import argparse
from collections import Counter
from hashlib import sha256
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
# Run from the repository root. Use the original case builder and external
# call fixtures unchanged. This packet supplies the second state layout.
BASE = Path("research/work-items/RE-009-i3923-apply-block-emulation-115")
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ENTRY = 0x5A06600
ABSENT = (1 << 63) + 1
SAMPLE = 0x5B2A130
SITES = [0x5A067EC, 0x5A06B29, 0x5A06E11, 0x5A0784C]
PHASES = [0x5483F50, 0x54864A0, 0x5486720, 0x5A08720]
MAPPED = dict(zip(PHASES, [0x5483850, 0x5486610, 0x54897E0, 0x5A07EC0]))
MAPPED[0x4E46E40] = 0x4E4A740


def check(test, reason):
    if not test:
        raise AssertionError(reason)


def pinned(path, digest):
    check(sha256(path.read_bytes()).hexdigest() == digest, f"fixture drift: {path}")


pinned(BASE / "verify.py", "df62aa962122a438827f0c9e59e3bded49ef20c39f624e91974a8b829816494b")
pinned(BASE / "vectors.jsonl", "77033044d9d29e4ad031912e2e52df15a60e92fed08e5a4f92ea3c2c74fcde4a")
spec = importlib.util.spec_from_file_location("primary", BASE / "verify.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
X = base.X


class Sampled(X.Machine):
    def run(self, entry, args, stack=()):
        check(entry == base.VA_PRIMARY, "fixture entry")
        self.real = frozenset([ENTRY])
        self.samples = []
        self.edges = []
        self.seen = set()
        mem = self.memory
        state_slot = args[X.RSI] + 0x450
        a = mem.read(state_slot, 8)
        # The primary allocator starts at heap+0x10000. Keep this larger
        # state below its allocations and let the hooks update their own A.
        b = X.HEAP_BASE + 0x1000
        check(b + 0x1C68 <= args[X.RDI], "overlap")
        mem.put_bytes(b, bytes([self.poison]) * 0x1C68)
        mem.write(state_slot, 8, b)
        mem.copy(b + 0x18, a + 0x18, 32)
        mem.copy(b + 0x170A, a + 0xB9A, 1)
        mem.copy(b + 0x1C58, a + 0x10E8, 16)
        self.clock_ptr = None
        self.checkpoint = (0x100000013, 123456789)
        clock = self.calls[0x5C842E0]

        def now(m):
            clock(m)
            m.regs[X.RAX], m.regs[X.RDX] = self.checkpoint
            m.keep_rdx = True

        def phase_hook(target, hook):
            def boundary(m):
                hook(m)
                if target in PHASES:
                    index = PHASES.index(target)
                    # Only the fixture may change height/freeze at these
                    # boundaries. Vary sampler presence after each phase.
                    if ((index == 0 and self.case["begin_set_height"] is not None) or
                            (index == 2 and self.case["end_set_height"] is not None)):
                        mem.copy(b + 0x28, a + 0x28, 8)
                    if index == 3 and self.case["post_set_freeze"] is not None:
                        mem.copy(b + 0x1C58, a + 0x10E8, 16)
                    mem.write(b + 0x12A0, 8, self.present if self.mask >> index & 1 else ABSENT)
            return boundary

        def sample(m):
            tag = m.regs[X.RSI]
            ptr = m.regs[X.RDX]
            if self.clock_ptr is None:
                self.clock_ptr = ptr
            incoming = (mem.read(ptr, 8), mem.read(ptr + 8, 4))
            check(m.regs[X.RDI] == b + 0x12A0, "sampler owner")
            check(ptr == self.clock_ptr and incoming == self.checkpoint, "checkpoint")
            check(1 <= tag <= 4 and self.edges[-1] == SITES[tag - 1], "wrong tag")
            self.samples.append([tag, *incoming])
            self.checkpoint = (0x100000013 + tag, 123456789 + tag)
            mem.write(ptr, 8, self.checkpoint[0])
            mem.write(ptr + 8, 4, self.checkpoint[1])

        for target, original in MAPPED.items():
            self.calls[target] = phase_hook(target, self.calls.pop(original))
        self.calls[0x5C842E0] = now
        self.calls[SAMPLE] = sample
        try:
            return super().run(ENTRY, args, stack)
        finally:
            for src, dst, size in [(0x18, 0x18, 32), (0x170A, 0xB9A, 1), (0x1C58, 0x10E8, 16)]:
                mem.copy(a + dst, b + src, size)

    def step(self, row):
        if row.op in ("call", "calli"):
            self.edges.append(row.va)
        return super().step(row)

    def observe(self, rec, mask, poison=0xA5, present=0):
        self.case = rec["case"]
        self.mask, self.poison, self.present = mask, poison, present
        got = base.run_case(self.image, self.image.relative(), rec["case"], poison=poison, machine=self)
        check(got["outcome"] != "halt", f"interpreter stopped: {got['halt']}")
        ref = rec["observed"]
        diff = [k for k in got if got[k] != ref[k]]
        check(not diff, (rec["case"]["id"], [(k, got[k], ref[k]) for k in diff]))
        return self.samples


def samples_at_events(rec, m):
    """Encode the extra calls by insertion position in the shared event log."""
    events = [event["op"] for event in rec["observed"]["events"]]
    precedes = {0x5A067AD: "begin_block", 0x5A06AF4: "apply_actions",
                0x5A06DB6: "end_block", 0x5A06DDC: "tls_depth_dec",
                0x5A077E1: "post_apply_block"}
    additions = []
    for tag, seconds, nanos in m.samples:
        site = SITES[tag - 1]
        previous = m.edges[m.edges.index(site) - 1]
        anchor = precedes[previous]
        check(events.count(anchor) == 1, "missing or ambiguous anchor")
        additions.append([events.index(anchor) + 1 + len(additions), tag, seconds, nanos])
    return additions


def controls(image, rows):
    # Private instruction-decoder overlays, never writes to the ELF.
    for va, old, new, name, case_id, mask in [
        (0x5A067BF + 2, 0xC0, 0xC1, "absent niche increment", "b01", 0),
        (0x5A067D6, 0x74, 0x75, "begin branch", "b01", 15),
        (0x5A06B13, 0x74, 0x75, "action branch", "b01", 15),
        (0x5A06DFB, 0x74, 0x75, "end branch", "c01", 15),
        (0x5A07821, 0x75, 0x74, "commit both present", "f10", 15),
        (0x5A07836, 0x74, 0x75, "commit either absent", "b01", 15),
        (0x5A06B25, 2, 3, "delivery tag", "b01", 15),
        (0x5A06E08, 0xB8, 0xC0, "checkpoint pointer", "b01", 15),
        (0x5A0671C, 0x0A, 0x0B, "feature offset", "b01", 15),
        (0x5A06691, 0x58, 0x59, "freeze offset", "a03", 15),
    ]:
        rec = next(r for r in rows if r["case"]["id"].startswith(case_id + "_"))
        check(image.blob[image.offset(va)] == old, "control anchor")
        baseline = Sampled(image).observe(rec, mask)
        try:
            mutant = Sampled(image, patches={va: new}).observe(rec, mask)
        except AssertionError as exc:
            reason = exc.args[0]
            check(reason in ("wrong tag", "checkpoint") or
                  (isinstance(reason, tuple) and reason[0] == rec["case"]["id"]),
                  f"unexpected control failure {exc}")
            outcome = reason if isinstance(reason, str) else "shared fields differ"
        else:
            check(mutant != baseline, f"surviving control {name}")
            outcome = "sample count differs"
        print(f"rejected {hex(va)} {old:02x}->{new:02x} {name} {case_id} mask={mask}: {outcome}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    opts = ap.parse_args()
    image = X.load_image()
    check(X.SHA256 == TARGET, "target drift")
    print(f"RE-009-i3923-pair23-A-sampled-apply #115 sha256={TARGET}")
    lo, hi = image.exact_fde(ENTRY)
    check(hi == 0x5A07EB6, "FDE end")
    code = X.decode_range(image, lo, hi)
    check([r.va for r in code if r.op == "call" and r.target == SAMPLE] == SITES,
          "sampler xrefs")
    check(image.fde(0x5618710)[0] == 0x56186C0, "caller bound")
    caller = X.decode_range(image, 0x5618710, 0x5618715)
    check([r.va for r in caller if r.op == "call" and r.target == ENTRY] == [0x5618710],
          "adapter call")
    for va in [0x56186C0, ENTRY, *PHASES, SAMPLE, 0x4E46E40]:
        a, b = image.exact_fde(va)
        raw = image.blob[image.offset(a):image.offset(a) + b - a]
        print(f"FDE {hex(a)}..{hex(b)} bytes={len(raw)} sha256={sha256(raw).hexdigest()}")
    for role, slot, target in base.EXPECTED_RELATIVE_SLOTS:
        check(image.relative().get(slot) == target, f"slot drift {role}")
    m = Sampled(image)
    covered = set()
    rows = [json.loads(s) for s in (BASE / "vectors.jsonl").read_text().splitlines()]
    check(len(rows) == 76, "fixture count")
    results, steps, lines = Counter(), Counter(), []
    for rec in rows:
        cid = rec["case"]["id"]
        for mask in range(16) if cid.startswith("b01_") else (0, 15):
            # Zero and both adjacent niche values, plus all ones, must be present.
            word = [0, ABSENT - 1, ABSENT + 1, (1 << 64) - 1][len(lines) % 4]
            fixture = {"id": cid, "mask": mask, "present": word}
            for poison in (0xA5, 0, 0xCC):
                m.observe(rec, mask, poison, word)
                covered.update(m.seen)
                additions = samples_at_events(rec, m)
                if poison == 0xA5:
                    fixture["samples"] = additions
                    results[rec["observed"]["outcome"]] += 1
                    steps.update(x[1] for x in additions)
                else:
                    check(fixture["samples"] == additions, f"poison dependence {cid}")
            lines.append(json.dumps(fixture, separators=(",", ":")))
    check(covered <= {r.va for r in code}, "unexpected instruction")
    print(f"distinct inputs={len(rows)} traces={len(lines)} fills=3 outcomes={dict(results)}")
    print(f"sample calls by tag={dict(sorted(steps.items()))}")
    print(f"unique instructions={len(covered)}/{len(code)}")
    print("unseen before 0x5a07c12:", " ".join(hex(r.va) for r in code
                                              if r.va not in covered and r.va < 0x5A07C12))
    print("unseen from 0x5a07c12:", sum(r.va not in covered and r.va >= 0x5A07C12 for r in code))
    controls(image, rows)
    payload = ("\n".join(lines) + "\n").encode()
    out = HERE / "samples.jsonl"
    if opts.write:
        out.write_bytes(payload)
    check(out.read_bytes() == payload, "sample trace drift")
    print("samples.jsonl sha256=" + sha256(payload).hexdigest())


if __name__ == "__main__":
    main()
