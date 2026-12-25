"""RE-009 #3923. Interpret the two #115 apply bodies offline with fixture boundaries."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PRIMARY = ROOT / "research/work-items/RE-009-i3923-apply-block-emulation-115"
sys.path.insert(0, str(PRIMARY))
import verify as base
import x86_115 as X
from fde_extents import uleb
from x86_115 import (HEAP_BASE, RAX, RDI, RDX, RSI, RSP, Machine,
                     decode_range, load_image, eh_frame_records)

PIN = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FIRST = 0x5A04E40
FAST = 0x5A06600
END = {FIRST: 0x5A065F8, FAST: 0x5A07EB6}
CLEANUP = {FIRST: 0x5A0639C, FAST: 0x5A07C12}
SAMPLER = 0x5B2A130
DISABLED = (1 << 63) + 1
CLOCK = 0x5C842E0
TLS = 0x150BFD0
TLS_DROP = 0x150D9B0
RESUME = 0x63F0A50
ABORT = 0x1680CAB
EXCEPTION = 0xC0DEC0DE11223344
CLOCK_WORDS = (0x644332211, 321_987_654)
# Reuse the primary hook contracts with the five other monomorphizations.
SPECIALIZATIONS = {
    0x5483F50: 0x5483850,  # begin
    0x54864A0: 0x5486610,  # deliver, including its private tag 0
    0x5486720: 0x54897E0,  # end
    0x4E46E40: 0x4E4A740,  # save bad snapshot
    0x5A08720: 0x5A07EC0,  # post-apply
}
SITES = {0x5A067EC: 1, 0x5A06B29: 2, 0x5A06E11: 3, 0x5A0784C: 4}
AFTER = {0x5483F50: 1, 0x54864A0: 2, 0x5486720: 3, 0x5A08720: 4}
# The payload and tag in an Option<u64>, and the feature byte.
FIELDS = ((0x10E8, 0x1C58, 16), (0xB9A, 0x170A, 1))


def need(ok, diagnostic):
    if not ok:
        raise ValueError(diagnostic)


class Application(Machine):
    """Keep the primary fixture's state and the larger sibling state disjoint."""

    def run(self, entry, args, stack=()):
        need(entry == FIRST, "unexpected fixture entry")
        self.engine = args[RSI]
        self.output = args[RDI]
        self.outer = args[RDX]
        self.original = self.memory.read(self.engine + 0x450, 8)
        self.frame = None
        self.tls = None
        self.stage = 0
        self.samples = []
        self.chain = []
        self.call_order = []
        self.checkpoint = CLOCK_WORDS
        self.unwinding = False
        for slot in (0x64E0BA8, 0x64DF4C0, 0x64E80C8, 0x64E80D0):
            self.memory.statics[slot] = self.image.relative()[slot]
        self.real = frozenset({self.entry})
        self.seen.clear()
        if self.entry == FAST:
            # The primary fixture allocates from HEAP_BASE + 0x10000 upwards.
            self.box = HEAP_BASE + 0x1000
            self.memory.put_bytes(self.box, bytes([self.poison]) * 0x4E38)
            self.memory.write(self.engine + 0x450, 8, self.box)
            self.sync_fixture()
            # Keep the old monomorphization's offsets poisoned, even in the
            # zero-fill pass. A reference to those fields is a wrong read.
            self.memory.write(self.box + 0xB9A, 1, 0xF3)
            self.memory.write(self.box + 0x10E8, 8, 1)
            self.memory.write(self.box + 0x10F0, 8, 0)
            for other, primary in SPECIALIZATIONS.items():
                self.calls[other] = self.calls.pop(primary)
            self.calls[SAMPLER] = self.sample
        else:
            self.box = self.original
        try:
            result = super().run(self.entry, args, stack)
            need(result == self.output, "sret alias")
            return result
        finally:
            if self.entry == FAST:
                self.sync_fixture(reverse=True)

    def sync_fixture(self, reverse=False):
        """Transfer only modeled fields across fixture callbacks, never code."""
        for small, large, size in ((0x18, 0x18, 32), *FIELDS):
            source, dest = self.original + small, self.box + large
            if reverse:
                source, dest = dest, source
            self.memory.copy(dest, source, size)

    def sample(self, _):
        tag = self.regs[RSI]
        ptr = self.regs[RDX]
        need(self.regs[RDI] == self.box + 0x12A0, "wrong observer pointer")
        need(tag == self.stage == SITES[self.site], "wrong tag or reordered sample")
        need(self.words[tag - 1] != DISABLED, "sampled absent observer")
        need(ptr == self.frame + 0x1B8, "wrong timer address")
        seen = self.memory.read(ptr, 8), self.memory.read(ptr + 8, 4)
        need(seen == self.checkpoint, "stale or uninitialized timer")
        anchor = self.call_order[-2][1]
        previous = {1: (0x5483F50,), 2: (0x54864A0,), 3: (TLS, 0x5486720), 4: (0x5A08720,)}
        need(anchor in previous[tag], "unexpected call immediately before recorder")
        self.samples.append((anchor, tag, *seen))
        # The sampler overwrites this pair. Model a distinct result per tag
        # so the next enabled call must pick up the *last actual* update.
        self.checkpoint = CLOCK_WORDS[0] + tag, CLOCK_WORDS[1] + 7 * tag
        self.memory.write(ptr, 8, self.checkpoint[0])
        self.memory.write(ptr + 8, 4, self.checkpoint[1])

    def step(self, row):
        if row.op not in ("call", "calli"):
            return super().step(row)
        self.site = row.va
        target = row.target if row.op == "call" else self.get(row.a, 8)
        need(self.sites[row.va]["target"] == target, f"unbound callee at {row.va:#x}")
        if self.frame is None:
            need(target == CLOCK, "entry call")
            self.frame = self.regs[RSP]
        if self.unwinding:
            return self.cleanup(row, target)
        self.call_order.append((row.va, target))
        if row.va == self.raise_at:
            return self.raise_here(row)
        nxt = super().step(row)
        if target == CLOCK:
            self.regs[RAX], self.regs[RDX] = CLOCK_WORDS
        elif target == TLS:
            self.tls = self.regs[RAX]
        elif self.entry == FAST and target in AFTER:
            self.stage = AFTER[target]
            self.sync_fixture()
            self.memory.write(self.box + 0x12A0, 8, self.words[self.stage - 1])
        return nxt

    def replay(self, entry, case, words, poison=0xA5, raise_at=None):
        self.entry, self.words, self.poison, self.raise_at = entry, words, poison, raise_at
        return base.run_case(self.image, self.image.relative(), case, poison=poison, machine=self)

    def raise_here(self, row):
        # The exception personality has already restored the caller's
        # nonvolatile registers and stack at the point of the call.
        site = self.sites[row.va]
        need(site["landing"] and not site["action"], "no cleanup edge")
        self.unwinding = True
        self.stub(lambda m: None)
        self.regs[RAX] = EXCEPTION
        return site["landing"]

    def cleanup(self, row, target):
        # All secondary calls are boundary observations. A cleanup that raises
        # a second time is excluded from this single-exception experiment.
        arg = self.regs[RDI]
        if target == RESUME:
            need(arg == EXCEPTION, "wrong resumed exception")
            need(self.memory.bytes_at(self.output, 256) == bytes([self.poison]) * 256,
                 "partial publication on unwind")
            raise Resumed
        need(target != ABORT, "unexpected abort in cleanup")
        if target == TLS_DROP:
            need(self.tls is not None, "dropping an unentered depth guard")
            # Map the fs-relative load/store onto this fixture's TLS cell.
            # Interpret the cmp/adc between them, including the carry.
            self.regs[X.RCX] = self.memory.read(self.tls, 8)
            for inst in decode_range(self.image, 0x150D9BB, 0x150D9C3):
                super().step(inst)
            self.memory.write(self.tls, 8, self.regs[X.RCX])
        if target == 0x635DE30:
            detail = f"free({self.regs[RSI]})"
        elif target == 0x5A42240:
            need(arg == self.outer, "wrong payload owner")
            detail = "outer"
        elif target == TLS_DROP:
            detail = "depth"
        elif target == 0x5B232A0:
            detail = "replaced"
        else:
            need(self.frame <= arg < self.frame + 0x308, f"cleanup target {target:#x} outside frame")
            detail = f"{target:x}(+{arg - self.frame:x})"
        self.chain.append(detail)
        self.stub(lambda m: None)
        return row.next

    def unwind(self, entry, case, site):
        try:
            self.replay(entry, case, ACTIVE, raise_at=site)
        except Resumed:
            need(self.unwinding, "unwind injection")
            value = case["tls_depth"] if self.tls is None else self.memory.read(self.tls, 8)
            return [value, *self.chain]
        raise ValueError(f"no resume at {site:#x}")


class Resumed(Exception):
    pass


# Four enabled states. Only the exact 64-bit disabled niche skips a call.
ACTIVE = (0, 1 << 63, (1 << 63) + 2, 1)


def sites(image):
    """Decode each LSDA followed by all direct and resolved indirect call sites."""
    result, frames = {}, {}
    cie, entries = eh_frame_records(image.blob, image.sections)
    rel = image.relative()
    for fde in entries:
        start = fde["start"]
        if start not in END:
            continue
        need(fde["end"] == END[start], "changed FDE")
        table = image.offset(fde["lsda"])
        blob = image.blob
        need(blob[table:table + 2] == bytes.fromhex("ff9b"), "unexpected LPStart/type encoding")
        count, pos = uleb(blob, table + 2, table + 256)
        limit = pos + count
        need(blob[pos] == 1, "expected ULEB call-site encoding")
        span, pos = uleb(blob, pos + 1, limit)
        end = pos + span
        need(end < limit and blob[end:limit] == bytes.fromhex("7f0000"), "unexpected action chain")
        rows = []
        while pos < end:
            begin, pos = uleb(blob, pos, end)
            length, pos = uleb(blob, pos, end)
            pad, pos = uleb(blob, pos, end)
            action, pos = uleb(blob, pos, end)
            need(action <= 1 and begin + length <= END[start] - start, "bad site extent or action")
            rows.append((start + begin, start + begin + length, start + pad if pad else 0, action))
        need(pos == end, "truncated site extent")
        frames[hex(start)] = {
            **{k: hex(v) for k, v in fde.items()},
            "body_sha256": hashlib.sha256(raw(image, start, END[start] - start)).hexdigest(),
            "cie_bytes": frame_record(image, fde["cie"]),
            "fde_bytes": frame_record(image, fde["fde"]),
            "lsda_bytes": blob[table:limit].hex(),
            "lsda_calls": [[hex(lo), hex(hi), hex(pad), ac] for lo, hi, pad, ac in rows],
        }
        code = decode_range(image, start, END[start])
        addresses = {i.va for i in code}
        for row in code:
            if row.op not in ("call", "calli"):
                continue
            slot = None
            if row.op == "call":
                target = row.target
            elif row.a[0] == "m":
                slot = row.a[4]
                target = rel[slot]
            else:
                need(row.a == ("r", X.R15) and row.va in (0x5A05C33, 0x5A07463),
                     "unexpected register call")
                slot = 0x64E0990
                target = rel[slot]
            match = [(pad, ac) for lo, hi, pad, ac in rows if lo <= row.next - 1 < hi]
            need(len(match) <= 1, "overlapping LSDA records")
            pad, action = match[0] if match else (None, None)
            if pad:
                need(pad in addresses and pad >= CLEANUP[start], "landing pad boundary")
            result[row.va] = dict(body=start, target=target, slot=slot, landing=pad, action=action,
                                  raw=row.data.hex())
    need(set(frames) == set(map(hex, END)), "missing FDE")
    return result, frames


def raw(image, va, size):
    start = image.offset(va)
    return image.blob[start:start + size]


def frame_record(image, va):
    return raw(image, va, 4 + int.from_bytes(raw(image, va, 4), "little")).hex()


def load_vectors():
    blob = (PRIMARY / "vectors.jsonl").read_bytes()
    need(hashlib.sha256(blob).hexdigest() ==
         "77033044d9d29e4ad031912e2e52df15a60e92fed08e5a4f92ea3c2c74fcde4a",
         "primary vectors")
    return [json.loads(line) for line in blob.splitlines()]


HOOKS = {
    0x5483850: "begin", 0x5486610: "actions", 0x4E44EF0: "zip",
    0x4DD0010: "insert", 0x5B785D0: "after", 0x54897E0: "end",
    0x57F8BB0: "search", 0x4E4A740: "save", 0x4DE4A60: "raw",
    0x4DE5AD0: "digest", 0x5A07EC0: "post", CLOCK: "clock",
}
PREVIOUS = {0x5483F50: "begin_block", 0x54864A0: "apply_actions", TLS: "tls_depth_dec",
            0x5486720: "end_block", 0x5A08720: "post_apply_block"}


def bindings(image):
    for va, expected in (
        (TLS, "64488b042500000000488d80c0f9ffffc3"),
        (TLS_DROP, "48c7c0c0f9ffff64488b084883f9014883d1ff64488908c3"),
    ):
        need(image.exact_fde(va)[1] == va + len(expected) // 2, "TLS body extent")
        need(raw(image, va, len(expected) // 2).hex() == expected, "TLS helper changed")
    need(image.relative()[0x64E0BA8] == TLS_DROP, "TLS cleanup slot")
    for caller, call, target in ((0x56185E0, 0x5618630, FIRST), (0x56186C0, 0x5618710, FAST)):
        need(image.exact_fde(caller)[1] == caller + 224, "bad caller")
        decoded, = decode_range(image, call, call + 5)
        need(decoded.op == "call" and decoded.target == target, "caller edge")


def masks(mask):
    return tuple(word if mask & (1 << i) else DISABLED for i, word in enumerate(ACTIVE))


def sample_trace(machine, rec, mask):
    names = [event["op"] for event in rec["observed"]["events"]]
    positions = []
    for i, (anchor, tag, seconds, nanos) in enumerate(machine.samples):
        name = PREVIOUS[anchor]
        need(names.count(name) == 1, "non-unique anchor")
        positions.append(f"{names.index(name) + i + 1}:{tag}:{seconds}:{nanos}")
    enabled = [i + 1 for i, name in enumerate(("begin_block", "apply_actions",
                                              "end_block", "post_apply_block"))
               if name in names and mask & (1 << i)]
    need(enabled == [s[1] for s in machine.samples], "missed or spurious recorder call")
    return ",".join(positions) or "-"


def collect(machine, vectors, entry):
    samples = []
    unwind = []
    first = set()
    witnesses = []
    reached = set()
    runs = 0
    for rec in vectors:
        case = rec["case"]
        cid = case["id"]
        for mask in range(16) if entry == FAST else [0]:
            trace = None
            for poison in (0xA5, 0x00, 0xCC):
                observed = machine.replay(entry, case, masks(mask), poison=poison)
                need(observed == rec["observed"], f"mismatch {entry:#x} {cid} {mask} {poison}")
                now = sample_trace(machine, rec, mask)
                need(trace in (None, now), "poison-dependent recorder trace")
                trace = now
                reached |= machine.seen
                runs += 1
            if entry == FAST:
                samples.append(f"{cid}\t{mask}\t{trace}")
        # The final mask enables every observer. Inject once per site, and
        # again for different allocation ownership, replay and TLS histories.
        for va, target in dict(machine.call_order).items():
            row = machine.sites[va]
            if not row["landing"]:
                continue
            if va not in first or cid[:3] in ("b03", "b10", "b13", "b14", "b15", "c01"):
                witnesses.append((va, target, case))
                first.add(va)
    normal = len(reached)
    for va, target, case in witnesses:
        depth, *drops = machine.unwind(entry, case, va)
        reached |= machine.seen
        hook = HOOKS.get(SPECIALIZATIONS.get(target, target), "-")
        if target == SAMPLER:
            hook = f"step{SITES[va]}"
        elif target == CLOCK and entry == FIRST:
            hook = "-"
        unwind.append(f"{entry:x}\t{va:x}\t{case['id']}\t{hook}\t{depth}\t{','.join(drops) or '-'}")
    code = decode_range(machine.image, entry, END[entry])
    missing = [hex(row.va) for row in code if row.va not in reached]
    need(len(code) == len(missing) + len(reached), "coverage outside body")
    print(f"{entry:#x} {len(code)} instructions, {runs} ordinary trials, {normal} reached, "
          f"{len(unwind)} injected exceptions at {len(first)} sites, {len(reached)} combined")
    return samples, unwind, missing


def controls(image, mapping, vectors):
    cases = {rec["case"]["id"][:3]: rec for rec in vectors}
    for label, va, old, new, key, mask in (
        ("begin-tag", 0x5A067E8, 1, 2, "b01", 15),
        ("actions-tag", 0x5A06B25, 2, 3, "b01", 15),
        ("end-tag", 0x5A06E0D, 3, 4, "b01", 15),
        ("commit-tag", 0x5A07848, 4, 1, "b01", 15),
        ("absent", 0x5A067D6, 0x74, 0x75, "b01", 0),
        ("freeze-field", 0x5A06691, 0x58, 0x60, "a01", 15),
        ("feature-field", 0x5A0671C, 0x0A, 0x0B, "b01", 15),
        ("replay-counter", 0x5A06E3A, 0x41, 0x49, "c01", 15),
        ("depth-cleanup", 0x5A07E8A, 0x74, 0x75, "b15", 15),
    ):
        need(raw(image, va, 1)[0] == old, f"stale patch {va:#x}")
        mutant = Application(image, patches={va: new})
        mutant.sites = mapping
        rec = cases[key]
        try:
            if label == "depth-cleanup":
                depth, *_ = mutant.unwind(FAST, rec["case"], 0x5A06DB6)
                caught = depth != rec["observed"]["post_tls_depth"]
            else:
                seen = mutant.replay(FAST, rec["case"], masks(mask))
                sample_trace(mutant, rec, mask)
                caught = seen != rec["observed"]
        except (ValueError, AssertionError):
            caught = True
        need(caught, f"mutant survived {label}")
        print(f"rejected {label} {va:#x} {old:02x}->{new:02x} on {key}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="regenerate this packet's records")
    args = parser.parse_args()
    image = load_image(expected=PIN)
    print(f"node115 {PIN}")
    bindings(image)
    machine = Application(image)
    machine.sites, frames = sites(image)
    vectors = load_vectors()
    samples = ["case\tmask\tinsert_index:tag:seconds:nanos"]
    unwind = ["entry\tcall\tcase\thook\tdepth\tcleanup"]
    for entry in END:
        rows, drops, gaps = collect(machine, vectors, entry)
        samples.extend(rows)
        unwind.extend(drops)
        frames[hex(entry)]["unreached"] = gaps
    controls(image, machine.sites, vectors)
    calls = {hex(va): {k: hex(v) if isinstance(v, int) else v for k, v in data.items()}
             for va, data in machine.sites.items()}
    records = {"target_sha256": PIN, "frames": frames, "calls": calls}
    for name, data in (
        ("sites.json", json.dumps(records, sort_keys=True, indent=2)),
        ("samples.tsv", "\n".join(samples)),
        ("unwind.tsv", "\n".join(unwind)),
    ):
        expected = (data + "\n").encode()
        if args.write:
            (HERE / name).write_bytes(expected)
        need((HERE / name).read_bytes() == expected, f"{name} drift")
        print(name, len(expected), hashlib.sha256(expected).hexdigest())


if __name__ == "__main__":
    main()
