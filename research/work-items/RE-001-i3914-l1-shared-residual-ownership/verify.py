#!/usr/bin/env python3
"""Check every ownership anchor in verdicts.tsv against the node 115 bytes.

Static analysis only; the captured binary is read as data and never run.

Anchor forms (underscore stands for a space in text):
  L:path:line      the function references that panic Location
  F:path           the function references some Location of that file
  S:text           the function references read-only text starting with text
  SC:addr:text     the function at addr does, and it calls this function
  C:addr           the function at addr branches to this one or takes its address
  CL:addr:path     as C, and that caller references a Location of path
  CC:mid:addr      the function at addr calls mid, and mid calls this function
  T:addr           this function branches to addr
  P:slot           the relocated pointer at slot holds this function
  K:addr:hex       these bytes are inside this function at addr
  M:addr           same code as addr once relative displacements are masked
  B:lo:hi:path     lo and hi reference path, this lies between, at most 20 ranges apart
  N:addr:path:n    addr references path and is at most n ranges away
  O:addr           addr is the only function that references this one: no other rel32 field anywhere in
                   the unwind-covered code ends at its start, and no relocated pointer holds it
  DL:a:..:z:path   this function calls a, a calls the next, and so on; the last, z, references a Location
                   of path (direct calls, jumps and address uses only)
  R:lo:hi          between lo and hi; hi references the raw signature tracker file
                   and lo is called by a function that does
"""
import argparse, collections, csv, json, struct, sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'research/work-items/RE-001-node115-fde-component-ownership')]
import ownership as base  # noqa: E402

TRACKER = 'l1/src/raw_signature_tracker.rs'


class Target:
    def __init__(self):
        self.image = base.Image(base.TARGET.read_bytes())
        base._image = self.image
        self.fdes = base.load_fdes(self.image.data)
        self.extent = dict(self.fdes)
        self.index = {s: i for i, (s, _) in enumerate(self.fdes)}
        self.located = self.image.locations()
        self.cache = {}
        self.referrers = {}

    def scan(self, starts):
        """Every function whose bytes hold a rel32 field ending at one of starts, plus relocated pointers.

        Any four bytes are read as a displacement that ends right after them (call, jmp, jcc, lea and
        mov forms all end so), so the scan over-reports referrers and the O anchor can only fail safe.
        """
        import bisect
        import numpy as np
        todo = sorted(set(starts) - set(self.referrers))
        if not todo:
            return
        begins = [s for s, _ in self.fdes]
        low, high = begins[0], max(self.extent.values())
        at = self.image.offset(low)
        blob = np.frombuffer(self.image.data[at:at + high - low], dtype=np.uint8)
        found = {t: set() for t in todo}
        want = np.array(todo, dtype=np.int64)
        step = 1 << 24
        for chunk in range(0, len(blob) - 4, step):
            end = min(len(blob) - 4, chunk + step)
            b = blob[chunk:end + 4].astype(np.int64)
            disp = b[:-4] | (b[1:-3] << 8) | (b[2:-2] << 16) | (b[3:-1] << 24)
            disp = np.where(disp >= 1 << 31, disp - (1 << 32), disp)
            dest = low + chunk + np.arange(end - chunk) + 4 + disp
            for k in np.nonzero(np.isin(dest, want))[0]:
                va = low + chunk + int(k)
                i = bisect.bisect_right(begins, va) - 1
                owner = begins[i] if i >= 0 and va < self.extent[begins[i]] else None
                found[int(dest[k])].add(owner)
        for slot, value in self.image.relative.items():
            if value in found:
                found[value].add(('pointer', slot))
        for t in todo:
            self.referrers[t] = found[t] - {t}

    def row(self, start):
        if start not in self.cache:
            if start not in self.extent:
                raise ValueError(f'{start:#x} is not an unwind range start')
            self.cache[start] = base.decode([(start, self.extent[start])])[0]
        return self.cache[start]

    def locs(self, start):
        image = self.image
        return {(self.located[r], struct.unpack_from('<I', image.data, image.offset(r) + 16)[0])
                for r in self.row(start)[3] if r in self.located}

    def files(self, start):
        return {path for path, _ in self.locs(start)}

    def has_text(self, start, text):
        """The function loads text: a rip-relative reference to .rodata, or to a relocated &str slot, starts with it.

        Derive strings such as struct T with n elements are reached through a relocated &str slot. An
        earlier form also accepted text that only followed the referenced bytes within 256 bytes; that
        matched by adjacency and is gone (sixth pass).
        """
        want = text.replace('_', ' ').encode()
        for ref in self.row(start)[3]:
            if not self.image.within(ref, '.rodata'):
                ref = self.image.relative.get(ref)
                if ref is None or not self.image.within(ref, '.rodata'):
                    continue
            at = self.image.offset(ref)
            if self.image.data[at:at + len(want)].replace(b'_', b' ') == want:
                return True
        return False

    def calls(self, caller, start):
        row = self.row(caller)
        return start in row[1] or start in row[2]

    def masked(self, start):
        import capstone
        from capstone import x86
        engine = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        engine.detail = True
        at = self.image.offset(start)
        body = bytearray(self.image.data[at:at + self.extent[start] - start])
        for ins in engine.disasm(bytes(body), start):
            begin = ins.address - start
            if ins.group(x86.X86_GRP_BRANCH_RELATIVE) and ins.imm_size >= 4:
                offset, size = ins.imm_offset, ins.imm_size
            elif any(op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RIP for op in ins.operands):
                offset, size = ins.disp_offset, 4
            else:
                continue
            body[begin + offset:begin + offset + size] = bytes(size)
        return bytes(body)

    def holds(self, start, anchor):
        kind, _, rest = anchor.partition(':')
        part = rest.split(':')
        if kind == 'L':
            return (part[0], int(part[1])) in self.locs(start)
        if kind == 'F':
            return rest in self.files(start)
        if kind == 'S':
            return self.has_text(start, rest)
        if kind == 'SC':
            caller = int(part[0], 16)
            return self.calls(caller, start) and self.has_text(caller, ':'.join(part[1:]))
        if kind == 'C':
            return self.calls(int(rest, 16), start)
        if kind == 'CL':
            caller = int(part[0], 16)
            return self.calls(caller, start) and part[1] in self.files(caller)
        if kind == 'CC':
            middle = int(part[0], 16)
            return self.calls(int(part[1], 16), middle) and self.calls(middle, start)
        if kind == 'T':
            return int(rest, 16) in self.row(start)[1]
        if kind == 'P':
            return self.image.relative.get(int(rest, 16)) == start
        if kind == 'K':
            at, want = int(part[0], 16), bytes.fromhex(part[1])
            here = self.image.offset(at)
            inside = start <= at and at + len(want) <= self.extent[start]
            return inside and self.image.data[here:here + len(want)] == want
        if kind == 'M':
            return int(rest, 16) != start and self.masked(start) == self.masked(int(rest, 16))
        if kind == 'B':
            lo, hi, path = int(part[0], 16), int(part[1], 16), part[2]
            close = lo < start < hi and self.index[hi] - self.index[lo] <= 20
            return close and path in self.files(lo) and path in self.files(hi)
        if kind == 'N':
            near = int(part[0], 16)
            return part[1] in self.files(near) and abs(self.index[near] - self.index[start]) <= int(part[2])
        if kind == 'O':
            self.scan([start])
            return self.referrers[start] == {int(rest, 16)}
        if kind == 'DL':
            chain = [start] + [int(x, 16) for x in part[:-1]]
            return all(self.calls(a, b) for a, b in zip(chain, chain[1:])) and part[-1] in self.files(chain[-1])
        if kind == 'R':
            lo, hi = int(part[0], 16), int(part[1], 16)
            users = [u for u in (0x368d380, 0x537aa60) if self.calls(u, lo) and TRACKER in self.files(u)]
            return lo < start < hi and TRACKER in self.files(hi) and bool(users)
        raise ValueError(f'Unknown anchor {anchor}')


def load(path=PACKET / 'verdicts.tsv'):
    rows = list(csv.DictReader(path.read_text().splitlines(), delimiter='\t'))
    starts = [int(r['start_va'], 16) for r in rows]
    if starts != sorted(set(starts)):
        raise ValueError('verdicts.tsv is not sorted and unique')
    return rows


def check(target, rows):
    count = 0
    target.scan([int(r['start_va'], 16) for r in rows if ' O:' in ' ' + (r['anchors'] or '')])
    for row in rows:
        start = int(row['start_va'], 16)
        if target.extent.get(start) != int(row['end_va'], 16):
            raise ValueError(f'{start:#x}: extent is not the unwind range')
        anchors = (row['anchors'] or '').split()
        if (row['grade'] == 'none') != (not anchors):
            raise ValueError(f'{start:#x}: a graded verdict needs an anchor, an ungraded one has none')
        if not anchors and row['owner'] != 'unresolved':
            raise ValueError(f'{start:#x}: owner without evidence')
        for anchor in anchors:
            if not target.holds(start, anchor):
                raise ValueError(f'{start:#x}: anchor does not hold: {anchor}')
            count += 1
    return count


def summary(rows):
    table = collections.defaultdict(lambda: [0, 0])
    for row in rows:
        size = int(row['end_va'], 16) - int(row['start_va'], 16)
        for key in (row['owner'], row['owner'] + '/' + row['grade']):
            table[key][0] += 1
            table[key][1] += size
    return {key: {'functions': n, 'bytes': b} for key, (n, b) in sorted(table.items())}


def order_check(workers=8):
    """Hold-out for anchor B: do two functions of one file enclose a third of that file?

    Uses functions whose first-party Locations, after dropping those used by more
    than a cut of functions (usually inlined helpers), name exactly one file.
    """
    image, fdes, rows = base.graph(workers)
    located = image.locations()
    index = {s: i for i, (s, _) in enumerate(fdes)}
    key = {x: (p,) + struct.unpack_from('<II', image.data, image.offset(x) + 16) for x, p in located.items()}
    refs = {r[0]: {key[x] for x in r[3] if x in key and key[x][0].startswith(base.FIRST_PARTY)} for r in rows}
    uses = collections.Counter(k for group in refs.values() for k in group)
    result = []
    for cut in (2, 5, 12, 50, 1000000):
        home = {}
        for start, group in refs.items():
            names = {k[0] for k in group if uses[k] <= cut}
            if len(names) == 1:
                home[start] = names.pop()
        order = sorted(home)
        same = other = 0
        for a, b, c in zip(order, order[1:], order[2:]):
            if home[a] == home[c] and index[c] - index[a] <= 20:
                same += home[a] == home[b]
                other += home[a] != home[b]
        result.append({'location_used_at_most': cut, 'functions': len(order), 'same_file': same, 'other_file': other})
    return result


def controls(target, rows):
    def changed(start, **fields):
        return [dict(r, **fields) for r in rows if r['start_va'] == start]
    cases = [
        changed('0x38d3310', anchors='SC:0x4345480:utils::abi_encode'),
        changed('0x38d3490', anchors='B:0x38d3100:0x38d7f20:l1/src/nonce_set.rs'),
        changed('0x28aa370', anchors='M:0x5376540'),
        changed('0x46e7fe0', anchors='P:0x6492f98'),
        changed('0x53758a0', anchors='CL:0x5afedf0:l1/src/books.rs'),
        changed('0x421a680', anchors='K:0x421a6d7:48b8000000000001869e'),
        changed('0x3d96e50', anchors='CC:0x3ed2e10:0x3be7fc0'),
        changed('0x368acd0', end_va='0x368b9c5'),
        changed('0x368acd0', anchors=''),
        changed('0x2214ca0', anchors='O:0x289efe0'),
        changed('0x2214ca0', start_va='0x412c4c0', end_va='0x412c6b9', anchors='O:0x367b220'),
        changed('0x1ed1180', anchors='S:struct_AgentTracker_with_9_elements'),
        changed('0x38bd690', start_va='0x3be97d0', end_va='0x3be99aa', anchors='S:struct_ExtraAgent'),
        changed('0x2a8ccc0', anchors='DL:0x29f97e0:0x24e5f90:0x2c32960:l1/src/agent_tracker.rs'),
        changed('0x2a8ccc0', anchors='DL:0x29f97e0:0x2c32960:l1/src/dex_registry/clearinghouses.rs'),
    ]
    rejected = 0
    for case in cases:
        try:
            check(target, case)
        except ValueError:
            rejected += 1
    if rejected != len(cases):
        raise ValueError(f'Only {rejected}/{len(cases)} negative controls rejected')
    return rejected


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--order', action='store_true', help='also recompute the bracket hold-out over all of .text')
    parser.add_argument('--write', action='store_true', help='regenerate records.json (implies --order)')
    args = parser.parse_args()
    target, rows = Target(), load()
    live = {'schema_version': 1, 'issue': 3914, 'target_sha256': base.SHA, 'anchors': check(target, rows),
            'functions': len(rows), 'verdicts': summary(rows)}
    path = PACKET / 'records.json'
    if args.order or args.write:
        live['file_bracket_holdout'] = order_check()
    if args.write:
        path.write_text(json.dumps(live, indent=1) + '\n')
    kept = json.loads(path.read_text())
    for name, value in live.items():
        if kept.get(name) != value:
            raise ValueError(f'records.json differs from the target at {name}')
    print(f"Checked {live['functions']} functions, {live['anchors']} anchors.")
    for name, value in live['verdicts'].items():
        print(f"  {name}: {value['functions']} functions, {value['bytes']} bytes")
    for row in live.get('file_bracket_holdout', ()):
        print(f"  hold-out, Locations used <= {row['location_used_at_most']}: "
              f"{row['same_file']} same file, {row['other_file']} other")
    print(f'Negative controls rejected ({controls(target, rows)}/15).')


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError) as error:
        print(f'verify: {error}', file=sys.stderr)
        sys.exit(1)
