"""Follow #115 delta map promotion inside Vault::distribute with the actual map helpers."""
import hashlib
import json
import sys

from replay import HERE, PARENT, p, v, x

# These helpers are interpreted at their original FDE starts. The original
# distribution rig had replaced the first four with Python calls.
HELPERS = {
    v.FN_DIST_DELTA_INS, v.FN_DIST_ENTRY, v.FN_DIST_ENTRY_OR, v.FN_DIST_DMAP_BSEARCH,
    0x454d6c0, 0x4560750, 0x43bbe20, 0x456fb70, 0x388fb40, 0x3daf1e0, 0x3550da0,
    0x370da30, 0x34cbac0, 0x36ebfb0, 0x3e72380,
}
SLOTS = {0x64eae50: 0x4560750, 0x64ea818: 0x43bbe20, 0x64e9158: 0x36ebfb0}
AMOUNT = 10_000_001


class Distribution(p.Distribution):
    def allocate(self, size):
        p.require(0 < size < 65536, size)
        base = self.cursor
        self.cursor += (size + 15) & ~15
        return base

    def malloc(self, m):
        m.regs[x.RAX] = self.allocate(m.regs[x.RDI])

    def copy(self, m):
        dest, src, size = (m.regs[i] for i in (x.RDI, x.RSI, x.RDX))
        if size:
            m.memory.put_bytes(dest, m.memory.bytes_at(src, size))
        m.regs[x.RAX] = dest

    def grow(self, m):
        out, cap, src, new, align, size = (m.regs[i] for i in (x.RDI, x.RSI, x.RDX, x.RCX, x.R8, x.R9))
        p.require((align, size, new) == (8, 32, max(4, 2 * cap)), (align, size, new))
        buf = self.allocate(new * size)
        if cap:
            m.memory.put_bytes(buf, m.memory.bytes_at(src, cap * size))
        p.header(m.memory, out, 0, buf)
        m.regs[x.RAX] = out

    def prepare_map(self):
        self.cursor = x.HEAP_BASE + 0x30000
        for slot, hook in [(0x64df508, self.copy), (0x64df568, self.copy), (0x64df480, self.malloc),
                           (v.SLOT_MEMCMP, lambda m: v.MaxWithdrawableRig.h_memcmp(self, m))]:
            dest = self.image.relative().get(slot, slot)
            self.memory.statics[slot] = dest
            self.slots[dest] = hook
        for slot, dest in SLOTS.items():
            p.require(self.image.relative()[slot] == dest, slot)
            self.memory.statics[slot] = dest
        self.calls[0x43bd550] = self.grow
        self.real |= HELPERS
        for addr in self.real:
            self.calls.pop(addr, None)

        # Replace only the input follower fixture, which previously had capacity four.
        # The target constructs its own initially empty delta map at 0x44a9f3b.
        ptr = x.HEAP_BASE + 0x10000
        p.header(self.memory, self.vault + 0x50, 64, ptr, 0, len(self.entries))
        self.fol_ptrs = []
        for i, (key, weight, basis, net) in enumerate(self.entries):
            at = ptr + i * 72
            self.memory.put_bytes(at, key)
            p.header(self.memory, at + 24, weight, basis, net, 0, 0, 0)
            self.fol_ptrs.append((at, at + 24))

    def step(self, row):
        if row.va == v.DIST:
            self.prepare_map()
        return super().step(row)


def read_map(mem):
    """Inspect the returned map at sret+8 independently of the instruction trace."""
    def visit(ptr, height):
        n = mem.read(ptr + 0x13e, 2)
        p.require(0 < n <= 11 and 0 <= height <= 1, (height, n))
        for i in range(n + 1):
            if height:
                yield from visit(mem.read(ptr + 0x140 + i * 8, 8), height - 1)
            if i < n:
                yield mem.bytes_at(ptr + 0x60 + i * 20, 20), v.s64(mem.read(ptr + 8 + i * 8, 8))

    cap, ptr, head, count = (mem.read(x.HEAP_BASE + 0x108 + i * 8, 8) for i in range(4))
    tree = cap == 1 << 63
    if tree:
        entries = list(visit(ptr, head))
    else:
        p.require(count <= cap and head < cap, (count, cap, head))
        slots = (ptr + ((head + i) % cap) * 32 for i in range(count))
        entries = [(mem.bytes_at(at, 20), v.s64(mem.read(at + 24, 8))) for at in slots]
    p.require(len(entries) == count, count)
    p.require(all(a[0] < b[0] for a, b in zip(entries, entries[1:])), "unsorted or duplicate")
    return tree, dict(entries)


def case(image, count, remaining, patches=None):
    r = Distribution(image, patches)
    r.height, r.kind, r.bad_length, r.global_start = -1, "plain", False, 0
    r.before, r.after = [20_000_000], [20_000_000 - AMOUNT]
    # Include the leader as the final follower. The initial vault debit and the
    # leader commission entry are inserted separately, even at zero commission.
    keys = [p.KEY(i + 1) for i in range(count - 1)] + [b"\xbb" * 20]
    r.entries = [(key, v.bits(1 / count), 0, 0) for key in keys]
    answer = r.call_dist(AMOUNT, r.before[0], AMOUNT, AMOUNT, v.bits(0), r.entries)
    p.require(answer[:2] == ("ok", "0x1a2"), answer)
    tree, result = read_map(r.memory)
    p.require(tree == (0x44aa956 in r.seen), "wrong final search")
    p.require(set(result) == set(keys) | {p.VAULT}, "keys")
    for key in keys:
        p.require(result[key] == AMOUNT // count, (count, key.hex(), result[key]))
    return dict(followers=count, entries=len(result), tree=tree, steps=r.steps,
                follower_delta=result[keys[0]], vault_delta=result[p.VAULT],
                residual=r.residual_vault_credit, sum_delta=sum(result.values()),
                additional_pcs=list(map(hex, sorted(remaining & r.seen))),
                helpers=list(map(hex, sorted(HELPERS & r.seen))))


def run(image):
    saved = json.loads((PARENT / "verification.json").read_text())
    remaining = {int(s, 16) for s in saved["coverage"]["distribute"]["remaining"]}
    rows = [case(image, count, remaining) for count in (62, 63, 64)]
    p.require([r["tree"] for r in rows] == [False, False, True], rows)
    p.require(all(row["sum_delta"] == 0 for row in rows), "unbalanced")
    p.require(set(rows[-1]["helpers"]) == set(map(hex, HELPERS)), "missing helper")
    p.require(image.blob[image.offset(0x3ccf763)] == 0x3f, "cutoff")
    earlier = case(image, 63, remaining, {0x3ccf763: 0x3e})
    p.require(earlier["tree"] and earlier["sum_delta"] == 0, earlier)
    wrong = case(image, 64, remaining, {0x44aaaf7: 0x01})
    p.require(wrong["sum_delta"] == -2 * wrong["residual"], wrong)
    functions = {}
    for va in sorted(HELPERS | {v.DIST, p.ITER}):
        _, end = image.exact_fde(va)
        start = image.offset(va)
        functions[hex(va)] = dict(end=hex(end), sha256=hashlib.sha256(image.blob[start:start+end-va]).hexdigest())
    return dict(target=p.TARGET, functions=functions, amount=AMOUNT, rows=rows,
                controls={"0x3ccf763": earlier, "0x44aaaf7": wrong})


if __name__ == "__main__":
    result = run(x.load_image(expected=p.TARGET))
    output = HERE / "delta_tree.json"
    text = json.dumps(result, indent=2) + "\n"
    if sys.argv[1:] == ["--write"]:
        output.write_text(text)
    p.require(output.read_text() == text, "delta tree replay drift")
    for row in result["rows"]:
        print(row["entries"], "tree" if row["tree"] else "ring", row["sum_delta"], len(row["additional_pcs"]))
    print("Mutation controls passed", len(result["controls"]))
