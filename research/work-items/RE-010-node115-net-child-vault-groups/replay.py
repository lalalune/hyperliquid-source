"""RE-010 #3924. Interpret the low group router, arm 13 selector and leaf inserts."""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "tools"))
import x86_115 as x
from byte_progress import require
from elftools.elf.elffile import ELFFile

ACTION = x.HEAP_BASE
OUT, CTX, LEAF, TREE = (ACTION + n for n in (0x100, 0x200, 0x1000, 0x2000))
ENTRY, INSERT, UPDATE = 0x25E3C50, 0x26D59A0, 0x1CB5110
MAX = (1 << 64) - 1
SPOT, FAILURE = 7, 8
ROWS = ([], [0], [9], [0, 9, 9999, 10000, 10001], [1, 7, 8], [1, 8],
        [7], [8], [0, 1, 2, 3, 4, 5, 6, 7], list(range(10000, 10011)),
        list(range(10000, 10012)), [i * 10000 for i in range(1, 12)],
        list(range(10000, 10022)) + [0xffffffff])


def run(m, rows, oversized=False):
    mem = m.memory
    mem.reset(0x3000)
    m.seen.clear()
    rd, w = mem.read, mem.write
    mem.put_bytes(ACTION, bytes(0x3000))

    def node(ptr, keys, parent=0, index=0):
        require(len(keys) <= 11, "input node")
        w(ptr, 8, parent)
        w(ptr + 0x34, 2, index)
        w(ptr + 0x36, 2, len(keys))
        for i, key in enumerate(keys):
            w(ptr + 8 + 4*i, 4, key)

    w(ACTION, 8, 0x86 + 13)
    w(ACTION + 0x20, 8, TREE if rows else 0)
    w(ACTION + 0x30, 8, 10001 if oversized else len(rows))
    if len(rows) > 11:
        mid = len(rows) // 2
        node(TREE, [rows[mid]])
        w(ACTION + 0x28, 8, 1)
        for i, keys in enumerate((rows[:mid], rows[mid+1:])):
            ptr = TREE + (i+1)*0x100
            w(TREE + 0x38 + i*8, 8, ptr)
            node(ptr, keys, TREE, i)
    else:
        node(TREE, rows)

    visits, allocations, drops = [], [], []

    def resolve(cpu):
        out, key = cpu.regs[x.RDI], cpu.regs[x.RSI]
        require(cpu.regs[x.RDX] == CTX+0x7c0 and cpu.regs[x.RCX] == CTX+0x90, "classifier context")
        visits.append(key)
        mem.put_bytes(out, bytes(range(112)))
        w(out, 2, 5 if key == FAILURE else 0x1a2)
        if key != FAILURE:
            w(out + 8, 8, int(key == SPOT))
            w(out + 16, 8, MAX if key == 9 else key)
        cpu.regs[x.RAX] = out

    def allocate(cpu):
        allocations.append(cpu.regs[x.RDI])
        require(allocations == [104], "output leaf")
        cpu.regs[x.RAX] = LEAF

    def move(cpu):
        dst, src, length = (cpu.regs[i] for i in (x.RDI, x.RSI, x.RDX))
        mem.copy(dst, src, length)
        cpu.regs[x.RAX] = dst

    def contents(addr):
        root, count = rd(addr, 8), rd(addr + 16, 8)
        if root:
            require(root == LEAF and rd(addr + 8, 8) == 0 and count == rd(LEAF + 0x62, 2), "root")
        else:
            require(count == 0, "null root")
        return [rd(root + 8 + i * 8, 8) for i in range(count)]

    def drop(cpu):
        drops.append(contents(cpu.regs[x.RDI]))

    m.calls = {0x24722C0: drop}
    m.slots = {0x46AAC00: resolve, 0x6355830: allocate, x.MARK_BASE: move, x.MARK_BASE+8: move}
    result = m.run(0x2BDB920, {x.RDI: OUT, x.RSI: ACTION, x.RDX: CTX})
    require(result == OUT, "return pointer")
    tag = rd(OUT, 2)
    if oversized:
        require(tag == 0x158 and ENTRY not in m.seen and not visits, "length guard")
        return
    require(ENTRY in m.seen, "selector")
    expected, seen, error = set(), [], None
    for key in rows:
        seen.append(key)
        if key in (SPOT, FAILURE):
            error = 0x174 if key == SPOT else 5
            break
        expected.add((MAX if key == 9 else key) // 10000)
    require(visits == seen, "classification order")
    if error is None:
        require(tag == 0x1a2 and rd(OUT + 8, 8) == 1 and not drops, "present set")
        require(contents(OUT + 16) == sorted(expected), "group list")
    else:
        require(tag == error and drops == [sorted(expected)], "rejection and partial set")
        if tag == 5:
            require(mem.bytes_at(OUT + 2, 110) == bytes(range(2, 112)), "forwarded payload")
    print("keys", len(rows), "visited", len(seen), "tag", hex(tag), "groups", sorted(expected),
          "drops", len(drops))


def main():
    image = x.load_image()
    print("RE-010 #3924 node #115 sha256", x.SHA256)
    m = x.Machine(image)
    m.real = {ENTRY, INSERT, UPDATE}
    for slot, target in ((0x64E5B38, 0x46AAC00), (0x64DF480, 0x6355830)):
        require(image.relative()[slot] == target, "slot")
        m.memory.statics[slot] = target
    with open(x.BINARY, "rb") as f:
        symbols = ELFFile(f).get_section_by_name(".dynsym")
        for idx, (slot, name) in enumerate(((0x64DF508, "memcpy"), (0x64DF568, "memmove"))):
            sym, = [s for a, k, _, s in image.relocations() if a == slot and k == 6]
            require(symbols.get_symbol(sym).name == name, name)
            m.memory.statics[slot] = x.MARK_BASE + 8*idx
    run(m, [], oversized=True)
    for rows in ROWS:
        run(m, rows)
    require(UPDATE in m.seen, "followed repeated insert")
    print(len(ROWS), "ordered sets and one oversized header")


if __name__ == "__main__":
    main()
