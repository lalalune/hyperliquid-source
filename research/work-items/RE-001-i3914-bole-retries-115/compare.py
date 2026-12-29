"""Static Rust vs #115 replay through the first and second BOLE reserve searches."""
import hashlib
import json
import struct

from verify import ENTRY, HERE, INPUT, SHA, Retry, cases, cpu, require

TREE, DEQUE = 0x35BF460, 0x4556410
MAP, DATA = cpu.HEAP_BASE + 2048, cpu.HEAP_BASE + 4096
KEYS = tuple(range(2, 23, 2))
# Target disp32 fields, in order of use. The second and third are packed doubles.
FACTORS = (0x259, 0x26C, 0x274, 0x2B7, 0x2E4, 0x300, 0x325)


def read(image, addr, size):
    off = image.offset(addr)
    return image.blob[off:off + size]


class Probe:
    """Distinct address space. Resolve only compiler fields used in the replay."""
    def offset(self, va):
        if not ENTRY <= va < ENTRY + len(self.blob):
            raise cpu.EvidenceError(f"unmapped Rust address {va:#x}")
        return va - ENTRY

    def __init__(self, target, *, maximum=None):
        record = json.loads((HERE / "relocations.json").read_text(encoding="utf-8"))
        require(record["target"] == SHA and len(record["fields"]) == 55, "object binding")
        self.blob = bytearray((HERE / "attempts.bin").read_bytes())
        self.tree, self.deque = ENTRY + 5686, ENTRY + 5832
        require(record["sizes"] == [5686, 146, 308] and len(self.blob) == 6140, "extents")
        for start, addr, size, digest in zip((ENTRY, self.tree, self.deque), (ENTRY, TREE, DEQUE),
                                            record["sizes"], record["hashes"], strict=True):
            part = read(self, start, size)
            require(hashlib.sha256(part).hexdigest() == digest, "Rust body")
            require(target.exact_fde(addr) == (addr, addr + size), "target FDE")
            node = read(target, addr, size)
            matches = part == node
            if addr == ENTRY:
                first = next(i for i in range(size) if part[i] != node[i])
                require(first < min(f["offset"] for f in record["fields"]), "early difference")
                print("first raw difference", hex(first), "before first ELF field",
                      "node", node[first:first+8].hex(), "Rust", part[first:first+8].hex())
            if addr != ENTRY:
                require(matches, "reserve search mismatch")
            print(hex(addr), size, "raw identical", matches)
        fields = {f["offset"]: f for f in record["fields"]}
        literals = sorted(at for at, f in fields.items() if "literal" in f)
        for at, node in zip(literals, FACTORS, strict=True):
            literal = bytes.fromhex(fields[at]["literal"])
            disp, = struct.unpack("<i", read(target, ENTRY + node, 4))
            require(literal == read(target, ENTRY + node + 4 + disp, len(literal)), "factor")
            self.resolve(fields[at], 2, ENTRY + len(self.blob))
            self.blob.extend(literal)
        for at, kind, dest in ((0x20C, "max_amount", maximum or Rust.maximum),
                               (0x36C, "search_tree", self.tree), (0x476, "search_tree", self.tree),
                               (0x3A6, "binary_search_by", self.deque), (0x544, "binary_search_by", self.deque)):
            require(kind in fields[at]["to"], "direct call")
            self.resolve(fields[at], 4, dest)
        for at, name in ((0x4E2, "memcpy"), (0x156E, "memcpy"), (0x596, "checks6equity")):
            require(fields[at]["kind"] == 9 and fields[at]["to"].endswith(name), "indirect call")

    def resolve(self, field, kind, addr):
        at = field["offset"]
        require(field["kind"] == kind and field["width"] == 4 and field["addend"] == -4
                and self.blob[at:at+4] == bytes(4), "compiler field")
        struct.pack_into("<i", self.blob, at, addr - (ENTRY + at + 4))


class Rust(Retry):
    maximum = ENTRY + 0x4000
    reserve = ENTRY + 0x327
    join = ENTRY + 0x4BA
    marker = cpu.RAX
    copies = {ENTRY + 0x4E0: 255, ENTRY + 0x156C: 272}


def layout(form):
    """Return key -> reserve address. Include the internal node in the tree case."""
    if form == "empty":
        return {}
    if form == "tree":
        return {key: DATA + page * 0x1000 + index * 176
                for page, keys in enumerate((KEYS[5:6], KEYS[:5], KEYS[6:]))
                for index, key in enumerate(keys)}
    head = 12 if form == "wrapped" else 0
    return {key: DATA + ((head + i) % 16) * 184 + 8 for i, key in enumerate(KEYS)}


def fixture(memory, form, token, slots):
    memory.put_bytes(DATA, bytes(0x3000))
    memory.write(INPUT + 32, 8, MAP)
    memory.write(INPUT + 48, 8, token)
    if form in ("tree", "empty"):
        header = (1 << 63, DATA if slots else 0, int(bool(slots)), len(slots))
        if slots:
            for page, count in enumerate((1, 5, 5)):
                memory.write(DATA + page * 0x1000 + 0x7F2, 2, count)
            memory.put_bytes(DATA + 0x7F8, struct.pack("<QQ", DATA + 0x1000, DATA + 0x2000))
        for key, record in slots.items():
            base, offset = divmod(record - DATA, 0x1000)
            memory.write(DATA + base * 0x1000 + 0x798 + 8 * (offset // 176), 8, key)
    else:
        header = (16, DATA, 12 if form == "wrapped" else 0, len(slots))
        for key, record in slots.items():
            memory.write(record - 8, 8, key)
    memory.put_bytes(MAP, struct.pack("<4Q", *header))
    for key, record in slots.items():
        memory.put_bytes(record + 24, struct.pack("<QQ", key * 100, key))


class Search:
    def step(self, row):
        if row.va in self.real:
            self.searches.append(row.va)
        if row.va == self.equity:
            require(row.op == "calli", "equity call")
            self.hits.append((self.regs[cpu.RSI], self.memory.read(self.regs[cpu.RSP] + 0x58, 8)))
            # Model a distinct, retryable equity failure on each hit.
            self.memory.put_bytes(self.regs[cpu.RDI], bytes([1, 40 + self.iteration]))
            return row.next
        return super().step(row)

    def lookup(self, form, token, amount):
        slots = layout(form)
        self.hits, self.searches = [], []
        result = self.evaluate(amount, [10000, 20000, 30000], None,
                               lambda mem: fixture(mem, form, token, slots))
        attempts = 3 if amount is None else 1
        present = token in slots
        expected_hits = [(slots[token], 101 * token)] * attempts if present and amount != 0 else []
        require(self.hits == expected_hits, "reserve pointer or held balance")
        expected = 0 if form == "empty" else attempts + len(expected_hits)
        helper = self.tree if form == "tree" else self.deque
        require(self.searches == [helper] * expected, "search sequence")
        quantities = [10000, 19800, 27000] if amount is None else [amount]
        # None has no defined payload byte.
        if present and amount == 0:
            require(result[:3] == (0, [0], 2), "zero amount")
        else:
            marker = 39 + attempts if present else 9
            require(result == (attempts if amount is None else 0, quantities, 3, marker), "refusal")
        return result[:3], self.hits, len(self.searches)


class NodeSearch(Search, Retry):
    equity = 0x2BB57BE
    tree, deque = TREE, DEQUE


class RustSearch(Search, Rust):
    equity = ENTRY + 0x594


def main():
    target = cpu.load_image(expected=SHA)
    probe = Probe(target)
    source = RustSearch(probe)
    source.tree, source.deque = probe.tree, probe.deque
    node = NodeSearch(target)
    for machine in (node, source):
        machine.real = {machine.tree, machine.deque}
    expected = [node.evaluate(*args) for args in cases()]
    require(expected == [source.evaluate(*args) for args in cases()], "retry results")
    print("node #115", SHA, len(expected), "paired retry cases")
    for form in ("empty", "tree", "linear", "wrapped"):
        count = searches = hits = 0
        for token in (*range(25), 2**64 - 1):
            for amount in (0, 1, 2**64 - 1, None):
                args = form, token, amount
                actual = source.lookup(*args)
                require(node.lookup(*args) == actual, "paired search")
                count += 1
                searches += actual[2]
                hits += len(actual[1])
        print(form, count, "paired cases,", searches, "search calls,", hits, "equity calls per image")
    # A nonzero index in the left child or wrapped deque exercises each stride.
    for off, old, form in ((0x386, 176, "tree"), (0x490, 176, "tree"),
                           (0x3E0, 184, "wrapped"), (0x576, 184, "wrapped")):
        require(probe.blob[off] == old, "stride site")
        altered = RustSearch(probe, {ENTRY + off: old - 8})
        altered.tree, altered.deque, altered.real = source.tree, source.deque, source.real
        try:
            altered.lookup(form, 4, 1)
        except cpu.EvidenceError as error:
            require(str(error) == "reserve pointer or held balance", "unexpected rejection")
            print("Rust", hex(off), form, "stride corruption detected")
        else:
            raise cpu.EvidenceError("undetected stride corruption")
    for off, old, new in ((0x525, 3, 2), (0x514, 0xFB, 0xFA), (0xB9, 0x3F, 0x3E), (0xD7, 0x3F, 0x3E)):
        require(probe.blob[off] == old, "Rust mutation site")
        altered = Rust(probe, {ENTRY + off: new})
        changed = sum(altered.evaluate(*args) != result for args, result in zip(cases(), expected, strict=True))
        require(changed, "undetected mutation")
        print("Rust", hex(off), "changed", changed, "cases")


if __name__ == "__main__":
    main()
