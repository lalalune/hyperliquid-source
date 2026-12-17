"""Concrete traces for the two storage representations at exchange+0xa18."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[3]/"tools"))
import order_gate_checks_115 as c

START = 0x2a8ab70
LOCATE = 0x24cd450
MAPPING = c.CTX+0xa18


def check(cond, msg):
    if not cond:
        raise ValueError(msg)


def key(i):
    # 0..63 exercise changes after a 19-byte prefix. Higher numbers differ at the high end.
    return bytes([0x80 if i < 64 else 0xfe]) + bytes(range(1, 19)) + bytes([3*(i % 64)])


def read(m, at):
    return bytes(m.mem[at+j] for j in range(20))


class Machine(c.Machine):
    def call(self, target, where):
        if target == LOCATE:
            check(where-START in (0x116, 0x262), "unknown ring call")
            self.events.append(("ring", read(self, self.get(c.RSI, 64))))
            sp = self.get(c.cpu.RSP, 64) - 8
            self.set_reg(c.cpu.RSP, sp)
            self.store(sp, 8, self.pc)
            self.pc = target
            return
        check(target == c.MEMCMP_MARK, f"unknown call {target:#x}")
        check(self.get(c.RDX, 64) == 20, "memcmp size")
        if where in (START+0xb1, START+0x1a3):
            self.events.append(("first" if where == START+0xb1 else "second",
                                read(self, self.get(c.RDI, 64))))
        super().call(target, where)


def tree(m, keys, mapping):
    c.put_word(m, MAPPING, c.MIN64)
    c.put_word(m, MAPPING+8, c.NODES if keys else 0)
    c.put_word(m, MAPPING+16, int(len(keys) > 11))
    c.put_word(m, MAPPING+24, len(keys))

    def place(node, rows):
        c.put_word(m, node+0x8ce, len(rows), 2)
        for j, item in enumerate(rows):
            c.put(m, node+0x7f0+j*20, key(item))
            c.put(m, node+8+0xb8*j+0xa0, key(mapping[item]))

    if len(keys) > 11:
        check(len(keys) == 23, "unexpected two-level tree size")
        place(c.NODES, [keys[11]])
        for i in range(2):
            child = c.NODES+(i+1)*0x1000
            c.put_word(m, c.NODES+0x8d0+8*i, child)
            place(child, keys[12*i:12*i+11])
    elif keys:
        place(c.NODES, keys)


def evaluate(image, layout, keys, mapping, query, head=0):
    m = Machine(image, {c.MEMCMP_MARK: c.memcmp_hook})
    m.events = []
    image.slots[c.SLOT_MEMCMP] = c.MEMCMP_MARK
    c.put_word(m, c.SLOT_MEMCMP, c.MEMCMP_MARK)
    m.set_reg(c.cpu.RSP, c.cpu.STACK)
    m.store(c.cpu.STACK, 8, c.cpu.RETURN_MARK)
    m.set_reg(c.RDI, c.OUT)
    m.set_reg(c.RSI, c.CTX)
    m.set_reg(c.RDX, c.KEYP)
    c.put(m, c.KEYP, key(query))
    if layout == "ring":
        cap = len(keys)+1
        c.place_set(m, c.Box(kind="ring", head=head, cap=cap,
                              keys=[key(i) for i in keys]), MAPPING, 0xd0)
        for j, item in enumerate(keys):
            c.put(m, c.RING+0xd0*((head+j) % cap)+0xb8, key(mapping[item]))
    else:
        tree(m, keys, mapping)
    check(c.run(m, START) == "ret", "failed return")
    first = mapping.get(query)
    result = mapping.get(first, first)
    check(m.get(c.RAX, 64) == c.OUT and m.mem[c.OUT] == int(result is not None),
          "result tag")
    if result is not None:
        check(read(m, c.OUT+1) == key(result), "wrong address")
    if layout == "ring":
        check(m.events == [("ring", key(i)) for i in ([query] if first is None else [query, first])],
              "ring keys")
    else:
        count = sum(kind == "first" for kind, _ in m.events)
        check((not keys or count > 0) and (len(m.events) > count) == (first is not None),
              "tree search count")
        check(m.events == [("first", key(query))]*count +
              ([("second", key(first))]*(len(m.events)-count) if first is not None else []),
              "tree keys")
    return m.seen, (result, len(m.events), len(m.log))


def vectors():
    for size in (0, 1, 2, 3, 11, 23):
        keys = list(range(2, 2*size+2, 2))
        mappings = {
            "identity": dict(zip(keys, keys)),
            "absent": {x: x+1 for x in keys},
            "cycle": dict(zip(keys, keys[1:]+keys[:1])),
            "reverse": dict(zip(keys, keys[::-1])),
            "next": {x: x+2 for x in keys},
            "root": {x: keys[size//2] for x in keys},
        } if size else {"empty": {}}
        layouts = [("tree", 0), ("ring", 0)]
        if size > 1:
            layouts.append(("ring", size))
        for rule, mapping in mappings.items():
            for layout, head in layouts:
                for query in sorted(set(keys+[0, 1, size+2, 61, 65])):
                    yield layout, head, keys, rule, mapping, query


def run(blob):
    image = c.cpu.Image(blob)
    seen = set()
    rows = ["layout\thead\tkeys\trule\ttargets\tquery\tresolved\tevents\tcomparisons"]
    for layout, head, keys, rule, mapping, query in vectors():
        visited, (result, events, calls) = evaluate(image, layout, keys, mapping, query, head)
        seen.update(visited)
        rows.append("\t".join([layout, str(head), ",".join(map(str, keys)), rule,
                               ",".join(str(mapping[i]) for i in keys), str(query),
                               "-" if result is None else str(result), str(events), str(calls)]))
    return seen, "\n".join(rows)+"\n"


if __name__ == "__main__":
    import hashlib

    blob = c.TARGET.read_bytes()
    check(hashlib.sha256(blob).hexdigest() == c.SHA256, "wrong Linux #115 digest")
    seen, content = run(blob)
    check(content == Path(__file__).with_name("vectors.tsv").read_text(), "changed vectors")
    print(f"node #115 {c.SHA256}")
    print(f"{len(content.splitlines())-1} lookup vectors agree, {len(seen)} instruction addresses")
