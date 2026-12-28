"""Interpret #115 0x2bb7270 with and without the independent optional quantity."""
from collections import Counter
import struct
import sys

from verify import HERE, MAX, OUT, POOLS, REQUEST, SHA, STATE, TOKEN, USER, Quote, cases, cpu, require

INPUT = cpu.HEAP_BASE + 0x3600
OUTER = INPUT + 512


class Settlement(Quote):
    entry = 0x2BB7270
    conversion, equity, cap_site, scale_site = 0x2BB79A5, 0x2BB885A, 0x2BB802F, 0x2BB8240
    quantity_reg = capped_reg = cpu.R14
    moved_offset = 0x108
    copies = Quote.copies + (272,)
    explicit = None
    clock = bytes(12)
    policy = None

    def run(self, entry, args, stack=()):
        # The wrapper passes a 0x60-byte request and one additional map layer.
        m = self.memory
        m.put_bytes(INPUT, bytes(1024))
        m.put_bytes(OUTER, struct.pack("<5Q", 1, POOLS, 0, 0, POOLS))
        op, bound = struct.unpack("<QQ", m.bytes_at(REQUEST, 16))
        m.put_bytes(INPUT, struct.pack("<7Q", int(self.explicit is not None), self.explicit or 0,
                                       op, bound, OUTER, STATE + 0x90, TOKEN))
        m.put_bytes(INPUT + 0x38, self.clock)
        m.put_bytes(INPUT + 0x44, bytes(range(20)))
        m.put_bytes(INPUT + 0x58, bytes(self.policy or (2 * (1 - self.mode), 3 ^ self.mode)))
        before = m.bytes_at(INPUT, 1024)
        self.iterations = 0
        result = super().run(entry, {cpu.RDI: OUT, cpu.RSI: USER, cpu.RDX: INPUT})
        require(result == OUT and m.bytes_at(INPUT, 1024) == before, "settlement inputs")
        if m.read(OUT, 8) < 2:
            require(m.bytes_at(OUT + 0xF0, 20) == bytes(range(20)), "address")
            require(m.read(OUT + 0x110, 1) == int(op in (1, 2)), "flow direction")
        return result

    def step(self, row):
        if row.va == 0x2BB7400:
            self.iterations += 1
        return super().step(row)


def replay(image):
    stored = (HERE / "vectors.txt").read_text().splitlines()[1:]
    m = Settlement(image)
    rows = ["row amount tag code moved,shares,carried,total,cash,fees,pending"]
    counts = Counter()
    for i, (case, vector) in enumerate(zip(cases(), stored, strict=True)):
        expected = vector.split()[14:]
        for amount in dict.fromkeys((None, case[1], 0, min(MAX, case[1] + 1))):
            m.explicit = amount
            flags = []
            for m.mode in (0, 1):
                result = m.evaluate(*case)
                if amount is not None:
                    require(m.iterations == 1 and result[:3] == (0, "-", str(amount)), "explicit attempt")
                elif case[-1]:
                    require(list(map(str, result)) == expected, f"computed amount {i}")
                    counts["computed pairs"] += 1
                else:
                    require(result[-2] == 3 and m.memory.read(OUT + 8, 1) == 12, "missing reserve")
                    counts["lookup refusals"] += 1
                tag, state = result[-2:]
                code = m.memory.read(OUT + 8, 1) if tag == 3 else "-"
                flags.append((tag, code, state))
            require(flags[0] == flags[1], "deposit mode difference")
            counts[f"tag {tag} code {code}"] += 1
            if amount == case[1] and [str(tag), state] != expected[-2:]:
                counts["changed from portfolio"] += 1
            rows.append(f"{i} {amount} {tag} {code} {state}")
    print("settlement cases", len(rows) - 1, "both modes", dict(counts))
    return "\n".join(rows) + "\n"


if __name__ == "__main__":
    image = cpu.load_image(expected=SHA)
    start, end = image.exact_fde(Settlement.entry)
    require(end - start == 9763, "settlement FDE")
    print("node #115", SHA, hex(start), hex(end))
    observed = replay(image)
    path = HERE / "settlement.txt"
    if sys.argv[1:] == ["--write"]:
        path.write_text(observed)
    require(path.read_text() == observed, "stored settlement cases")
    samples = list(cases())
    for pc, old, new, index, amount in (
            (0x2BB7DF9, 0x85, 0x84, next(i for i, c in enumerate(samples)
                                          if c[0:2] == (1, 100) and c[9] == MAX - 95), 100),
            (0x2BB8DE4, 0x92, 0x96, 3, 1),
            (0x2BB8DE8, 8, 7, 3, 2)):
        require(image.blob[image.offset(pc)] == old, "settlement patch site")
        observations = []
        for patches in (None, {pc: new}):
            m = Settlement(image, patches)
            m.explicit = amount
            tag, state = m.evaluate(*samples[index])[-2:]
            code = m.memory.read(OUT + 8, 1) if tag == 3 else "-"
            observations.append((m.iterations, tag, code, state))
        require(observations[0][1:] != observations[1][1:], "undetected settlement mutation")
        print(hex(pc), "attempts, tag, code, output", *observations)
