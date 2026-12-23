"""Static #115 wrapper differential. Only the locally built Rust comparator runs."""
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "RE-010-node115-dispatch-arm-emulation"))
import emulate as e

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
image = e.X.load_image(expected=SHA)
entries = e.load_entries()
chains = {
    "central": (0x2DB5DA0, 0x24CA4F0, 0x2424400, 0x24C05C0, 0x24E2310),
    "timed": (0x4DC91F0, 0x57F9BF0, 0x4DA56B0, 0x57EFCE0, 0x58120D0),
}
chains["recording"] = chains["timed"]
e.REAL_HELPERS_BY_INDEX[65] = frozenset().union(*chains.values())
populate = e.populate_wrapper_state
seen = set()


def check(value, detail):
    if not value:
        raise ValueError(detail)


class Trace(e.TracingMachine):
    def step(self, row):
        if row.op == "call" and row.target in self.real:
            seen.add((image.fde(row.va)[0], row.va, row.target))
        return super().step(row)


def setup(machine, copy, idx, opts):
    arg = populate(machine, copy, idx, opts)
    mem = machine.memory
    # Memory.copy snapshots the source before writing, including for memmove.
    mem.statics[0x64DF568] = e.FAKE_MEMCPY
    base = e.CTX1 + e.COPY_OFFSETS[copy]["evm_map"]
    cap, head, rows = opts["state"]
    for i, value in enumerate((cap, e.EVM_NODE, head, len(rows))):
        mem.write(base + 8*i, 8, value)
    mem.put_bytes(e.EVM_NODE, bytes([0xcd]) * (56*cap))
    for i, row in enumerate(rows):
        addr = e.EVM_NODE + 56*((head+i) % cap)
        mem.put_bytes(addr, row[:20])
        mem.put_bytes(addr+24, row[20:])
    return arg


e.populate_wrapper_state = setup


def target(copy, state, key, enabled, payload, patch=None):
    m = Trace(image, patch)
    entry = entries[copy, 65]["wrapper"]
    r = e.run_generic(image, copy, entry, 65, machine=m, opts=dict(
        caller=key, evm_enabled=enabled, evm_payload=payload, state=state))
    check(r["status"] == "ok" and r["out0"] in (14, 15), r)
    check(r["out0"] == 14 or r["outtag"] == 0x92, r)
    check(set(r["called"]) <= set(chains[copy]) | set(e.ROLES[copy].values()) | {0x57F8FF0}, r)
    mem = m.memory
    base = e.CTX1 + e.COPY_OFFSETS[copy]["evm_map"]
    cap, ptr, head, n = (mem.read(base + 8*i, 8) for i in range(4))
    check(cap == state[0] and ptr == e.EVM_NODE and head < cap and n <= cap, r)
    rows = []
    for i in range(n):
        addr = ptr + 56*((head+i) % cap)
        rows.append(mem.bytes_at(addr, 20) + mem.bytes_at(addr+24, 29))
    return r["outtag"] if r["out0"] == 15 else 0, (cap, head, rows)


def key(i):
    return e.USER_ADDR[:19] + bytes([i])


def fixture(n, head, cap=8):
    return cap, head, [key(2*i+2) + bytes([i+1])*16 +
                       bytes.fromhex("1a40f600") + (i+1).to_bytes(4, "little") +
                       bytes(4) + bytes([i % 2]) for i in range(n)]


def render(fields, rows):
    return " ".join([*map(str, fields), *(row.hex() for row in rows)])


def compare(copy, state, k, enabled, payload, patch=None):
    cap, head, rows = state
    line = render((cap, head, len(rows), enabled, payload, key(k).hex()), rows)
    error, after = target(copy, state, key(k), enabled, payload, patch)
    raw = render((error, after[1], len(after[2])), after[2])
    rust = subprocess.check_output([sys.argv[1]], input=line+"\n", text=True).strip()
    if patch:
        check(raw != rust, ("undetected", patch))
        print("mutant", hex(next(iter(patch))), "target", raw, "Rust", rust)
    else:
        check(raw == rust, (copy, line, raw, rust))
    return after, raw


print("node115", SHA)
for copy, chain in chains.items():
    wrapper = entries[copy, 65]["wrapper"]
    print(copy, "FDE", *(f"{a:x}-{b:x}" for a, b in map(image.exact_fde, (wrapper, *chain))))
    seen.clear()
    count = 0
    for n, head, cap in [(0, 0, 8), (4, 0, 8), (4, 6, 8), (7, 5, 8), (63, 60, 64)]:
        for k in (range(1, 2*n+2) if n < 8 else (1, 62, 63, 65, 126, 127)):
            for payload in (0, 1):
                compare(copy, fixture(n, head, cap), k, 1, payload)
                count += 1
    for enabled, payload in ((0, 0), (0, 1), (0, 2), (1, 2)):
        compare(copy, fixture(4, 6), 5, enabled, payload)
        count += 1
    state = fixture(0, 0)
    for payload in (0, 1, 1, 0, 2):
        state, raw = compare(copy, state, 5, 1, payload)
        count += 1
        if copy == "central":
            print("sequence", payload, "target=Rust", raw)
    entry, search, default, insert, move = chain
    for edge in ((wrapper, entry), (wrapper, default), (entry, search), (default, insert), (insert, move)):
        check(any((a, b) == edge for a, _, b in seen), edge)
    print("calls", *(f"{site:x}->{dest:x}" for _, site, dest in sorted(seen)))
    print(copy, count, "equal")
for addr, old, new, payload in [(0x242443e, 0x1a, 0x1b, 0), (0x2c1d8e1, 0x1c, 0x1b, 1),
                                (0x2c1d8b6, 2, 0, 0)]:
    check(image.blob[image.offset(addr)] == old, hex(addr))
    compare("central", fixture(0, 0), 5, 1, payload, {addr: new})
