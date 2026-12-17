"""Resolve only object relocation fields. Compare static traces on separate images."""
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import capstone
import subprocess

q = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("drain", q.parent/"dispatch-drain/check.py")
d = importlib.util.module_from_spec(spec)
spec.loader.exec_module(d)
g, t = d.g, d.t
out = Path(sys.argv[1])
sha = lambda b: hashlib.sha256(b).hexdigest()
sources = {p.name: sha(p.read_bytes()) for p in sorted(out.glob("*.rs"))}
print(sources)
digest = sha(json.dumps(sources, sort_keys=True).encode())
bodies = {}
for path in sorted(out.glob("*.o")):
    table = subprocess.check_output(["objdump", "-r", path], text=True)
    for line in subprocess.check_output(["objdump", "-h", path], text=True).splitlines():
        parts = line.split()
        if len(parts) < 3 or not parts[1].startswith(".text."):
            continue
        name = parts[1]
        if not any(x in name for x in ("8dispatch8dispatch", "16binary_search_by", "3pop17h", "4push17h")):
            continue
        fields = []
        header = f"RELOCATION RECORDS FOR [{name}]:"
        if header in table:
            rows = table.split(header)[1].strip().split("\n\n")[0].splitlines()[1:]
            for r in rows:
                offset, kind, sym = r.split()
                assert sym.endswith("-0x0000000000000004")
                fields.append((int(offset, 16), {"R_X86_64_PLT32":4, "R_X86_64_GOTPCREL":9}[kind],
                               sym.split("-")[0]))
        offset, size = int(parts[5], 16), int(parts[2], 16)
        bodies[name[6:]] = path.read_bytes()[offset:offset+size], fields
assert len(bodies) == 5, bodies.keys()
addresses = {}
for name, (data, fields) in bodies.items():
    if "binary_search_by" in name:
        addresses[name] = d.outer if fields else d.inner
    elif "3pop17h" in name:
        addresses[name] = d.pop
    elif "4push17h" in name:
        addresses[name] = d.push
    else:
        caller = name
assert set(addresses.values()) == {d.outer, d.inner, d.pop, d.push}
slot = 0x7000000
cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def place(name, va, index=None):
    raw, fields = bodies[name]
    target = g.raw(va, g.image.exact_fde(va)[1]-va)
    code = bytearray(raw)
    edges = []
    for offset, kind, sym in fields:
        if sym in addresses:
            dest = addresses[sym]
        elif sym == "memcmp":
            dest = 0x64dfb50
        elif "grow_one" in sym:
            dest = 0x64e5c18
        elif "from_iter" in sym:
            dest = list(g.collectors)[index%2]
        elif "2cb4call" in sym:
            dest = d.visits[index]
        elif "rust_dealloc" in sym:
            dest = slot
        else:
            assert sym == "_Unwind_Resume", sym
            dest = 0x63f0a50
        assert kind in (4, 9) and raw[offset-1] == (0xe8 if kind == 4 else 0x15)
        code[offset:offset+4] = (dest-va-offset-4).to_bytes(4, "little", signed=True)
        edges.append([offset, kind, sym, hex(dest)])
    print(json.dumps(dict(target=t.SHA256, source_sha256=digest, address=hex(va),
          label=name, dependency="rust-alloc" if index is None else None,
          size=len(raw), target_size=len(target), target_body_sha256=sha(target),
          compiler_hex=raw.hex(), relocations=edges, raw_exact=raw == target,
          placed_exact=code == target, placed_sha256=sha(code)), sort_keys=True))
    if index is None:
        assert code == target
        for i in range(len(code)):
            code[i] ^= 1
            assert code != target
            code[i] ^= 1
    else:
        assert code != target and len(edges) == 13
        assert [e[3] for e in edges] == [hex(a) for a in (
            list(g.collectors)[index%2], d.visits[index], slot, d.pop, 0x64dfb50,
            d.outer, d.inner, d.visits[index], 0x64e5c18, d.push, slot, slot, 0x63f0a50)]
    return code


helpers = {}
for name, va in sorted(addresses.items()):
    helpers.update(enumerate(place(name, va), va))


class Candidate(d.Drain):
    def __init__(self, patches):
        super().__init__(patches)
        m = self.machine
        m.memory.statics[slot] = t.MARK_BASE+slot
        m.slots[t.MARK_BASE+slot] = self.dealloc

    def dealloc(self, m):
        assert self.held.pop(m.regs[t.RDI]) == m.regs[t.RSI]
        assert m.regs[t.RDX] == 8


for index in range(4):
    va = 0x5a164d0+index*0x640
    code = place(caller, va, index)
    returns = [i.address-va for i in cs.disasm(code, va) if i.mnemonic == "ret"]
    assert len(returns) == 1
    native = d.Drain()
    candidate = Candidate(helpers | dict(enumerate(code, va)))
    candidate.return_offset = returns[0]
    lines = []
    seen = set()
    for n in (0, 1, 2, 4, 9, 17, 33):
        for mode in range(16):
            expected = native.run(index, n, mode)
            actual = candidate.run(index, n, mode)
            assert actual == expected
            seen.update(candidate.machine.seen)
            lines.append(actual+"\n")
    assert set(addresses.values()) <= seen
    print("compiled instruction starts reached", sum(va <= pc < va+len(code) for pc in seen), "of", len(list(cs.disasm(code, va))))
    print(hex(va), len(lines), sha("".join(lines).encode()))
    assert code[0x4ac] == 112
    code[0x4ac] = 104
    bad = Candidate(helpers | dict(enumerate(code, va)))
    bad.return_offset = returns[0]
    trace = bad.run(index, 17, 7)
    assert trace != native.run(index, 17, 7)
    print("wrong ring stride", hex(va+0x4ac), trace)
