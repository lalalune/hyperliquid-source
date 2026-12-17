"""RE-006 static TWAP drain twins, edges and corruption controls."""
from hashlib import sha256
from pathlib import Path
import subprocess

import capstone

node = Path("artifacts/node/115/hl-node")
data = node.read_bytes()
digest = sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-006 #115", digest, "capstone", capstone.__version__)
frames = subprocess.check_output(["readelf", "-wf", node], text=True)
relocs = subprocess.check_output(["readelf", "-Wr", node], text=True)
for slot, symbol in [(0x64df4a0, "635de30"), (0x64e80f8, "59624d0"),
                     (0x64dfb50, "memcmp@GLIBC_2.2.5 + 0")]:
    row = next(r for r in relocs.splitlines() if r.startswith(f"{slot:016x} "))
    assert row.endswith(symbol)
    print(row)

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def body(start, size):
    end = start + size
    print(next(r for r in frames.splitlines() if f"pc={start:016x}..{end:016x}" in r))
    raw = data[start-4096:end-4096]
    print("sha256", sha256(raw).hexdigest())
    return raw


def decode(raw, start):
    rows = list(md.disasm(raw, start))
    assert sum(i.size for i in rows) == len(raw)
    return rows


def show(i):
    print(f"{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())


def target(i):
    if i.bytes[0] == 0xe8:
        return i.operands[0].imm
    assert i.bytes[:2] == b"\xff\x15"
    return i.address + i.size + i.disp


def inspect(raw, base, collector, verbose):
    other = []
    calls = []
    for i in decode(raw, base):
        if i.mnemonic == "call":
            calls.append(target(i))
            other.append((i.address-base, bytes(i.bytes[:-4])))
            if verbose:
                show(i)
        else:
            other.append((i.address-base, bytes(i.bytes)))
            if verbose and base == 0x5a15290:
                show(i)
    assert calls == [0x4ecae60, 0x64dfb50, 0x57f4ac0, 0x57f36b0, 0x4ecae60,
                     0x4ecae60, 0x64e80f8, collector, 0x64df4a0, 0x63f0a50]
    return other


for i in decode(body(0x4ecae60, 0x424), 0x4ecae60):
    if i.address < 0x4ecaf00:
        show(i)

for index, (collector, slice_va) in enumerate([
    (0x5b315b0, 0x5a33760), (0x5b2fd20, 0x5a31640),
    (0x5b2ee50, 0x5a32be0), (0x5b2f650, 0x5a305e0),
]):
    base = 0x5a15290 + index * 0x490
    raw = body(base, 0x48d)
    shape = inspect(raw, base, collector, True)
    if not index:
        reference = shape
    assert shape == reference
    rows = decode(body(collector, 0x435), collector)
    sites = [i for i in rows if i.mnemonic == "call" and target(i) == slice_va]
    assert [i.address-collector for i in sites] == [0x6d, 0x24e]
    for i in rows:
        if i in sites or (not index and i.address < collector + 0x85):
            show(i)
    # Invert the user miss and order miss, change JBE to JA, redirect dispatch.
    for offset in [0x1e5, 0x24c, 0x27c, 0x44e]:
        changed = bytearray(raw)
        changed[offset] ^= 1
        try:
            assert inspect(bytes(changed), base, collector, False) == reference
        except AssertionError:
            print("rejected mutation", hex(base+offset))
        else:
            raise ValueError("surviving mutation")
print("4 drains, 40 call sites, 8 slice edges, 16 rejected mutations")
