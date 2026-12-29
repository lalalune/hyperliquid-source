"""Static Linux #115 diagnostic traces. Only the rebuilt probes execute."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import capstone

sys.path.insert(0, "tools")
import x86_115 as X

assert X.SHA256 == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
img = X.load_image()
rel = img.relative()
debug, display = 0x16087a0, 0x1609a70
seen = set()
common = {0x64df6f0: 0x1680500, 0x64dfad0: 0x167d950,
          0x6407910: 0x1686bd0, 0x64e00a0: 0x1686bd0}
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def render(error, mode, fail, slots, patches=None, extra=(), real=()):
    cpu = X.Machine(img, patches)
    cpu.real = {debug, *common.values(), *slots.values(), *real}
    mem = cpu.memory
    mem.statics.update(common | slots)
    for address, data in extra:
        mem.put_bytes(address, data)
    arg, value, fmt, table, sink = [X.HEAP_BASE+n*256 for n in range(1, 6)]
    mem.write(arg, 8, value)
    mem.put_bytes(value, error)
    mem.put_bytes(fmt, struct.pack("<3Q", sink, table, (mode & 1) << 23))
    mem.write(table+24, 8, 0xf0000010)
    calls = []

    def write(m):
        assert m.regs[X.RDI] == sink
        calls.append(mem.bytes_at(m.regs[X.RSI], m.regs[X.RDX]).hex())
        m.regs[X.RAX] = int(len(calls) == fail)

    cpu.slots[0xf0000010] = write
    cpu.run(display if mode >= 2 else debug, {X.RDI: value if mode >= 2 else arg, X.RSI: fmt})
    seen.update(cpu.seen)
    return cpu.regs[X.RAX] & 255, calls


def compare(cases, run):
    assert len(sys.argv) == 3
    print("RE-005 Linux x86-64 #115", X.SHA256, sys.version.split()[0], capstone.__version__)
    for tool in ("rustc", "cargo"):
        print(subprocess.check_output([tool, "-V"], text=True).strip())
    for path in ("tools/x86_115.py", "src/bincode-fork/Cargo.lock",
                 "src/bincode-fork/src/error.rs", "src/bincode-fork/src/de.rs"):
        print(path, hashlib.sha256(Path(path).read_bytes()).hexdigest())
    rows, traces = [], []
    for case in cases:
        for mode in range(4):
            status, writes = run(case, mode, 0)
            assert status == 0
            if mode == 0:
                compact = writes
            if mode >= 2:
                assert writes == compact
            for fail in range(len(writes)+2):
                err, actual = run(case, mode, fail)
                assert err == int(0 < fail <= len(writes))
                assert actual == writes[:fail or None]
                rows.append(f"{case} {mode} {fail}")
                traces.append(f"{err} {','.join(actual)}")
    for executable in sys.argv[1:]:
        rust = subprocess.check_output([executable], input='\n'.join(rows)+'\n', text=True)
        for row, target, found in zip(rows, traces, rust.splitlines(), strict=True):
            assert target == found, (row, target, found)
        print("matched", len(rows), hashlib.sha256(Path(executable).read_bytes()).hexdigest())
    for row, trace in zip(rows, traces, strict=True):
        print(row, trace, sep='\t')
    print("failures", sum(t.startswith("1 ") for t in traces))


def evidence(tag, arm, edges, sites, extra=()):
    base = 0x46a86c
    entry = base + 4*tag
    word = img.blob[img.offset(entry):img.offset(entry)+4]
    assert base + int.from_bytes(word, 'little', signed=True) == arm and arm in seen
    print("dispatch", hex(entry), word.hex(), hex(arm))
    windows = {}
    for registry in ("fp-serialization", "dep-rust-core-01"):
        path = Path(f"research/byte-windows/{registry}.json")
        windows.update({w["start"]: w for w in json.loads(path.read_text(encoding="utf-8"))["windows"]})
    for s, dst in (common | edges).items():
        assert rel[s] == dst
        print("RELATIVE", hex(s), hex(dst))
    left = seen.copy()
    total = 0
    for va in sorted({debug, display, *common.values(), *edges.values(), *extra}):
        _, end = img.exact_fde(va)
        body = img.blob[img.offset(va):img.offset(va)+end-va]
        digest = hashlib.sha256(body).hexdigest()
        ins = list(md.disasm(body, va))
        assert sum(i.size for i in ins) == len(body)
        print(hex(va), hex(end), digest, sum(i.address in seen for i in ins), "of", len(ins))
        if va in windows:
            row = windows[va]
            src = row["source"]
            off = src.get("offset", 0)
            assert src["encoding"] == "binary" and end == row["end"]
            data = Path(src["path"]).read_bytes()[off:off+len(body)]
            assert body == data and digest == src["body_sha256"]
            total += len(body)
            print("raw equal", row["id"], src["path"], off, len(body))
        for i in ins:
            if i.address in left:
                left.remove(i.address)
                print(hex(i.address), i.bytes.hex(), (i.mnemonic+' '+i.op_str).rstrip())
                if i.address in sites:
                    delta, expected = sites.pop(i.address)
                    addr = i.address+i.size+i.operands[-1].mem.disp+delta
                    assert addr == expected
                    print("reference", hex(i.address), delta, hex(addr))
    assert not left and not sites, (left, sites)
    print("existing raw bytes", total)


if __name__ == "__main__":
    edges = {0x6403220: 0x1609930}
    slots = edges.copy()
    for n in range(13):
        s = 0x6403308 + 8*n
        slots[s] = rel[s]
        size, = struct.unpack_from("<Q", img.blob, img.offset(0x46aa30+8*n))
        off = img.offset(rel[s])
        print(n, hex(s), hex(rel[s]), size, img.blob[off:off+size].hex())

    def run(n, mode, fail, patches=None):
        return render(bytes([4, n]), mode, fail, slots, patches)

    compare(range(13), run)
    evidence(4, 0x1608902, edges, {
        0x1609a80: (0, debug), 0x1609a93: (0, 0x43b857), 0x1609a9f: (0, 0x64df6f0),
        0x1608935: (24, 0x6403220), 0x1608d5d: (0, 0x64dfad0)})
    for va, before, after in [(0x1608902, "49ffc4", "909090"),
                              (0x1608947, "0d", "0c"), (0x1608919, "11", "10")]:
        off = img.offset(va)
        assert img.blob[off:off+len(before)//2].hex() == before
        bad = run(6, 3, 0, {va+i:b for i, b in enumerate(bytes.fromhex(after))})
        assert bad != run(6, 3, 0)
        print("rejected", hex(va), before, after, bad)
