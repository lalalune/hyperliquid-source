"""RE-012 #11360. Interpret the outgoing NV request through the first response-read call."""
import csv
import gc
import hashlib
import importlib.util
import sys
from collections import Counter
from pathlib import Path
from struct import pack, unpack

HERE = Path(__file__).resolve().parent
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
spec = importlib.util.spec_from_file_location("frame_writer",
    HERE.parent / "RE-012-i3911-frame-writer-replay/verify.py")
W = importlib.util.module_from_spec(spec)
spec.loader.exec_module(W)
X = W.X
NV, RPC, CONNECT, READ = 0x5a82670, 0x5a6a640, 0x5ab3b90, 0x5a6b78c
ENCODE, SIZE, WRITE = 0x5861830, 0x5aaa740, 0x5aaab70
REAL = {RPC, 0x5a4aa40, ENCODE, 0x4e481b0, 0x58241f0, SIZE, WRITE,
        0x58220e0, 0x5822b90, 0x5821f30, 0x5822910}
F = X.HEAP_BASE + 0x4000
IP = bytes.fromhex("c0000242")  # synthetic TEST-NET-1 octets
MAX = (1 << 64) - 1
BLOCKS = [(17, 18), (1, 3), (4, 5), (1, 100), (0, 0), (242, 250), (242, 251),
          (250, 251), (251, 252), (65535, 65536), (65536, 65537),
          (2**32 - 1, 2**32), (2**32, 2**32 + 98), (MAX - 99, MAX), (MAX, MAX)]
CASES = [(0, a, b) for a, b in BLOCKS] + [(1, 0, 0), (2, 0, 0)]


class Stop(Exception):
    pass


class Outgoing(W.Run):
    def connect(self, m):
        dst, addr, cx = (m.regs[k] for k in (X.RDI, X.RSI, X.RDX))
        self.endpoint = m.memory.bytes_at(addr, 8)
        assert self.endpoint == bytes(2) + IP + pack("<H", 4002) and cx == W.CX
        # Immediately ready stream. Only the traffic pointer and port are needed.
        m.memory.put_bytes(dst, bytes(0x98))
        m.memory.write(dst + 0x78, 8, W.TRAFFIC)
        m.memory.write(dst + 0x90, 2, m.memory.read(addr + 6, 2))

    def poll_write(self, m):
        stream, cx, ptr, n = (m.regs[k] for k in (X.RDI, X.RSI, X.RDX, X.RCX))
        assert stream == self.base + 0x980 and cx == W.CX
        if not self.offered:
            self.wire = m.memory.bytes_at(ptr, n)
            self.wire_ptr = ptr
        assert ptr == self.wire_ptr + len(self.written)
        assert m.memory.bytes_at(ptr, n) == self.wire[len(self.written):]
        super().poll_write(m)

    def observe_step(self, row):
        m, pc = self.m, row.va
        r, mem = m.regs, m.memory
        if pc == 0x5a826b5:  # after NV prologue, supply live-ins of one producer
            r[X.R12], r[X.R14], r[X.RBP] = F + 0x1f98, F + 0x1fa0, F + 0x2b0
            return 0x5a83620 if self.tag == 0 else 0x5a859be
        if pc in (0x5a84698, 0x5a869dd, READ, 0x5a8369d, 0x5a85a31):
            raise Stop(pc)
        self.hits[pc] += 1
        if pc == RPC:
            assert (r[X.RSI], r[X.RDX]) == (self.base, W.CX)
            self.args = {k: r[k] for k in (X.RDI, X.RSI, X.RDX)}
        elif pc == ENCODE:
            assert (r[X.RDI], r[X.RSI], r[X.RDX]) == (self.base + 0xa30, self.base + 32, 0)
            self.record = mem.bytes_at(r[X.RSI], 24)
            assert self.record == mem.bytes_at(self.base, 24)
        elif pc == W.SHELL:
            assert (r[X.RDI], r[X.RSI]) == (self.base + 0xa48, W.CX)
            cap, ptr, n, delay, seconds, stream, buf, size = unpack("<8Q", mem.bytes_at(self.base + 0xa30, 64))
            assert (delay, seconds, stream) == (0, X.to_bits(60.), self.base + 0x980)
            assert cap == n == size and ptr == buf and ptr >= W.BUMP
            if self.hits[pc] == 2:
                assert self.body == mem.bytes_at(ptr, n)
            self.body = mem.bytes_at(ptr, n)
        return self.step(row)

    def replay(self, case, cut=0, discover=True):
        self.tag, a, b = case
        self.base = F + (0x2c0 if self.tag == 1 else 0x1fa8)
        self.hits = Counter()
        m, mem = self.m, self.m.memory
        m.real |= REAL
        m.calls[CONNECT] = self.connect
        self.step, m.step = m.step, self.observe_step
        mem.put_bytes(F + 0x2d44, IP)
        mem.put_bytes(F + 0x1f90, pack("<3Q", F + 0x2d44, a, b))
        mem.put_bytes(F + 0x2a0, IP)
        mem.write(F + 0x2a6, 1, int(discover))
        mem.put_bytes(self.base + 8, b"\x9d" * 16)  # inactive union bytes
        entry, args = NV, {X.RDI: F, X.RSI: W.CX}
        if self.tag == 2:  # supplementary Status input, no NV producer claimed
            entry, args = RPC, {X.RDI: F + 0x3000, X.RSI: self.base, X.RDX: W.CX}
            mem.write(self.base, 8, 2)
            mem.write(self.base + 24, 8, F + 0x2d44)
        self.events = ([("w", cut), ("p", 0)] if cut else []) + [("w", 64)]
        self.pending = b""
        for attempt in range(1 + bool(cut)):
            try:
                m.run(entry, args)
                stop = X.RETURN_SENTINEL
            except Stop as exc:
                stop = exc.args[0]
            if stop in (0x5a84698, 0x5a869dd):
                assert not self.hits[RPC] and not self.written
                return stop
            if cut and not attempt:
                assert stop == (0x5a8369d, 0x5a85a31, X.RETURN_SENTINEL)[self.tag]
                self.pending = bytes(mem.read(self.base + i, 1) for i in
                                     (0xd88, 0xd80, 0xd7a, 0xa18, 0xd70, 0xd58))
                assert self.pending == bytes([3, 3, 3, 4, 3, 3])
                assert mem.read(self.args[X.RDI], 1) == 69 and len(self.written) == cut
                # Re-poll the same RPC future, with a fresh stack and integer registers.
                mem.stack[:] = mem.fresh[0]
                entry, args = RPC, self.args
        assert stop == READ and not self.events
        assert all(self.hits[pc] == 1 for pc in (0x5a6b1cf, ENCODE, SIZE, WRITE))
        assert self.hits[W.SHELL] == 1 + bool(cut) and self.durations == [10., 20.]
        assert self.hits[0x5a6ab4d] == self.hits[0x5a6ab75] == bool(cut)
        assert self.hits[0x5a6b4f5] == 1 + bool(cut)
        frame = bytes(self.written)
        n = len(frame)
        assert self.offered == ([n, n-cut, n-cut] if cut else [n])
        assert mem.read(W.TRAFFIC + 16, 8) == n and self.frees == [n, n-5]
        assert not self.observer and self.timer_polls == 2 * bool(cut)
        reader = m.regs[X.RSI]
        assert reader == self.base + 0xa68 and mem.read(reader, 8) == self.base + 0x980
        budget = mem.read(reader + 32, 8)
        assert budget == mem.read(self.base + 0xa60, 8) and mem.read(reader + 8, 1) == 1
        assert mem.read(self.base + 0xcb0, 1) == mem.read(self.base + 0xcb2, 1)
        return frame, budget, mem.read(self.base + 0xcb0, 1)


def save(name, header, rows):
    data = header.replace(" ", "\t") + "\n" + "".join("\t".join(map(str, row)) + "\n" for row in rows)
    if sys.argv[1:] == ["--write"]:
        (HERE / name).write_text(data)
    elif (HERE / name).read_bytes() != data.encode():
        raise SystemExit("replay differs: " + name)


def evidence(image, seen):
    # Count distinct reached PCs, including the observed boundary. Preserve selected raw instructions.
    owners = Counter(image.fde(pc) for pc in seen)
    fdes = []
    for (lo, hi), count in sorted(owners.items()):
        off = image.offset(lo)
        digest = hashlib.sha256(image.blob[off:off+hi-lo]).hexdigest()
        fdes.append((hex(lo), hex(hi), hex(off), digest, count))
    save("fdes.tsv", "start end offset sha256 observed_pcs", fdes)
    cells = []
    for table, index in [(0x939680, 3), (0x939690, 3), (0x9396a0, 3), (0x9396b0, 4), (0x9396d8, 3)]:
        off = image.offset(table + 4 * index)
        raw = image.blob[off:off+4]
        dest = table + unpack("<i", raw)[0]
        assert dest in seen and image.fde(dest)[0] == RPC
        cells.append((hex(table), index, raw.hex(), hex(dest)))
    save("resume.tsv", "table index raw destination", cells)
    chosen = {0x5a6a682, 0x5a6a723, 0x5a6ab22, 0x5a6aa14, 0x5a6ab75, 0x5a6b4f5,
              0x5a83658, 0x5a83663, 0x5a8366a, 0x5a859fd, 0x5a6a68f, 0x5a6a697, 0x5a6a6bb,
              0x5a6aa2c, 0x5a6b452, 0x5a6b4a2, 0x5a6b4bd, 0x5a6b4e7, 0x5aaabb4, 0x5aaabcd,
              0x5ab5fd3, 0x5ab5ff8, 0x5ab6823, 0x5a6b510, 0x5a6b7bb, 0x5a6bc7d, 0x5a6b6ce,
              0x5a6b728, 0x5a6b739, 0x5a6b762}
    assert chosen <= seen.keys()
    xrefs = []
    for pc, row in sorted(seen.items()):
        if row.op != "call" and pc not in chosen:
            continue
        off = image.offset(pc)
        raw = image.blob[off:off+row.size]
        target = "-"
        if row.op == "call":
            assert raw[0] == 0xe8 and pc + 5 + unpack("<i", raw[1:])[0] == row.target
            target = hex(image.exact_fde(row.target)[0])
        xrefs.append((hex(pc), hex(image.fde(pc)[0]), raw.hex(), row.op, target))
    save("instructions.tsv", "pc fde raw op direct_target", xrefs)
    return len(fdes), len(xrefs)


def references(frames):
    with (HERE.parent / "RE-012-i11360-live-connection-wire/transcript.tsv").open() as f:
        b1, = [x for x in csv.DictReader(f, delimiter="\t", strict=True) if x["step"] == "B1"]
    assert frames[0, 17, 18] == bytes.fromhex(b1["frame"])
    cases = {"limits/connections": (2, 0, 0), "limits/block-rate": (0, 1, 100),
             "limits/stranger": (0, 1, 100), "limits/request-rate": (1, 0, 0),
             "sync/status": (2, 0, 0), "sync/blocks-1-3": (0, 1, 3), "sync/blocks-4-5": (0, 4, 5)}
    with (HERE.parent / "RE-012-i11360-client-records-between-processes/wire.tsv").open() as f:
        for name, port, side, wire in csv.reader(f, delimiter="\t", strict=True):
            if port == "4002" and side == "dialer":
                assert frames[cases.pop(name)] == bytes.fromhex(wire), name
    assert not cases


def main():
    if not __debug__ or sys.argv[1:] not in ([], ["--write"]):
        raise SystemExit("use python3 -B verify.py [--write] without optimization")
    print("RE-012 #11360 node115 pair A", SHA)
    image = X.load_image(expected=SHA)
    rows, frames, seen = [], {}, {}
    empty = dict(payload=b"", seconds=None, port=0)  # sibling's standalone writer record is unused
    for case in CASES:
        run = Outgoing(image, empty)
        frame, budget, selector = run.replay(case)
        frames[case] = frame
        assert frame == pack(">IB", len(run.body), 0) + run.body
        expected = pack("<3Q", *case) if case[0] == 0 else pack("<Q", case[0]) + b"\x9d" * 16
        assert run.record == expected
        assert selector == int(budget >= 100_000_000)
        for cut in range(len(frame)):
            if len(rows) % 4 == 0:
                gc.collect()  # release cyclic callback references to prior interpreter heaps
            if cut:
                run = Outgoing(image, empty)
                assert run.replay(case, cut) == (frame, budget, selector)
            seen.update(run.m.cache)
            rows.append((*case, cut, run.record.hex(), run.endpoint.hex(), run.body.hex(), run.written.hex(),
                         budget, selector, ",".join(map(str, run.offered)), run.pending.hex() or "-", run.m.steps))
    save("requests.tsv", "tag first last cut record address body frame limit selector offered pending steps", rows)
    references(frames)
    fdes, sites = evidence(image, seen)
    controls = []
    for label, case, expected in [("discovery_off", (1, 0, 0), 0x5a869dd),
                                  ("span_guard", (0, 1, 150002), 0x5a84698)]:
        run = Outgoing(image, empty)
        assert run.replay(case, discover=False) == expected
        controls.append((label, case, "-", "-", "-", hex(expected)))
    for label, case, pc, old, new in [
        ("copy_end_as_start", CASES[0], 0x5a83665, 0x83, 0x93),
        ("peers_as_status", (1, 0, 0), 0x5a85a04, 1, 2),
        ("encode_end_as_start", (0, 65536, 65537), 0x5aaabb7, 8, 16),
        ("swap_other_register", CASES[0], 0x5ab5fd5, 0xcc, 0xcd),
    ]:
        assert image.blob[image.offset(pc)] == old
        run = Outgoing(image, empty, {pc: new})
        wrong, _, _ = run.replay(case)
        assert wrong != frames[case]
        controls.append((label, case, hex(pc), f"{old:02x}>{new:02x}", frames[case].hex(), wrong.hex()))
    save("controls.tsv", "control case va patch baseline changed_frame_or_stop", controls)
    print(f"{len(frames)} frames, {len(rows)-len(frames)} resumed writes, {len(rows)} reader handoffs")
    print(f"B1 and 7 dialer captures agree, {len(controls)} controls passed, {fdes} FDEs, {sites} instructions retained")


if __name__ == "__main__":
    main()
