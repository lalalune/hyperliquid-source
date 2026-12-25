"""The whole block builder 0x29a6b90 of node #115, interpreted over the two transaction pools and a Python state.

The interpreter, the state hooks and the TxEnv layouts are those of RE-011-i3918-transaction-execution. Added here: the
pools (filled through the target's own insert 0x4210ce0), the three system contracts of the binary as its installer
0x434d2c0 leaves them, the per-lane last blocks (none at first) and one more hook, the block sink 0x3fbb420."""
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
for up in (HERE.parent / "RE-011-i3918-transaction-execution", HERE.parent):
    if (up / "node.py").exists():
        sys.path.insert(0, str(up))
        break
from node import NICHE, STATIC_BYTES, TRANSACT, Node, date_time, keccak256, le, q  # noqa: E402

BUILDER, BUILDER_END, SINK, POOL_INSERT = 0x29A6B90, 0x29A9E57, 0x3FBB420, 0x4210CE0
POOLS = (0x2240, 0x25F0)                    # small, big
LAST_BLOCK, LAST_OF_LANE = 0x1B40, (0x1EC8, 0x2278)
NUMBER, HASH = 0x1D60, 0x1E49
ROW = 0x160
BODY = {0: 0x90, 1: 0xA0, 2: 0xB0}          # transaction body, then r, s, parity, then the cell of the hash
HASH_CELL = {0: 0xE8, 1: 0xF8, 2: 0x108}
SYSTEM = ((0x7CAB27, 0x64FD8F8), (0x7CAAC9, 0x64FD918), (0x7CAB3B, 0x64FD938))     # address, runtime code (Bytes)
HYPE_TOKEN = 150
KNOWN_USER = b"\xa1" * 20                    # the only user of the exchange state
WRAPPED_SLOTS = (int.from_bytes(b"Wrapped HYPE".ljust(31, b"\0") + b"\x18", "big"),
                 int.from_bytes(b"WHYPE".ljust(31, b"\0") + b"\x0a", "big"), 18)


class Grabbed(Exception):
    pass


class Chain(Node):
    def __init__(self, image, accounts, storage, *, chain=999, patches=None):
        super().__init__(image, accounts, storage, chain=chain, number=1, patches=patches)
        m, mem = self.m, self.mem
        self.system = []
        for at, data in SYSTEM:
            who, (_, start, size, _) = mem.bytes_at(at, 20), struct.unpack("<4Q", mem.bytes_at(data, 32))
            code = mem.bytes_at(start, size)
            self.system.append(who)
            self.accounts[who] = [0, 0, code]
            self.codes[keccak256(code)] = code
        for slot, value in enumerate(WRAPPED_SLOTS):
            self.storage[b"\x55" * 20, slot] = value
        for pool in POOLS:
            mem.put_bytes(self.state + pool, q(0, 8, 0, 0, 0))
        mem.put_bytes(self.state + LAST_BLOCK + 0x40, q(STATIC_BYTES, STATIC_BYTES, 0, 0))
        for slot in LAST_OF_LANE:
            mem.put_bytes(self.state + slot, q(2))
        for i in range(1, 11):                                     # L1 state: empty containers
            at = m.bump(0x4000)
            mem.put_bytes(at, bytes(0x4000))
            mem.put_bytes(self.block + 8 * i, q(at))
            if i == 7:                                             # locus.ust: one entry of 0x60 bytes, the user at +0x48
                entry = m.bump(0x60)
                mem.put_bytes(entry, bytes(0x48) + KNOWN_USER + bytes(4))
                mem.put_bytes(at + 8, q(entry, 1))
            if i == 3:
                mem.put_bytes(at, q(1, HYPE_TOKEN))               # Option<u64>, rcx of 0x42100c0; the token map at +0x10 is empty
        self.sink = m.bump(0x100)
        mem.put_bytes(self.sink, bytes(0x100))
        m.hook(SINK, self.h_sink)
        self.pending, self.results, enter = None, [], m.enter

        def spy(target):
            if BUILDER <= m.last < BUILDER_END:
                if self.pending is not None:
                    raw = mem.bytes_at(self.pending, 0xA0)
                    refused = struct.unpack_from("<I", raw)[0] == 1
                    self.results.append(("refused", struct.unpack_from("<Q", raw, 0x10)[0]) if refused
                                        else self.result(raw[8:]))
                    self.pending = None
                if target == TRANSACT:
                    self.pending = m.regs[7]                       # rdi, the result
            return enter(target)
        m.enter = spy

    def h_sink(self, m):
        self.record = self.mem.bytes_at(m.regs[6], 0x3E0)

    def row(self, tx):
        """A pool row: 0x10 bytes that the builder does not read, then the signed transaction with an empty hash cell."""
        t, call = tx["type"], self.m.call
        found = []

        def grab(target, *args):
            found.append(self.mem.bytes_at(args[1], 0xC0))
            raise Grabbed
        self.m.call = grab
        try:
            self.tx_env(tx)
        except Grabbed:
            pass
        finally:
            self.m.call = call
        signed = q(t, 0) + found[0][:BODY[t]] + le(tx["r"]) + le(tx["s"]) + bytes([tx["parity"]])
        signed = signed.ljust(HASH_CELL[t], b"\0") + bytes(32) + struct.pack("<I", 3)      # 3: not computed yet
        return (bytes(0x10) + signed).ljust(ROW, b"\0")

    def insert(self, lane, sender, txs):
        m, mem = self.m, self.mem
        rows, key, vec = m.bump(ROW * len(txs)), m.bump(32), m.bump(32)
        for i, tx in enumerate(txs):
            mem.put_bytes(rows + ROW * i, self.row(tx))
        mem.put_bytes(key, sender + bytes(12))
        mem.put_bytes(vec, q(len(txs), rows, len(txs)))
        m.call(POOL_INSERT, self.state + POOLS[lane], key, vec)

    def pool(self, lane):
        cap, ptr, head, n, count = struct.unpack("<5Q", self.mem.bytes_at(self.state + POOLS[lane], 40))
        out = []
        for i in range(n):
            r = self.mem.bytes_at(ptr + 48 * ((head + i) % cap), 48)
            _, rows, size = struct.unpack_from("<3Q", r, 0x18)
            nonces = []
            for j in range(size):
                at = rows + ROW * j + 0x10
                t = self.mem.read(at, 8)
                nonces.append(self.mem.read(at + 0x10 + {0: 0x60, 1: 0x58, 2: 0x68}[t], 8))
            out.append((r[:20], nonces))
        return out, count

    def build(self, lane, time):
        m, mem = self.m, self.mem
        header = mem.read(self.block, 8)
        mem.put_bytes(header + 0x60, date_time(time))
        out = m.bump(0x100)
        self.results.clear()
        self.record, before = None, m.steps
        m.call(BUILDER, out, self.state, int(lane), self.block, self.sink)
        self.steps = m.steps - before
        w = struct.unpack("<6Q", mem.bytes_at(out, 48))
        deposits = []
        for i in range(w[2]):
            d = mem.bytes_at(w[1] + 0x48 * i, 0x48)
            deposits.append((d[:32], *struct.unpack_from("<QQ", d, 32), d[48:68]))
        actions = [(mem.bytes_at(w[4] + 0x128 * i + 0x104, 32), mem.bytes_at(w[4] + 0x128 * i + 0xF0, 20))
                   for i in range(w[5])]
        r = self.record
        return dict(hash=mem.bytes_at(self.state + HASH, 32), number=mem.read(self.state + NUMBER, 8), parent=r[0x60:0x80],
                    base_fee=struct.unpack_from("<Q", r, 8)[0], gas_used=struct.unpack_from("<Q", r, 0x230)[0],
                    gas_limit=struct.unpack_from("<Q", r, 0x228)[0], results=list(self.results),
                    deposits=deposits, actions=actions)
