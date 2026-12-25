"""Run whole HyperEVM transactions through node #115's own code in the offline interpreter.

A block context comes from 0x433dc40 (block, configuration, fork, database), each transaction from the builders'
own TxEnv fills (0x143f8f0, 0x1440650.., see FILLS), and 0x433e7a0 validates, executes and commits. Python answers
only what leaves the EVM: the three state reads (account 0x3d48970, storage 0x3d48700, code 0x3d48830), the commit
(0x38c3240, GOT 0x64e9538), the allocator, five libc memory functions and clock_gettime. The binary is never run."""
import struct

from machine import (Halt, Tx, RAX, RCX, RDI, RDX, RSI, RSP, R8, STACK_TOP)

BUILD_ENV, TRANSACT, COMMIT_SLOT = 0x433DC40, 0x433E7A0, 0x64E9538
ACCOUNT, STORAGE, CODE, NEW_LEGACY, NEW_7702 = 0x3D48970, 0x3D48700, 0x3D48830, 0x4325CD0, 0x4325E80
FILLS = {0: 0x143F8F0, 1: 0x14400B0, 2: 0x143FC50, 3: 0x14404D0, 4: 0x1440A60}
STATIC_BYTES = 0x6485430        # Bytes vtable whose drop does nothing (0x433dcf5 uses it for an empty input)
NICHE = 1 << 63
M64 = (1 << 64) - 1
NETS = {996: 0, 997: 1, 998: 2, 999: 3}


def keccak256(data):
    rc, r = [], 1
    for _ in range(24):
        v = 0
        for j in range(7):
            if r & 1:
                v |= 1 << ((1 << j) - 1)
            r = r << 1 ^ (0x171 if r & 0x80 else 0)
        rc.append(v)
    rot = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]
    s = [[0] * 5 for _ in range(5)]
    msg = bytearray(data) + b"\x01"
    msg += bytes(-len(msg) % 136)
    msg[-1] |= 0x80
    rol = lambda x, n: (x << n | x >> 64 - n) & M64 if n else x  # noqa: E731
    for at in range(0, len(msg), 136):
        for i in range(17):
            s[i % 5][i // 5] ^= int.from_bytes(msg[at + 8 * i:at + 8 * i + 8], "little")
        for k in rc:
            c = [s[x][0] ^ s[x][1] ^ s[x][2] ^ s[x][3] ^ s[x][4] for x in range(5)]
            d = [c[x - 1] ^ rol(c[(x + 1) % 5], 1) for x in range(5)]
            s = [[s[x][y] ^ d[x] for y in range(5)] for x in range(5)]
            b = [[0] * 5 for _ in range(5)]
            for x in range(5):
                for y in range(5):
                    b[y][(2 * x + 3 * y) % 5] = rol(s[x][y], rot[x][y])
            s = [[b[x][y] ^ (~b[(x + 1) % 5][y] & b[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
            s[0][0] ^= k
    return b"".join(s[i % 5][i // 5].to_bytes(8, "little") for i in range(4))


EMPTY_HASH = keccak256(b"")


def q(*v):
    return struct.pack("<%dQ" % len(v), *(x & M64 for x in v))


def le(v, n=32):
    return v.to_bytes(n, "little")


class Node:
    """One block of one network over a Python state {address: [nonce, balance, code]}, {(address, slot): value}."""
    cache = {}

    def __init__(self, image, accounts, storage, *, chain=999, time=1_775_000_000, number=100, big=False,
                 faults=(), patches=None, spec=None):
        self.m = m = Tx(image)
        m.patches = patches or {}
        if not patches:
            m.cache = Node.cache
        self.mem = m.memory
        self.accounts, self.storage = {a: list(v) for a, v in accounts.items()}, dict(storage)
        self.codes = {keccak256(v[2]): v[2] for v in accounts.values() if v[2]}
        self.faults, self.reads, self.changes = set(faults), [], None
        for slot, fn in ((0x64DF508, self.memcpy), (0x64DF568, self.memcpy), (0x64DF750, self.memset),
                         (0x64DFB50, self.memcmp), (0x64DF9F8, self.memcmp), (0x64E1248, self.clock)):
            m.import_slot(slot, fn)
        m.hook(ACCOUNT, self.h_account)
        m.hook(STORAGE, self.h_storage)
        m.hook(CODE, self.h_code)
        m.hook(m.relative[COMMIT_SLOT], self.h_commit)
        m.regs = [0] * 16
        m.regs[RSP] = STACK_TOP - 0x8000
        self.state = m.bump(0x4000)
        self.mem.put_bytes(self.state, bytes(0x4000))
        self.mem.put_bytes(self.state + 0x1B20, q(0, 8, 0, 0))          # recorded block hashes: none
        self.mem.put_bytes(self.state + 0x1D60, q(number - 1))          # last block's number
        header, block = m.bump(0x100), m.bump(0x100)
        self.mem.put_bytes(header, bytes(0x100))
        self.mem.put_bytes(header + 0x60, date_time(time))
        # +8..+0x58 are references to L1 state that only the read precompiles and scaled gates follow.
        self.mem.put_bytes(block, q(header, *(0xD0000000 + i * 0x1000 for i in range(1, 11))) + bytes(16))
        self.mem.put_bytes(block + 0x58, struct.pack("<I", NETS[chain]))
        self.block, self.ctx = block, m.bump(0x210)
        m.call(BUILD_ENV, self.ctx, int(big), block, self.state)
        if spec is not None:
            self.mem.put_bytes(self.ctx + 0x148, bytes([spec]))

    # -- libc and time
    def memcpy(self, m):
        self.mem.copy(m.regs[RDI], m.regs[RSI], m.regs[RDX])
        m.regs[RAX] = m.regs[RDI]

    def memset(self, m):
        self.mem.put_bytes(m.regs[RDI], bytes([m.regs[RSI] & 0xFF]) * m.regs[RDX])
        m.regs[RAX] = m.regs[RDI]

    def memcmp(self, m):
        a = self.mem.bytes_at(m.regs[RDI], m.regs[RDX])
        b = self.mem.bytes_at(m.regs[RSI], m.regs[RDX])
        m.regs[RAX] = 0 if a == b else 1 if a > b else 0xFFFFFFFF

    def clock(self, m):
        self.mem.put_bytes(m.regs[RSI], q(1000, 0))
        m.regs[RAX] = 0

    # -- state reads: tag 0 absent, 1 found, 2 error (RE-011-node115-state-read-tags)
    def fault(self, out):
        text = self.m.bump(4)
        self.mem.put_bytes(text, b"oops")
        self.mem.put_bytes(out, q(2, 3, 4, text, 4))

    def h_account(self, m):
        out, who = m.regs[RDI], self.mem.bytes_at(m.regs[RDX], 20)
        self.reads.append(("account", who))
        m.regs[RAX] = out
        if ("account", who) in self.faults:
            return self.fault(out)
        row = self.accounts.get(who)
        if row is None:
            self.mem.put_bytes(out, q(0))
        else:
            self.mem.put_bytes(out, q(1) + le(row[1]) + (keccak256(row[2]) if row[2] else EMPTY_HASH) + q(row[0]))

    def h_storage(self, m):
        out = m.regs[RDI]
        key, who = self.mem.read(m.regs[RDX], 32), self.mem.bytes_at(m.regs[RDX] + 32, 20)
        if (who, "layout") in self.faults:
            raise Halt("unreachable")
        self.reads.append(("storage", who, key))
        m.regs[RAX] = out
        if ("storage", who, key) in self.faults:
            return self.fault(out)
        value = self.storage.get((who, key))
        self.mem.put_bytes(out, q(0) if value is None else q(1) + le(value))

    def h_code(self, m):
        out, digest = m.regs[RDI], self.mem.bytes_at(m.regs[RDX], 32)
        self.reads.append(("code", digest))
        if ("code", digest) in self.faults:
            text = m.bump(4)
            self.mem.put_bytes(text, b"oops")
            self.mem.put_bytes(out, q(3, 4, text, 4))
        else:
            cell = m.bump(32)
            self.mem.put_bytes(cell, self.bytes_value(self.codes[digest]))
            regs = m.regs[:]
            code, _ = m.call(NEW_LEGACY, cell)
            m.regs = regs
            self.mem.put_bytes(out, q(5, code))
        m.regs[RAX] = out

    # -- hashbrown tables: control bytes grow up, rows grow down
    def rows(self, at, size):
        ctrl, mask, _, items = struct.unpack("<4Q", self.mem.bytes_at(at, 32))
        if not items:
            return
        for i, c in enumerate(self.mem.bytes_at(ctrl, mask + 1)):
            if c < 0x80:
                yield ctrl - (i + 1) * size

    def h_commit(self, m):
        """0x38c3240(database, state): what it is given, reduced as RE-009-i3910-storage-dec24-evm-state-commit says."""
        self.changes = {}
        for row in self.rows(m.regs[RSI], 0xA8):
            b = self.mem.bytes_at(row, 0xA8)
            who, account = b[:20], row + 0x18
            status = b[0x18 + 0x8C]
            if not status & 4:
                continue
            slots = {}
            for s in self.rows(account, 0x68):
                w = self.mem.bytes_at(s, 0x68)
                old, new = int.from_bytes(w[32:64], "little"), int.from_bytes(w[64:96], "little")
                if old != new:
                    slots[int.from_bytes(w[:32], "little")] = new
            code = None
            arc = struct.unpack_from("<Q", b, 0x18 + 0x70)[0]
            digest = b[0x18 + 0x48:0x18 + 0x68]
            if arc and digest not in self.codes and digest != EMPTY_HASH:
                size = struct.unpack("<Q", self.mem.bytes_at(arc + 0x50, 8))[0]
                found = [struct.unpack("<Q", self.mem.bytes_at(arc + at, 8))[0] for at in (0x18, 0x38)]
                found = [self.mem.bytes_at(p, size) for p in found if p > 1 << 32]
                code = next((c for c in found if keccak256(c) == digest), None)
                if code is None:
                    raise Halt("code of %s does not hash to its code hash" % who.hex())
                self.codes[digest] = code
            self.changes[who] = dict(status=status, balance=int.from_bytes(b[0x40:0x60], "little"), digest=digest,
                                     nonce=struct.unpack_from("<Q", b, 0x18 + 0x68)[0], slots=slots)
        for who, c in self.changes.items():
            empty = c["balance"] == 0 and c["nonce"] == 0 and c["digest"] == EMPTY_HASH
            if c["status"] & 2 or empty:
                self.accounts.pop(who, None)
                if c["status"] & 2:
                    self.storage = {k: v for k, v in self.storage.items() if k[0] != who}
                continue
            self.accounts[who] = [c["nonce"], c["balance"], b"" if c["digest"] == EMPTY_HASH else self.codes[c["digest"]]]
            for key, value in c["slots"].items():
                if value:
                    self.storage[who, key] = value
                else:
                    self.storage.pop((who, key), None)

    # -- transactions
    def bytes_value(self, data):
        at = self.m.bump(max(len(data), 1))
        self.mem.put_bytes(at, data or b"\0")
        return q(STATIC_BYTES, at, len(data), 0)

    def access_list(self, rows):
        out = b""
        for who, keys in rows:
            at = self.m.bump(max(32 * len(keys), 8))
            self.mem.put_bytes(at, b"".join(k.to_bytes(32, "big") for k in keys))
            out += q(len(keys), at, len(keys)) + who + bytes(4)
        if not rows:
            return q(0, 8, 0)
        at = self.m.bump(len(out))
        self.mem.put_bytes(at, out)
        return q(len(rows), at, len(rows))

    def tx_env(self, tx):
        """The signed transaction's body as the fill reads it, then the fill itself. `tx` is a dict."""
        kind = bytes(21) if tx["to"] is None else b"\x01" + tx["to"]
        w = bytearray(0xC0)
        t = tx["type"]
        if t == 0:
            w[0:0x10] = q(0, 0) if tx["chain"] is None else q(1, tx["chain"])
            w[0x10:0x30] = self.bytes_value(tx["data"])
            w[0x30:0x40] = le(tx["max_fee"], 16)
            w[0x40:0x60] = le(tx["value"])
            w[0x60:0x70] = q(tx["nonce"], tx["gas"])
            w[0x70:0x85] = kind
        else:
            w[0:0x20] = le(tx["value"])
            w[0x20:0x40] = self.bytes_value(tx["data"])
            w[0x40:0x50] = le(tx["max_fee"], 16)
            at = 0x50                                       # type 1 has no tip: what follows is 16 bytes lower
            if t != 1:
                w[0x50:0x60], at = le(tx["tip"], 16), 0x60
            w[at:at + 0x30] = q(tx["chain"], tx["nonce"], tx["gas"]) + self.access_list(tx["access"])
            if t == 1:
                w[0x80:0x95] = kind
            elif t == 4:
                w[0x90:0xA8] = q(0, 8, 0)
                w[0xA8:0xBC] = tx["to"]
            else:
                w[0x90:0xA5] = kind
        m = self.m
        body, sender, env = m.bump(0xC0), m.bump(32), m.bump(0x120)
        self.mem.put_bytes(body, bytes(w))
        self.mem.put_bytes(sender, tx["from"])
        m.call(FILLS[t], env, body, sender)
        return env

    def transact(self, tx):
        m, mem = self.m, self.mem
        env, out = self.tx_env(tx), m.bump(0x100)
        self.changes = None
        before = m.steps
        m.call(TRANSACT, out, self.ctx, env, 0, self.state)
        self.instructions = m.steps - before
        raw = mem.bytes_at(out, 0xA0)
        if struct.unpack_from("<I", raw)[0] == 1:
            return dict(kind="refused", words=struct.unpack_from("<10Q", raw, 0x10), raw=raw)
        return dict(self.result(raw[8:]), changes=self.changes)

    def result(self, r):
        w = lambda at: struct.unpack_from("<Q", r, at)[0]  # noqa: E731
        data = lambda at: mem.bytes_at(w(at + 8), w(at + 16))  # noqa: E731
        mem, reason, output, created = self.mem, None, b"", None
        if w(0) == NICHE:
            kind, logs, gas, output = "revert", 8, 0x40, data(0x20)
        elif w(0) == NICHE + 1:
            kind, logs, gas, reason = "halt", 8, 0x38, (w(0x20) - NICHE, r[0x28])
            if w(0x20) < NICHE:                 # PrecompileErrorWithContext(String) is the variant without a niche
                reason = (10, data(0x20))
        else:
            kind, logs, gas, reason = "success", 0, 0x50, r[0x70]
            if r[0x18] & 1:
                created = r[0x1A:0x2E] if r[0x19] else None
                output = data(0x30)
            else:
                output = data(0x20)
        rows = []
        for i in range(w(logs + 16)):
            g = mem.bytes_at(w(logs + 8) + 0x50 * i, 0x50)
            _, tp, tn, _, dp, dn = struct.unpack_from("<6Q", g)
            rows.append((g[0x38:0x4C], [mem.bytes_at(tp + 32 * j, 32) for j in range(tn)], mem.bytes_at(dp, dn)))
        spent, state_gas, refunded, floor = struct.unpack_from("<4Q", r, gas)
        return dict(kind=kind, reason=reason, logs=rows, spent=spent, state=state_gas, refunded=refunded, floor=floor,
                    output=output, created=created)


def date_time(seconds):
    """chrono NaiveDateTime: year << 13 | ordinal << 4 | year flags, then seconds of the day."""
    import datetime
    d = datetime.datetime.fromtimestamp(seconds, datetime.timezone.utc)
    leap = d.year % 4 == 0 and (d.year % 100 != 0 or d.year % 400 == 0)
    prev = (datetime.date(d.year, 1, 1).weekday() - 1) % 7       # weekday of the last day of the past year, Mon=0
    flags = (0 if leap else 8) | (7 if prev == 0 else prev)      # chrono YearFlags: common-year bit, Mon mapped to 7
    return struct.pack("<iI", d.year << 13 | d.timetuple().tm_yday << 4 | flags,
                       d.hour * 3600 + d.minute * 60 + d.second)
