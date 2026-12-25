#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-015 #3921: what node #115 reads from its state for a webData2 reply.

The reader 0x2b7d0a0 runs whole on modelled state with one DEX, and the reply selector 0x2f00c30
turns its 0x248-byte value into the body. One call is recorded instead of run: 0x231d880, which
collects the first N open orders (`Take`); the states here have no orders, so it returns none and
the run keeps N.

    python3 -B web_data2.py            # recompute and compare with web_data2.tsv and web_data2.txt
    python3 -B web_data2.py --write    # regenerate both
"""
import struct
import sys

from capstone import CS_ARCH_X86, CS_MODE_64, Cs

import verify as V

X, T, R, require = V.X, V.T, V.R, V.require
READER, TAKE, SERVICE, IS_LISTED = 0x2B7D0A0, 0x231D880, 0x29738E0, 0x421A520
REPLY_TAG = 3                                           # selector index 1 + 2
LOW, HIGH = 0x64FB000, 0x64FF000                        # .data with the lazily built cells
H = X.HEAP_BASE
SPOT, VALUE, NAMES, CHILDREN, CAPPED, ACCOUNT = (H + 0x50000 + 0x1000 * i for i in range(6))
FIND_ACCOUNT = 0x4716BE0                                # the account of a user in the map at DEX +0x60
ORDINARY = 2000


class Run(V.Run):
    def __init__(self, img, patches=None):
        super().__init__(img, patches)
        mem = self.m.memory
        cells = bytearray(img.blob[img.offset(LOW):img.offset(LOW) + HIGH - LOW])
        for at, value in img.relative().items():
            if LOW <= at < HIGH:
                cells[at - LOW:at - LOW + 8] = value.to_bytes(8, "little")
        base = mem.locate

        def locate(addr, count):
            if LOW <= addr and addr + count <= HIGH:
                return cells, addr - LOW
            return base(addr, count)
        mem.locate = locate
        self.limits = []

        def take(m):
            self.limits.append(m.memory.read(m.regs[X.RSI] + 0x20, 8))
            m.memory.put_bytes(m.regs[X.RDI], struct.pack("<3Q", 0, 8, 0))
            m.regs[X.RAX] = m.regs[X.RDI]
        self.m.calls[TAKE] = self.m.slots[TAKE] = take
        self.m.real = self.m.real - {TAKE}

    def dex(self, markets, capped):
        """One 0x510-byte DEX row: 0x20-byte market rows at +8, the stored capped set at +0x3d0."""
        mem = self.m.memory
        mem.put_bytes(V.DEXS, b"\0" * 0x510)
        mem.write(V.EXCH + 0x1338, 8, V.DEXS)
        mem.write(V.EXCH + 0x1340, 8, 1)
        mem.put_bytes(NAMES, b"\0" * 0x800)
        for i, (name, table, decimals) in enumerate(markets):
            text = NAMES + 0x400 + 0x20 * i
            mem.put_bytes(text, name)
            mem.put_bytes(NAMES + 0x20 * i, struct.pack("<3QIBB2x", len(name), text, len(name), table, 0, decimals))
        mem.put_bytes(V.DEXS, struct.pack("<3Q", len(markets), NAMES if markets else 8, len(markets)))
        mem.write(V.DEXS + 0x378, 8, V.I64_MIN)
        if capped:
            mem.put_bytes(CAPPED, (b"\0" * 8 + struct.pack(f"<{len(capped)}Q", *capped)).ljust(0x62, b"\0")
                          + struct.pack("<H", len(capped)))
            mem.write(V.DEXS + 0x3D0, 8, CAPPED)
        mem.put_bytes(SPOT, b"\0" * 0x1000)
        mem.write(V.EXCH + 0x4638, 8, SPOT)
        mem.write(V.EXCH + 0x4640, 8, 1)

    def account(self, cash):
        """An account with a balance and no positions, returned by the lookup."""
        mem = self.m.memory
        mem.put_bytes(ACCOUNT, struct.pack("<4Q", 0, 8, 0, 0).ljust(0x48, b"\0") + struct.pack("<q", cash).ljust(0x78, b"\0"))
        self.lookups = 0

        def find(m):
            require(m.regs[X.RDI] == V.DEXS + 0x60, "the accounts of the DEX")
            require(m.memory.bytes_at(m.regs[X.RSI], 20) == V.USER, "the user of the request")
            self.lookups += 1
            m.regs[X.RAX] = ACCOUNT
        self.m.calls[FIND_ACCOUNT] = self.m.slots[FIND_ACCOUNT] = find
        self.m.real = self.m.real - {FIND_ACCOUNT}

    def children(self, keys):
        """Turn the modelled vault into a parent: tag 2 and a set of child vaults."""
        mem = self.m.memory
        mem.put_bytes(CHILDREN, (b"\0" * 8 + b"".join(keys)).ljust(0xE6, b"\0") + struct.pack("<H", len(keys)))
        mem.put_bytes(V.VAULTS + 0x18, struct.pack("<I4x3Q", 2, CHILDREN if keys else 0, 0, len(keys)))


def listed(img):
    """The eight addresses that 0x421a520 compares its argument with."""
    out, words = [], []
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    for insn in md.disasm(bytes(img.blob[img.offset(IS_LISTED):img.offset(img.exact_fde(IS_LISTED)[1])]), IS_LISTED):
        if insn.mnemonic == "pcmpeqb" and "rip" in insn.op_str:
            at = img.offset(insn.address + insn.size + insn.disp)
            words.append(bytes(img.blob[at:at + 16]))
    for tail, head in zip(words[::2], words[1::2]):
        out.append(head + tail[:4])
    require(len(out) == 8, "listed addresses")
    return out


def cases(img):
    btc, eth = (b"BTC", 40, 5), (b"ETH", 25, 4)
    full = dict(ledger=-4250, cls=3, agent=(V.USER, V.CLOCK), opt_out=[V.USER])
    out = [("no rows", V.case(row=None), [], [], None),
           ("every user field", V.case(**full), [], [], None),
           ("two markets", V.case(**full), [btc, eth], [], None),
           ("two markets, one capped", V.case(row=None), [btc, eth], [1], None),
           ("vault without children", V.case(vault=("ring", [V.USER])), [], [], []),
           ("vault with one child", V.case(vault=("ring", [V.USER])), [], [], [V.OTHER]),
           ("all-ones user", V.case(user=b"\xff" * 20), [], [], None)]
    out += [(f"listed user {i}", V.case(user=u), [], [], None) for i, u in enumerate(listed(img))]
    out = [(*row, None) for row in out]
    return out + [(f"balance {cash}", V.case(**full), [btc, eth], [], None, cash)
                  for cash in (1, 12_345_678, -5_000_000, (1 << 53) + 1)]


def vectors(img, patches=None):
    out = []
    for name, c, markets, capped, children, cash in cases(img):
        run = Run(img, patches)
        run.state(c)
        run.dex(markets, capped)
        if children is not None:
            run.children(children)
        if cash is not None:
            run.account(cash)
        mem = run.m.memory
        mem.put_bytes(VALUE, b"\0" * 0x248)
        run.m.run(READER, {X.RDI: VALUE, X.RSI: V.EXCH, X.RDX: V.USER_AT})
        require({V.READER, 0x2B91F90, 0x2F18A60, 0x296A390, 0x2B80E80} <= run.m.seen, "state readers reached")
        contexts = [mem.read(VALUE + at, 8) for at in (0x198, 0x1A0, 0x1A8, 0x1B0, 0x1B8, 0x1C0)]
        require(contexts == [0, 8, 0, 0, 8, 0], f"context vectors {contexts}")
        require(len(run.limits) == 1, "one order limit")
        require(cash is None or run.lookups == 2, "0x2b91f90 and 0x446bdd0 look the account up")
        run.heap.live[VALUE] = 0x248                    # the closure boxes the value (0x2a56685)
        status, body = V.W.reply(run, REPLY_TAG, struct.pack("<Q", VALUE))
        rows = "-" if not markets else ",".join(f"{n.decode()}/{t}/{d}" for n, t, d in markets)
        out.append((name, *V.text(c), rows, ",".join(map(str, capped)) or "-",
                    "-" if children is None else len(children), run.limits[0], status, body, "-" if cash is None else cash))
    return out


ANCHORS = [  # (FDE, address, instruction)
    (READER, 0x2B7E8B6, "mov qword ptr [rbx + 0x198], 0"),
    (READER, 0x2B7E8CC, "mov qword ptr [rbx + 0x1a8], 0"),
    (READER, 0x2B7E6D2, "mov qword ptr [rsp + 0x328], 0"),
    (READER, 0x2B7E6EA, "mov qword ptr [rsp + 0x338], 0"),
    (READER, 0x2B7E94C, "movdqu xmmword ptr [rbx + 0x1b0], xmm0"),
    (SERVICE, 0x2973FCA, "call qword ptr [rax + 0x18]"),
    (SERVICE, 0x2973FCD, "mov r15, rax"),
    (SERVICE, 0x2973FEC, "mov r12, r15"),
    (SERVICE, 0x2973FF6, "mov r13d, 3"),
]
CONTROLS = [
    ("order limit 2000 -> 2001", {0x2B7DDE8: 0xD1}),
    ("assetCtxs length 0 -> 1", {0x2B7E8D3: 0x01}),
    ("optOutOfSpotDusting +0x242 -> +0x243", {0x2B7E96A: 0x43}),
]


def main():
    img = X.load_image()
    off = img.offset(V.SPECIAL)
    V.W.SPECIAL_USER = bytes(img.blob[off:off + 20])
    scan = V.W.Scan(img)
    lines = [f"Linux x86-64 node #115 {X.SHA256}"]
    for fde, va, want in ANCHORS:
        i = scan.code(img.exact_fde(fde)).get(va)
        got = f"{i[2]} {i[3]}" if i else None
        require(got == want, f"{va:#x}: {got!r} != {want!r}")
        lines.append(f"{va:#x} {got}")
    lines += [f"listed user {i}: {u.hex()}" for i, u in enumerate(listed(img))]
    vec = vectors(img)
    for label, patches in CONTROLS:
        try:
            changed, how = vectors(img, patches) != vec, "vectors differ"
        except (SystemExit, X.Halt, R.Fail, X.EvidenceError, X.Panicked) as err:
            changed, how = True, f"run failed: {str(err)[:60]}"
        require(changed, f"control {label}")
        lines.append(f"control {label}: rejected ({how})")
    lines.append(f"{len(vec)} vectors")
    head = ("case\tuser\tclock_ms\tagent\trow\tflags\topt_out\tvaults\tmarkets\tcapped\tchildren\t"
            "order_limit\tstatus\tbody\tbalance")
    files = {"web_data2.tsv": "\n".join([head] + ["\t".join(map(str, v)) for v in vec]) + "\n",
             "web_data2.txt": "\n".join(lines) + "\n"}
    for name, got in files.items():
        if "--write" in sys.argv[1:]:
            (V.HERE / name).write_text(got)
        require((V.HERE / name).read_text() == got, f"{name} differs")
    print("\n".join(lines))
    print("web data 2: ok")


if __name__ == "__main__":
    main()
