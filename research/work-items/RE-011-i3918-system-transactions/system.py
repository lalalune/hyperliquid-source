"""The builder 0x29a6b90 of node #115 with filled L1-to-EVM queues, so that 0x434bda0 has system transactions to run.

Builder, pools and state are those of RE-011-i3918-whole-blocks. Added: `l1_to_evm_native_token_queue`,
`l1_to_evm_erc20_queue` and `ft` of the EVM state; `token_infos[..].evm_contract` and `ta2` of the spot metadata."""
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
for up in (HERE.parent / "RE-011-i3918-whole-blocks", HERE.parent):
    if (up / "builder.py").exists():
        sys.path.insert(0, str(up))
        break
from builder import NICHE, Chain, keccak256, le, q  # noqa: E402

SPOT = 3                                        # index of the spot state in the block's references to L1 state
TOKENS, TOKEN_ROW, EVM_CONTRACT = 0x28, 0x158, 0x12C
TA2, TA2_ROW, TEA = 0x318, 0xA8, 0x78           # row: token, then tea at +0x70 and erc at +0x84 of the value
NATIVE, ERC20, FAILED = 0x2628, 0x2640, 0x2658
SYSTEM_ROW, SYSTEM_TXS = 0x120, 0x390


class SystemChain(Chain):
    def __init__(self, image, accounts, storage, contracts, aligned, **kw):
        super().__init__(image, accounts, storage, **kw)
        m, mem = self.m, self.mem
        for who in self.system:
            if who in accounts:                                    # Chain starts them with nothing but the code
                self.accounts[who][:2] = accounts[who][:2]
        spot = mem.read(self.block + 8 * SPOT, 8)
        count = max((*contracts, *aligned), default=-1) + 1       # an index beyond the list panics at 0x4353eb7
        rows = m.bump(max(TOKEN_ROW * count, 8))
        mem.put_bytes(rows, bytes(TOKEN_ROW * count))
        for token, who in contracts.items():
            mem.put_bytes(rows + TOKEN_ROW * token + EVM_CONTRACT, b"\1" + who)
        mem.put_bytes(spot + TOKENS, q(count, rows, count))
        ring = m.bump(max(TA2_ROW * len(aligned), 8))              # the ring form of the map: capacity, rows, head, length
        for i, (token, (tea, erc)) in enumerate(sorted(aligned.items())):
            mem.put_bytes(ring + TA2_ROW * i, (q(token).ljust(TEA, b"\0") + tea + erc).ljust(TA2_ROW, b"\0"))
        mem.put_bytes(spot + TA2, q(len(aligned), ring, 0, len(aligned)))
        for slot in (NATIVE, ERC20):
            mem.put_bytes(self.state + slot, q(0, 8, 0))
        mem.put_bytes(self.state + FAILED, q(0, 8, 0, 0))

    def queue(self, native, erc20):
        m, mem = self.m, self.mem
        rows = b"".join(le(wei) + user + bytes(4) for wei, user in native)
        at = m.bump(max(len(rows), 8))
        mem.put_bytes(at, rows)
        mem.put_bytes(self.state + NATIVE, q(len(native), at, len(native)))
        rows = b""
        for t in erc20:
            row = le(t["wei"]) + q(t["token"])
            d = t["data"]
            if d is not None:
                row += self.bytes_value(d["data"]) + d["recipient"] + q(d["gas"], d["nonce"]) + struct.pack("<I", d["chain"])
            rows += (row.ljust(128, b"\0") + t["system"] + t["contract"] + t["user"]).ljust(192, b"\0")
        at = m.bump(max(len(rows), 8))
        mem.put_bytes(at, rows)
        mem.put_bytes(self.state + ERC20, q(len(erc20), at, len(erc20)))

    def failed(self):
        """`ft` as (wei, token, user, has data)."""
        cap, at, head, count = struct.unpack("<4Q", self.mem.bytes_at(self.state + FAILED, 32))
        out = []
        for i in range(count):
            r = self.mem.bytes_at(at + 192 * ((head + i) % cap), 192)
            out.append((int.from_bytes(r[:32], "little"), struct.unpack_from("<Q", r, 32)[0], r[168:188], r[40:48] != bytes(8)))
        return out

    def queues_left(self):
        return [self.mem.read(self.state + slot + 16, 8) for slot in (NATIVE, ERC20)]

    def system_txs(self):
        mem = self.mem
        _, at, count = struct.unpack_from("<3Q", self.record, SYSTEM_TXS)
        out = []
        for i in range(count):
            r = mem.bytes_at(at + SYSTEM_ROW * i, SYSTEM_ROW)
            w = lambda o: struct.unpack_from("<Q", r, o)[0]  # noqa: E731
            assert (w(0), w(0x10)) == (0, 1) and not any(r[0x40:0x50]) and r[0x80] == 1 and r[0x108] == 1, r.hex()
            row = dict(chain=w(0x18), input=mem.bytes_at(w(0x28), w(0x30)), value=int.from_bytes(r[0x50:0x70], "little"),
                       nonce=w(0x70), gas=w(0x78), to=r[0x81:0x95], sender=r[0x109:0x11D], receipt=None)
            if w(0xE0) != NICHE:
                logs = []
                for j in range(w(0xF0)):
                    g = mem.bytes_at(w(0xE8) + 0x50 * j, 0x50)
                    _, tp, tn, _, dp, dn = struct.unpack_from("<6Q", g)
                    logs.append((g[0x38:0x4C], [mem.bytes_at(tp + 32 * k, 32) for k in range(tn)], mem.bytes_at(dp, dn)))
                row["receipt"] = (r[0x100], w(0xF8), logs)
            out.append(row)
        return out


__all__ = ["SystemChain", "keccak256"]
