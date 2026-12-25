"""Second pass with the ten proposed RELA records absent from the resolver."""
import argparse
from pathlib import Path
import struct

from verify import DIGEST, HERE, Proof, check, relative, sha


# Test fixtures identify only the operands to withhold. The resolver must never
# look up their rank, target or on-disk slot bytes while generating candidates.
SLOTS = {0x64cdf68, 0x64d7b00, 0x64d7b28, 0x64d7b58,
         0x648f300, 0x648f318, 0x64b0c50, 0x64b0c68, 0x648e1d0, 0x64b02a0}


class HeldOut(Proof):
    def __init__(self, root):
        super().__init__(root, HERE / 'compiler.json')
        self.predicted = {}
        self.static = {}
        img = self.img
        self.truth = {a: img.get('.rela.dyn', img.rank[a], 24) for a in SLOTS}
        img.dynamic = {a: x for a, x in img.dynamic.items() if a not in SLOTS}
        img.rank = {a: x for a, x in img.rank.items() if a not in SLOTS}
        get = img.get

        def restricted(sec, a, size):
            check(sec != '.rela.dyn', 'blind RELA read')
            check(not any(a < x + 8 and a + size > x for x in SLOTS), 'blind slot read')
            return get(sec, a, size)

        img.get = restricted

    def rows(self, sec, base, raw, label, members, excluded, dep):
        for off, dest in members:
            if base + off not in excluded:
                check(base + off not in self.predicted, 'repeated prediction')
                self.predicted[base + off] = relative(base + off, dest)
        return []

    def submit(self, sec, va, data, label, dep, basis, origin, fields=()):
        self.static[va] = data

    def audit(self):
        self.native()
        self.rust()
        check(set(self.predicted) == SLOTS, 'missing predictions')
        print('Held-out source placements', DIGEST)
        for slot in sorted(self.predicted):
            predicted = self.predicted[slot]
            check(predicted == self.truth[slot], 'unblinded RELA mismatch')
            _, kind, va = struct.unpack('<QQq', predicted)
            print(f'{slot:#x} type={kind} addend={va:#x} match')
        # The representative preceding table is a layout observation. Reject
        # a different copy even when the peer body has identical fixed bytes.
        for a, b in ((0x648e1d0, 0x64b02a0), (0x648f300, 0x64b0c50), (0x648f318, 0x64b0c68)):
            check(self.truth[a][16:] != self.predicted[b][16:], 'aliased peers')
        print('Predicted 10/10 RELATIVE records without resolver access to those rows or slots')
        print('Prediction SHA-256', sha(b''.join(self.predicted[x] for x in sorted(SLOTS))))


def startup(root):
    # Tie the startup functions back to the separate source-linked startup
    # array prefix. These entries already have registry coverage.
    proof = Proof(root, HERE / 'compiler.json')
    img = proof.img
    startup_records = proof.load('RE-002-node115-i11391-a', 'linked.bin')
    print('RocksDB initialization before native opens')
    for slot, entry, body in ((0x63f36f0, 0x5d83f80, None), (0x63f36f8, 0x5d979f0, None),
                              (0x63f39b0, 0x6093030, 0x6089b50), (0x63f39c0, 0x60b1d80, 0x60aa2b0),
                              (0x63f39e0, 0x60e1e20, 0x60dec10)):
        check(img.within('.init_array', slot, 8) and img.dynamic[slot] == (8, entry), 'init_array')
        offset = img.rank[slot] - img.relas['sh_addr']
        check(startup_records[offset:offset + 24] == relative(slot, entry), 'source startup link')
        if body:
            img.edge(entry, entry + 4, body, 'jmp')
        print(f'{slot:#x} entry={entry:#x} initializer={body or entry:#x}')
    img.op(0x4524660, 0x452487f, 'xor', 'r8d, r8d')
    img.edge(0x4524660, 0x4524882, 0x3d5ed10)
    img.edge(0x3d5ed10, 0x3d5f2c3, 0x5d33cb0)
    img.edge(0x3d5ed10, 0x3d5f652, 0x5d39590)
    img.edge(0x57c6530, 0x57c69b4, 0x5828940)
    img.edge(0x5828940, 0x582896e, 0x5d33cb0)
    print('Rust open edges')
    for _, values in sorted(img.disasm.items()):
        print(*values)
    cfg = proof.compiler['layout']
    img.op(0x5d35660, 0x5d3567f, 'lea', f"rdi, [rbx + {cfg['db_options_bytes']:#x}]")
    check(img.at(0x60b2db0, 0x60b302f) == 0x64fee88, 'DB host ID keyword')
    img.op(0x60b2db0, 0x60b3041, 'mov', 'r13, qword ptr [rax]')
    img.op(0x60b2db0, 0x60b304b, 'mov', f"qword ptr [rbx + {cfg['db_host_id']:#x}], r12")
    print('Native CF options start at +0x290, DB host ID member at +0x250')


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--root', type=Path, default=HERE.parents[2])
    root_path = cli.parse_args().root.resolve()
    HeldOut(root_path).audit()
    startup(root_path)
