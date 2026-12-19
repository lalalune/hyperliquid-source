#!/usr/bin/env python3
"""Re-derive RE-011-i3917-bridge-real-recovery from the pinned #115 binary.

1. Both bridge signature handlers, 0x44d69f0 (tag 4, validator set) and
   0x44d7210 (tag 5, withdrawal), are complete FDEs that build the request,
   call 0x4526e40 through a GOT slot, hash with 0x46e1cb0, recover through
   the slot whose RELA addend is 0x1536a90, and store 0x7e / 0x12e.
2. vectors.tsv is re-derived by vectors.py, and its digest construction
   agrees with the independent RE-010-node115-withdrawal-signatures table.
3. Mutation controls: altered handler bytes and altered vectors are rejected.
"""
import hashlib
import importlib.util
import struct
import sys
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BINARY = ROOT / 'artifacts/node/115/hl-node'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

AGENT, DIGEST, RECOVER = 0x4526e40, 0x46e1cb0, 0x1536a90
HANDLERS = {
    # start: (request tag, expected FDE end, tag store, payload call, digest call,
    #         recover call, 0x7e store, 0x12e store)
    0x44d69f0: (4, 0x44d7210, 0x44d6cc2, 0x44d6cd8, 0x44d6d2e, 0x44d6dab, 0x44d6dc3, 0x44d6e8d),
    0x44d7210: (5, 0x44d7860, 0x44d72db, 0x44d72ed, 0x44d734e, 0x44d73c1, 0x44d73d3, 0x44d7482),
}


def load(module, path):
    spec = importlib.util.spec_from_file_location(module, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Image:
    def __init__(self, data):
        self.data = data
        import io
        self.elf = ELFFile(io.BytesIO(data))
        self.loads = [s for s in self.elf.iter_segments() if s['p_type'] == 'PT_LOAD']
        self.rela = {}
        for sec in self.elf.iter_sections():
            if sec.name == '.rela.dyn':
                for r in sec.iter_relocations():
                    if r['r_info_type'] == 8:  # R_X86_64_RELATIVE
                        self.rela[r['r_offset']] = r['r_addend']

    def read(self, va, n):
        for s in self.loads:
            if s['p_vaddr'] <= va and va + n <= s['p_vaddr'] + s['p_filesz']:
                off = s['p_offset'] + va - s['p_vaddr']
                return self.data[off:off + n]
        raise ValueError(hex(va))

    def fde_extent(self, start):
        """Binary-search table of .eh_frame_hdr, then the FDE's pc_begin/pc_range."""
        hdr = self.elf.get_section_by_name('.eh_frame_hdr')
        base = hdr['sh_addr']
        raw = self.read(base, hdr['sh_size'])
        version, ptr_enc, count_enc, table_enc = raw[:4]
        if (version, ptr_enc, count_enc, table_enc) != (1, 0x1b, 0x03, 0x3b):
            raise ValueError('unexpected .eh_frame_hdr encoding')
        count = struct.unpack_from('<I', raw, 8)[0]
        lo, hi = 0, count
        while lo < hi:
            mid = (lo + hi) // 2
            loc, fde = struct.unpack_from('<ii', raw, 12 + 8 * mid)
            if base + loc < start:
                lo = mid + 1
            else:
                hi = mid
        loc, fde = struct.unpack_from('<ii', raw, 12 + 8 * lo)
        if base + loc != start:
            return None
        fde_va = base + fde
        length, cie_ptr = struct.unpack('<Ii', self.read(fde_va, 8))
        pc_begin, pc_range = struct.unpack('<iI', self.read(fde_va + 8, 8))
        if fde_va + 8 + pc_begin != start:
            raise ValueError('FDE pc_begin mismatch')
        return start, start + pc_range


def check_handler(image, start, spec):
    tag, end, tag_at, agent_at, digest_at, recover_at, e7e_at, e12e_at = spec
    extent = image.fde_extent(start)
    if extent != (start, end):
        return f'{start:#x}: FDE {extent}'
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    code = image.read(start, end - start)
    ins = {i.address: i for i in md.disasm(code, start)}
    if sum(i.size for i in ins.values()) != end - start:
        return f'{start:#x}: decode gap'

    def slot_target(i):
        # call qword ptr [rip + disp]
        if i.mnemonic != 'call' or 'rip' not in i.op_str:
            return None
        disp = int(i.op_str.split('rip')[1].strip(' +]'), 16) if '+' in i.op_str else 0
        return image.rela.get(i.address + i.size + disp)

    want = [
        (tag_at, lambda i: i.mnemonic == 'mov' and i.op_str.startswith('byte ptr [rsp')
         and i.op_str.endswith(f', {tag}')),
        (agent_at, lambda i: slot_target(i) == AGENT),
        (digest_at, lambda i: i.mnemonic == 'call' and i.op_str == hex(DIGEST)),
        (recover_at, lambda i: slot_target(i) == RECOVER),
        (e7e_at, lambda i: i.mnemonic == 'mov' and i.op_str == 'word ptr [rbx], 0x7e'),
        (e12e_at, lambda i: i.mnemonic == 'mov' and i.op_str == 'word ptr [rbx], 0x12e'),
    ]
    for at, test in want:
        i = ins.get(at)
        if i is None or not test(i):
            return f'{start:#x}: {at:#x} is {i and (i.mnemonic, i.op_str)}'
    if not (tag_at < agent_at < digest_at < recover_at < e7e_at < e12e_at):
        return f'{start:#x}: order'
    # The only calls to 0x46e1cb0 and the recovery slot in each handler.
    digests = [a for a, i in ins.items() if i.mnemonic == 'call' and i.op_str == hex(DIGEST)]
    recovers = [a for a, i in ins.items() if slot_target(i) == RECOVER]
    if digests != [digest_at] or recovers != [recover_at]:
        return f'{start:#x}: extra digest/recover calls {digests} {recovers}'
    return None


def cross_check(vectors):
    """The RE-010 withdrawal table, rebuilt with this packet's Keccak/ABI/EIP-712."""
    table = ROOT / 'research/work-items/RE-010-node115-withdrawal-signatures/vectors.tsv'
    rows = [r.split('\t') for r in table.read_text().splitlines()[1:]]
    checked = 0
    for mode, amount, nonce, contract, abi_hash, connection, dom, digest, even, odd in rows:
        mode, amount, nonce = int(mode), int(amount), int(nonce)
        chain_id = 42161 if mode == 3 else 421614
        abi = vectors.abi([('string', b'requestWithdrawal'), ('address', bytes(range(20))),
                           ('address', bytes(range(20, 40))), ('u64', amount), ('u64', nonce)])
        inner = vectors.keccak(abi)
        conn = vectors.keccak(bytes(12) + bytes.fromhex(contract) + inner)
        agent = vectors.keccak(vectors.keccak(b'Agent(string source,bytes32 connectionId)')
                               + vectors.keccak(b'a') + conn)
        sep = vectors.domain(b'Exchange', chain_id)
        d = vectors.keccak(b'\x19\x01' + sep + agent)
        got = [inner.hex(), conn.hex(), sep.hex(), d.hex(),
               vectors.recover(1, 1, 27, d).hex(), vectors.recover(1, 1, 28, d).hex()]
        if got != [abi_hash, connection, dom, digest, even, odd]:
            raise SystemExit(f'RE-010 cross-check differs at mode {mode} amount {amount}')
        checked += 1
    return checked


def main():
    data = BINARY.read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA256:
        raise SystemExit('binary digest mismatch')
    image = Image(data)
    for start, spec in HANDLERS.items():
        error = check_handler(image, start, spec)
        if error:
            raise SystemExit(error)
    print('2 handlers: FDE extents, request tags 4/5, 0x4526e40 -> 0x46e1cb0 -> 0x1536a90, 0x7e/0x12e')

    vectors = load('vectors', HERE / 'vectors.py')
    tsv = (HERE / 'vectors.tsv').read_text()
    if vectors.vectors() != tsv:
        raise SystemExit('vectors.tsv differs from vectors.py')
    rows = tsv.splitlines()[1:]
    print(f'{len(rows)} vectors re-derived; RE-010 table cross-check: {cross_check(vectors)} rows')

    # Mutation controls: the tag immediate, both error immediates, the
    # recovery slot displacement, and a swapped expected tag.
    md = Cs(CS_ARCH_X86, CS_MODE_64)

    def file_offset(va):
        for s in image.loads:
            if s['p_vaddr'] <= va < s['p_vaddr'] + s['p_filesz']:
                return s['p_offset'] + va - s['p_vaddr']
        raise ValueError(hex(va))

    rejected = 0
    for start, spec in HANDLERS.items():
        for at, back in [(spec[2], 1), (spec[6], 2), (spec[7], 2), (spec[5], 4)]:
            i = next(md.disasm(image.read(at, 16), at))
            mutated = bytearray(data)
            mutated[file_offset(at + i.size - back)] ^= 0x01
            if check_handler(Image(bytes(mutated)), start, spec) is None:
                raise SystemExit(f'mutation at {at:#x} accepted')
            rejected += 1
        if check_handler(image, start, (spec[0] ^ 1,) + spec[1:]) is None:
            raise SystemExit('swapped tag accepted')
        rejected += 1
    bad = tsv.replace(rows[0].split('\t')[8], rows[0].split('\t')[8][:-1] + 'c', 1)
    if bad == tsv or vectors.vectors() == bad:
        raise SystemExit('vector mutation accepted')
    rejected += 1
    print(f'{rejected} mutation controls rejected')


if __name__ == '__main__':
    sys.exit(main())
