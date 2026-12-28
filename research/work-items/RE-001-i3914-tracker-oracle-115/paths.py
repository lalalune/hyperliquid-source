"""Match the TT arm, the named reader and both routes through UniqueKeyState."""
from functools import lru_cache
from hashlib import sha256
import struct

import capstone

from replay import SHA, require, x


def paths(im):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def data(a, n):
        return im.blob[im.offset(a):im.offset(a)+n]

    @lru_cache(None)
    def body(a):
        first, end = im.exact_fde(a)
        return {i.address: i for i in md.disasm(data(first, end-first), first)}

    def target(a, site, opcode):
        i = body(a)[site]
        require(i.mnemonic == opcode and (i.bytes[0] == 232 if opcode == 'call' else
                i.size == 7 and '[rip ' in i.op_str), 'instruction')
        return site+i.size+struct.unpack('<i', i.bytes[-4:])[0]

    def label(slot):
        n, = struct.unpack("<Q", data(slot+8, 8))
        return data(im.relative()[slot], n)

    def branch(a, site, rank, dest):
        table = target(a, site, 'lea')
        rel, = struct.unpack('<i', data(table+4*rank, 4))
        require(dest in body(a) and table+rel == dest, 'arm')
        print(hex(a), hex(table), rank, hex(dest))

    require(im.exact_fde(0x46b4230)[1] == 0x46b45b3, 'range')
    print('node #115', SHA, 'capstone', capstone.__version__)
    print('0x46b4230..0x46b45b3', sha256(data(0x46b4230, 899)).hexdigest())
    for parent, site, child in [
        (0x3682290, 0x368233a, 0x3677840), (0x3677840, 0x36779f2, 0x46b9320),
        (0x3682290, 0x3682368, 0x465fa90), (0x465fa90, 0x465fba1, 0x46216e0),
        (0x46216e0, 0x46219fd, 0x46b9320), (0x46b9320, 0x46bad52, 0x47324f0),
        (0x46b9320, 0x46bad65, 0x4733130), (0x46b9320, 0x46bad7b, 0x4733480),
        (0x47324f0, 0x4732546, 0x46b4230), (0x4733130, 0x4733250, 0x45ef2b0),
        (0x4733480, 0x473359d, 0x4618510), (0x45ef2b0, 0x45ef6ad, 0x46b4230),
        (0x4618510, 0x461881d, 0x4207950), (0x4618510, 0x46188dd, 0x46b4230),
        (0x46b4230, 0x46b430b, 0x4207110), (0x46b4230, 0x46b4336, 0x466e880),
        (0x46b4230, 0x46b43ef, 0x46708b0), (0x46b4230, 0x46b442a, 0x4651d20),
        (0x46b4230, 0x46b4451, 0x4651d20), (0x4686df0, 0x4688120, 0x319d240),
        (0x319d240, 0x319d4c0, 0x31669d0), (0x319d240, 0x319dcde, 0x31669d0),
    ]:
        require(target(parent, site, 'call') == child and child in im.fde_ends, hex(site))
        print(hex(parent), hex(site), hex(child))

    branch(0x46b9320, 0x46b933f, 89, 0x46bad05)
    branch(0x4686df0, 0x4686e22, 89, 0x4688118)
    require(data(0x46b9332, 4) == bytes.fromhex('4883e814'), 'tag bias')
    names = target(0x468fbd0, 0x468ffe6, 'lea')
    require(names == 0x6491fa8 and label(names+89*16) == b'TT', 'reader key')
    for parent, site, text in [
        (0x319d240, 0x319dfb4, b'struct variant VoteGlobalAction::SetReferenceOracleConfig with 3 elements'),
        (0x31669d0, 0x3167b4b, b'struct UnvalidatedReferenceOracleConfigChange with 5 elements'),
    ]:
        slot = target(parent, site, 'lea')
        require(label(slot) == text, 'reader name')
        print(hex(site), hex(slot), hex(im.relative()[slot]), text.decode())
    for parent, site, text in [
        (0x46b9320, 0x46bad05, b'TT'), (0x4207950, 0x4207975, b'nativePx'),
        (0x4207950, 0x420799e, b'usdtUsdcPx'), (0x46b4230, 0x46b4284, b'm'),
        (0x46b4230, 0x46b4325, b'n'), (0x46b4230, 0x46b4346, b'r'),
        (0x46b4230, 0x46b4419, b'k'), (0x46b4230, 0x46b443a, b'c'),
    ]:
        addr = target(parent, site, 'lea')
        require(data(addr, len(text)) == text, 'writer')
        print(hex(site), hex(addr), text.decode())


if __name__ == "__main__":
    paths(x.load_image(expected=SHA))
