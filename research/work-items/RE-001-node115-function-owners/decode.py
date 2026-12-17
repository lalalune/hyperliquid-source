"""Decode every .text FDE of node #115 once and keep the references the owner rules need.

The captured binary is read as data and never run. The result is a pickle cache under the ignored work/ folder.
"""
import hashlib, multiprocessing, pickle, struct, sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import fde_extents  # noqa: E402

TARGET = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
CACHE = ROOT / 'work/RE-001-node115-function-owners/functions.pkl'


class Image:
    def __init__(self):
        self.data = data = TARGET.read_bytes()
        if hashlib.sha256(data).hexdigest() != SHA:
            raise SystemExit('Target #115 SHA-256 mismatch')
        shoff, = struct.unpack_from('<Q', data, 40)
        size, count, names = struct.unpack_from('<HHH', data, 58)
        raw = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * size) for i in range(count)]
        table = raw[names][4]
        self.sections = {}
        for h in raw:
            p = table + h[0]
            self.sections[data[p:data.index(0, p)].decode()] = (h[3], h[4], h[5], h[1])
        self.relative = {}
        _, off, length, _ = self.sections['.rela.dyn']
        for p in range(off, off + length, 24):
            place, info, addend = struct.unpack_from('<QQq', data, p)
            if info & 0xffffffff == 8:
                self.relative[place] = addend

    def inside(self, section, va, size=1):
        base, _, length, _ = self.sections[section]
        return base <= va and va + size <= base + length

    def read(self, section, va, size):
        base, off, _, _ = self.sections[section]
        return self.data[va - base + off:va - base + off + size]

    def text(self, va, size):
        """Printable ASCII of exactly `size` bytes in .rodata, else None."""
        if not 1 <= size <= 400 or not self.inside('.rodata', va, size):
            return None
        b = self.read('.rodata', va, size)
        return b.decode() if all(32 <= c < 127 for c in b) else None

    def slice_at(self, place):
        """The string of a relocated {pointer, length} pair in .data.rel.ro, else None."""
        t = self.relative.get(place)
        if t is None or not self.inside('.data.rel.ro', place, 16):
            return None
        return self.text(t, struct.unpack('<Q', self.read('.data.rel.ro', place + 8, 8))[0])

    def location(self, place):
        """(file, line, column) of a core::panic::Location in .data.rel.ro, else None."""
        path = self.slice_at(place)
        if not path or not path.endswith('.rs') or not self.inside('.data.rel.ro', place, 24):
            return None
        line, column = struct.unpack('<II', self.read('.data.rel.ro', place + 16, 8))
        return (path, line, column) if 0 < line < 200000 and 0 < column < 2000 else None


_IMAGE = None


def _start():
    global _IMAGE
    _IMAGE = Image()


def _decode(chunk):
    import capstone
    from capstone.x86 import X86_GRP_CALL, X86_GRP_JUMP, X86_INS_CALL, X86_INS_JMP, X86_INS_LEA, X86_INS_MOV, X86_OP_IMM, X86_OP_REG
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    out = []
    for va, end, lsda in chunk:
        code = _IMAGE.read('.text', va, end - va)
        masked = bytearray(code)
        calls, refs, imm, last, indirect, leas = [], [], [], 0, 0, []
        for k, i in enumerate(md.disasm(code, va)):
            at, enc, size = i.address - va, i.encoding, i.size
            last = at + size
            branch = i.group(X86_GRP_JUMP) or i.group(X86_GRP_CALL)
            if enc.modrm_offset and enc.disp_size == 4 and i.modrm & 0xC7 == 5:
                d, = struct.unpack_from('<i', code, at + enc.disp_offset)
                masked[at + enc.disp_offset:at + enc.disp_offset + 4] = bytes(4)
                kind = 'branch' if branch else 'lea' if i.id == X86_INS_LEA else 'mem'
                refs.append((at, kind, va + last + d))
                if kind == 'lea':
                    leas.append((k, va + last + d))
                indirect += bool(branch)
            elif branch:
                if enc.imm_offset and enc.imm_size == 4:
                    d, = struct.unpack_from('<i', code, at + enc.imm_offset)
                    to = va + last + d
                    if i.id == X86_INS_CALL or not va <= to < end:
                        masked[at + enc.imm_offset:at + enc.imm_offset + 4] = bytes(4)
                        calls.append((at, i.id == X86_INS_CALL, to))
                elif not enc.imm_offset:
                    indirect += 1
            elif i.id == X86_INS_MOV and len(i.operands) == 2 and i.operands[1].type == X86_OP_IMM and i.operands[0].type == X86_OP_REG and 0 < i.operands[1].imm <= 400:
                imm.append((k, i.operands[1].imm))
        # A &str passed in registers: the address and, within four instructions, its length.
        texts = []
        for k, to in leas:
            if _IMAGE.inside('.rodata', to):
                for j, n in imm:
                    if abs(j - k) <= 4:
                        t = _IMAGE.text(to, n)
                        if t:
                            texts.append((to, n, t))
        out.append((va, end, lsda, hashlib.blake2b(bytes(masked), digest_size=10).digest(), tuple(calls), tuple(refs), tuple(texts), indirect, last == end - va))
    return out


def extents():
    _, records, _ = fde_extents(TARGET.read_bytes())
    return sorted((r['start'], r['end'], r['lsda'] or 0) for r in records if r['section'] == '.text')


def load(jobs=3):
    """Decoded functions in address order, from the cache when it exists."""
    if CACHE.is_file():
        sha, functions = pickle.loads(CACHE.read_bytes())
        if sha == SHA + hashlib.sha256(Path(__file__).read_bytes()).hexdigest():
            return functions
    rows = extents()
    chunks = [rows[i:i + 500] for i in range(0, len(rows), 500)]
    with multiprocessing.Pool(jobs, _start) as pool:
        functions = [f for part in pool.imap(_decode, chunks) for f in part]
    CACHE.parent.mkdir(parents=True, exist_ok=True)
    CACHE.write_bytes(pickle.dumps((SHA + hashlib.sha256(Path(__file__).read_bytes()).hexdigest(), functions)))
    return functions
