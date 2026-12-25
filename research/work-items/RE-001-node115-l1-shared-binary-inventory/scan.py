#!/usr/bin/env python3
"""Decode every .eh_frame function of node #115 once and keep what a name or call-graph rule can use.

The binary is read as data and never run. Nothing in this file reads the registry. Result: CACHE below, ignored by git.
ELF reader: decode.Image of RE-001-node115-function-owners. Frame reader: tools/fde_extents.py (l1_shared_inventory.py
--check walks .eh_frame a second time with its own reader). New code, MIT.
"""
import collections, hashlib, multiprocessing, os, pickle, re, struct, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'AGENTS.md').is_file())
sys.path.insert(0, str(ROOT / 'research/work-items/RE-001-node115-function-owners'))
sys.path.insert(0, str(ROOT / 'tools'))
from decode import Image, SHA, TARGET  # noqa: E402
from fde_extents import fde_extents  # noqa: E402
sys.path.insert(0, str(HERE))
import bodykeys  # noqa: E402

CACHE = ROOT / 'work/l1-shared-binary-inventory/scan.pkl'
# twin      digest of the body with every rel32 and rip-relative field zeroed
# calls     (offset, call|jmp|gotcall|gotjmp, target); for got* the target is the GOT slot. Jumps inside the function are left out
# refs      (offset, lea|mem, target, count); count is an immediate moved within four instructions, or 0
# texts     &str passed as address and length; inline: printable immediates of 4 or 8 bytes, short MessagePack strings (also of one letter, stored as bytes) and 16-byte constants
# pieces    names that the body stores or compares in several parts or byte by byte (bodykeys.py)
# indirect  calls and jumps whose target is not in the code; decoded: the decoder reached the end of the function
Row = collections.namedtuple('Row', 'start end lsda twin calls refs texts inline indirect decoded pieces')
IDENT = re.compile(rb'[A-Za-z0-9_]+')
_IM = None


def _start():
    global _IM
    _IM = Image()


def _scan(chunk):
    import capstone
    from capstone import x86 as X
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    out = []
    for va, end, lsda in chunk:
        code = _IM.read('.text', va, end - va)
        masked, calls, refs, inline = bytearray(code), [], [], []
        imm, last, indirect, short = collections.defaultdict(list), 0, 0, False
        body = list(md.disasm(code, va))
        for k, i in enumerate(body):
            at, enc = i.address - va, i.encoding
            last = at + i.size
            is_call = i.group(X.X86_GRP_CALL)
            branch = is_call or i.group(X.X86_GRP_JUMP)
            # The decoder reports a 2-byte displacement for a 0x66 prefix; with this ModRM byte it always has 4 bytes.
            if enc.modrm_offset and enc.disp_offset and i.modrm & 0xC7 == 5:
                d, = struct.unpack_from('<i', code, at + enc.disp_offset)
                masked[at + enc.disp_offset:at + enc.disp_offset + 4] = bytes(4)
                to = va + last + d
                if branch:
                    calls.append((at, 'gotcall' if is_call else 'gotjmp', to))
                else:
                    refs.append((k, at, 'lea' if i.id == X.X86_INS_LEA else 'mem', to))
            elif branch:
                if enc.imm_offset:
                    to = i.operands[0].imm
                    if is_call or not va <= to < end:
                        if enc.imm_size == 4:
                            masked[at + enc.imm_offset:at + enc.imm_offset + 4] = bytes(4)
                        calls.append((at, 'call' if is_call else 'jmp', to))
                else:
                    indirect += 1
            if i.id == X.X86_INS_MOV and i.operands[0].type == X.X86_OP_MEM and i.operands[0].size == 1 and i.operands[1].type == X.X86_OP_IMM:
                # A MessagePack string of one letter, stored as two bytes: 0xa1, then the letter.
                letter = i.operands[1].imm & 255
                if letter != 0xa1 and short and chr(letter).isalpha() and letter < 128:
                    inline.append(chr(letter))
                short = letter == 0xa1
            if enc.imm_offset and enc.imm_size and not branch:
                for o in i.operands:
                    if o.type == X.X86_OP_IMM:
                        if 0 < o.imm <= 400 and i.id in (X.X86_INS_MOV, X.X86_INS_PUSH):
                            imm[k].append(o.imm)
                        b = code[at + enc.imm_offset:at + enc.imm_offset + enc.imm_size]
                        if enc.imm_size in (4, 8) and IDENT.fullmatch(b):
                            inline.append(b.decode())
                        elif enc.imm_size in (2, 4, 8) and 0xa0 < b[0] < 0xa8 and IDENT.fullmatch(b[1:b[0] - 0x9f]) and not any(b[b[0] - 0x9f:]):
                            inline.append(b[1:b[0] - 0x9f].decode())  # a short MessagePack string, stored whole
        texts, kept = [], []
        for k, at, kind, to in refs:
            near = [n for j in range(k - 4, k + 5) for n in imm.get(j, ())]
            count = 0
            if kind == 'lea' and _IM.inside('.rodata', to):
                texts += [t for t in (_IM.text(to, n) for n in near) if t]
                # Two names of one letter can share the instruction that loads their length, some instructions further on.
                if any(1 in imm.get(j, ()) for j in range(k - 12, k + 13)) and (t := _IM.text(to, 1)) and t.isalpha():
                    texts.append(t)
            elif kind == 'lea' and near:
                count = max(near)
            elif kind == 'mem' and _IM.inside('.rodata', to, 16):
                b = _IM.read('.rodata', to, 16)
                if IDENT.fullmatch(b):
                    inline.append(b.decode())
            kept.append((at, kind, to, count))
        out.append((va, end, lsda, hashlib.blake2b(bytes(masked), digest_size=8).hexdigest(), tuple(calls), tuple(kept),
                    tuple(dict.fromkeys(texts)), tuple(dict.fromkeys(inline)), indirect, last == end - va, bodykeys.pieces(body, _IM)))
    return out


def load(jobs=3):
    key = SHA + hashlib.sha256(Path(__file__).read_bytes() + Path(bodykeys.__file__).read_bytes()).hexdigest()
    if CACHE.is_file():
        with CACHE.open('rb') as f:
            if pickle.load(f) == key:
                functions, other = pickle.load(f)
                return [Row(*r) for r in functions], other
    _, records, _ = fde_extents(TARGET.read_bytes())
    rows = sorted((r['start'], r['end'], r['lsda'] or 0) for r in records if r['section'] == '.text')
    other = sorted((r['start'], r['end'], r['section']) for r in records if r['section'] != '.text')
    with multiprocessing.Pool(jobs, _start) as pool:
        functions = [f for part in pool.imap(_scan, [rows[i:i + 400] for i in range(0, len(rows), 400)]) for f in part]
    CACHE.parent.mkdir(exist_ok=True)
    tmp = CACHE.with_suffix('.%d.tmp' % os.getpid())
    with tmp.open('wb') as f:
        pickle.dump(key, f)
        pickle.dump((functions, other), f)
    tmp.replace(CACHE)
    return [Row(*r) for r in functions], other


if __name__ == '__main__':
    f, other = load()
    print(len(f), 'functions in .text,', len(other), 'elsewhere;', sum(not r.decoded for r in f), 'not decoded to the end;',
          sum(len(r.calls) for r in f), 'calls and jumps out,', sum(len(r.refs) for r in f), 'data references')
