#!/usr/bin/env python3
"""RE-015 node #115: the Locus `chn` field deserializer (0x2fc21d0) and the +0x72 gated-set gate.

Re-derives every claim in this packet's README from the pinned ELF only. Never executes the capture;
reads it as data and decodes with Capstone. Authenticates the full SHA-256 before parsing.

Facts established here (observations):
  * 0x2fc21d0 is the serde sequence visitor that builds `struct Locus with 16 elements`
    (Expected record 0x6464530 -> "struct Locus with 16 elements", loaded at 0x2fc2201).
  * Its 6th element (index 5) is the `chn` field: the element read path's empty-sequence exit is the
    `invalid_length(5, ..)` block at 0x2fc2939 (`mov esi, 5`); the prior element uses `esi, 4`.
    The element decoder is 0x467f840, whose Expected is `enum Chain` (text 0x482104, len 10, emitted
    by vtable 0x6491330 +0x18 -> 0x46ddb50). The decoded byte is stored to output +0xb9a at 0x2fc32ad.
  * Twin node-run poll futures 0x2aeaef0 and 0x2cb6500 copy a discriminant byte +0x70 -> +0x72 at the
    init arm, then read the gated address set 0x64fdbb0 only under `cmp byte [rbx+0x72], 3`.
"""
import bisect
import hashlib
import struct
import sys
from pathlib import Path

import capstone
from capstone import x86

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BIN = ROOT / 'artifacts/node/115/hl-node'


def load():
    d = BIN.read_bytes()
    if hashlib.sha256(d).hexdigest() != SHA:
        raise SystemExit('digest mismatch: not node #115')
    return d


class Image:
    def __init__(self, data):
        self.data = data
        self.secs = sections(data)
        _, ordered, _ = fde_extents(data)
        rows = [(f['start'], f['end']) for f in ordered if f['section'] == '.text']
        self.rows = rows
        self.starts = [r[0] for r in rows]
        self.rel = {}
        s = next(x for x in self.secs if x['name'] == '.rela.dyn')
        for i in range(s['size'] // 24):
            o, info, add = struct.unpack_from('<QQq', data, s['offset'] + 24 * i)
            if info & 0xffffffff == 8:
                self.rel[o] = add

    def sec_of(self, va):
        for s in self.secs:
            if s['address'] and s['address'] <= va < s['address'] + s['size']:
                return s
        return None

    def off(self, va):
        s = self.sec_of(va)
        return None if s is None or s['type'] == 8 else s['offset'] + va - s['address']

    def q(self, va):
        if va in self.rel:
            return self.rel[va]
        o = self.off(va)
        return struct.unpack_from('<Q', self.data, o)[0] if o is not None else None

    def cstr(self, va, n):
        o = self.off(va)
        return self.data[o:o + n] if o is not None else None

    def fde_of(self, va):
        i = bisect.bisect_right(self.starts, va) - 1
        for j in range(i, max(-1, i - 64), -1):
            s, e = self.rows[j]
            if s <= va < e:
                return (s, e)
        return None

    def dis(self, start, end):
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        md.detail = True
        md.syntax = capstone.CS_OPT_SYNTAX_INTEL
        o = self.off(start)
        return list(md.disasm(self.data[o:o + end - start], start))

    def insns(self, fde):
        return {i.address: i for i in self.dis(*fde)}

    @staticmethod
    def ript(i):
        for op in i.operands:
            if op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RIP:
                return i.address + i.size + op.mem.disp
        return None


RESULTS = []


def check(name, cond, detail=''):
    RESULTS.append((name, bool(cond), detail))


def norm(i):
    return f'{i.mnemonic} {i.op_str}'


def main():
    img = Image(load())

    # --- Locus sequence visitor 0x2fc21d0 ---
    fde = img.fde_of(0x2fc21d0)
    check('locus.fde', fde == (0x2fc21d0, 0x2fc35b6), str(fde))
    ins = img.insns(fde)

    check('chn.store', 0x2fc32ad in ins and norm(ins[0x2fc32ad]) == 'mov byte ptr [rbx + 0xb9a], al')
    check('chn.store.src', 0x2fc32a8 in ins and norm(ins[0x2fc32a8]) == 'movzx eax, byte ptr [rsp + 7]')
    check('chn.save7', 0x2fc288d in ins and norm(ins[0x2fc288d]) == 'mov byte ptr [rsp + 7], cl')
    check('chn.save7.src', 0x2fc2885 in ins and norm(ins[0x2fc2885]) == 'movzx ecx, byte ptr [rsp + 0x331]')
    call = ins.get(0x2fc2878)
    check('chn.decode.call', call is not None and call.mnemonic == 'call' and call.operands[0].imm == 0x467f840,
          norm(call) if call else 'missing')

    # Expected record "struct Locus with 16 elements" loaded at 0x2fc2201
    rec = ins.get(0x2fc2201)
    check('locus.record.load', rec is not None and img.ript(rec) == 0x6464530, norm(rec) if rec else 'missing')
    check('locus.record.text',
          img.q(0x6464530) == 0x794eba and img.q(0x6464538) == 29
          and img.cstr(0x794eba, 29) == b'struct Locus with 16 elements')

    # element index 5: the chn block's empty-seq exit is invalid_length(5) at 0x2fc2939
    chn_block = img.dis(0x2fc283b, 0x2fc2880)
    jes = [i for i in chn_block if i.mnemonic == 'je' and i.operands[0].imm == 0x2fc2939]
    check('chn.index5.exit', len(jes) >= 1, f'{len(jes)} je -> 0x2fc2939')
    il = img.dis(0x2fc2939, 0x2fc2959)
    esi5 = [i for i in il if i.mnemonic == 'mov' and i.op_str == 'esi, 5']
    helper = [i for i in il if i.mnemonic == 'call' and i.operands[0].type == x86.X86_OP_IMM and i.operands[0].imm == 0x2f7fe90]
    check('chn.index5.esi', len(esi5) == 1 and len(helper) == 1)
    # the element read immediately before chn uses invalid_length(4)
    pre = img.dis(0x2fc2792, 0x2fc2878)
    last_esi = [i.op_str for i in pre if i.mnemonic == 'mov' and i.op_str.startswith('esi, ')]
    check('chn.prior.index4', last_esi and last_esi[-1] == 'esi, 4', str(last_esi[-1:]))

    # element decoder Expected = "enum Chain"
    dfde = img.insns(img.fde_of(0x467f840))
    lea = dfde.get(0x467f860)
    check('chn.decoder.vtable', lea is not None and img.ript(lea) == 0x6491330, norm(lea) if lea else 'missing')
    check('chn.decoder.vt18', img.q(0x6491330 + 0x18) == 0x46ddb50)
    efde = img.insns(img.fde_of(0x46ddb50))
    el = efde.get(0x46ddb5b)
    ed = efde.get(0x46ddb62)
    check('chn.expected.lea', el is not None and img.ript(el) == 0x482104, norm(el) if el else 'missing')
    check('chn.expected.len', ed is not None and ed.operands[1].imm == 0xa, norm(ed) if ed else 'missing')
    check('chn.expected.text', img.cstr(0x482104, 10) == b'enum Chain')

    # --- +0x72 gated-set gate (twin node-run poll futures) ---
    twins = {
        0x2aeaef0: dict(copy_from=0x2aeaf5e, copy_to=0x2aeaf62, cmp=0x2aeb90a),
        0x2cb6500: dict(copy_from=0x2cb656e, copy_to=0x2cb6572, cmp=0x2cb6f2a),
    }
    for start, a in twins.items():
        fb = img.fde_of(start)
        gi = img.insns(fb)
        tag = hex(start)
        cf, ct = gi.get(a['copy_from']), gi.get(a['copy_to'])
        check(f'gate.{tag}.copy_from', cf is not None and norm(cf) == 'movzx eax, byte ptr [rbx + 0x70]',
              norm(cf) if cf else 'missing')
        check(f'gate.{tag}.copy_to', ct is not None and norm(ct) == 'mov byte ptr [rbx + 0x72], al',
              norm(ct) if ct else 'missing')
        cmpi = gi.get(a['cmp'])
        is_cmp = (cmpi is not None and cmpi.mnemonic == 'cmp'
                  and cmpi.operands[0].type == x86.X86_OP_MEM and cmpi.operands[0].mem.disp == 0x72
                  and cmpi.operands[0].size == 1
                  and cmpi.operands[1].type == x86.X86_OP_IMM and cmpi.operands[1].imm == 3)
        check(f'gate.{tag}.cmp3', is_cmp, norm(cmpi) if cmpi else 'missing')
        # the gated static 0x64fdbb0 is referenced in this FDE (only on the ==3 path)
        refs = [i.address for i in img.dis(*fb) if img.ript(i) == 0x64fdbb0]
        check(f'gate.{tag}.reads_64fdbb0', len(refs) >= 1, f'{len(refs)} refs')

    # --- corruption control: the cmp-3 immediate must be exactly 3 (flip detection) ---
    cmp_off = img.off(0x2aeb90a)
    raw = img.data[cmp_off:cmp_off + 4]
    # cmp byte ptr [rbx+0x72],3 encodes (disp8 form) as 80 7b 72 03
    check('control.cmp3.bytes', raw == bytes.fromhex('807b7203'), raw.hex())

    ok = all(c for _, c, _ in RESULTS)
    for name, c, detail in RESULTS:
        print(f'{"PASS" if c else "FAIL"}  {name}  {detail}')
    print(f'\n{sum(c for _, c, _ in RESULTS)}/{len(RESULTS)} checks passed')
    sys.exit(0 if ok else 1)


if __name__ == '__main__':
    main()
