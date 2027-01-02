"""RE-015 (#3909): node #115 FDE 0x2c7ee90 (node_config.json watcher constructor), PARTIAL rebuild evidence.

Static analysis only: reads artifacts/node/115/hl-node, never executes it.
  verify.py --build   rebuild the harness (cargo +1.95.0 --offline --locked), write ours.bin, ours.json, layout.txt
  verify.py           recompute records.json from the node and the committed ours.bin / layout.txt
  verify.py --check   recompute and compare with the committed records.json (no compiler needed)
"""
from __future__ import annotations

import difflib
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from capstone.x86 import X86_OP_MEM
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress
import fde_extents

def _strict_object_pairs_269_0204(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj

TARGET_REL = 'artifacts/node/115/hl-node'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
FN_VA = 0x2C7EE90
SIB_VA = 0x2C7F100
SYM = '17NodeConfigWatcher3new17h'
BUILD_MODE_STATE = 0x64F01D8
MD = Cs(CS_ARCH_X86, CS_MODE_64)
MD.detail = True


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def require(ok: bool, msg: str) -> None:
    if not ok:
        raise SystemExit('FAIL: ' + msg)


class Elf:
    def __init__(self, data: bytes):
        self.data = data
        elf = ELFFile(io.BytesIO(data))
        self.secs = [(s.name, s['sh_addr'], s['sh_size'], s['sh_offset'], s['sh_type']) for s in elf.iter_sections()]
        self.relative = dict()
        for sec in elf.iter_sections():
            if sec['sh_type'] == 'SHT_RELA':
                for r in sec.iter_relocations():
                    if r['r_info_type'] == 8:
                        self.relative[r['r_offset']] = r['r_addend']
        self.fde_end = dict()
        _c, fdes = fde_extents.eh_frame_records(data, fde_extents.sections(data))
        for f in fdes:
            self.fde_end[f['start']] = f['end']

    def read(self, va: int, n: int) -> bytes:
        for _name, addr, size, off, typ in self.secs:
            if typ != 'SHT_NOBITS' and addr and addr <= va and va + n <= addr + size:
                return self.data[off + va - addr: off + va - addr + n]
        raise KeyError(hex(va))

    def fn(self, va: int) -> bytes:
        return self.read(va, self.fde_end[va] - va)


def rip_target(x) -> int | None:
    for op in x.operands:
        if op.type == X86_OP_MEM and op.mem.base == 41:
            return x.address + x.size + op.mem.disp
    if (x.mnemonic == 'call' or x.mnemonic.startswith('j')) and x.op_str.startswith('0x'):
        return int(x.op_str, 16)
    return None


def norm(x, stack: bool) -> str:
    s = x.mnemonic + ' ' + x.op_str
    s = re.sub(r'rip [+-] 0x[0-9a-f]+', 'rip+D', s)
    if x.mnemonic == 'call' or x.mnemonic.startswith('j'):
        s = re.sub(r'0x[0-9a-f]+', 'T', s)
    if stack:
        s = re.sub(r'rsp \+ (0x[0-9a-f]+|[0-9]+)', 'rsp+S', s)
    return s


def masked(code: bytes) -> bytes:
    m = bytearray(code)
    for x in MD.disasm(code, 0):
        if 'rip' in x.op_str or ((x.mnemonic == 'call' or x.mnemonic.startswith('j')) and x.size >= 5):
            m[x.address + x.size - 4: x.address + x.size] = bytes(4)
    return bytes(m)


def labels() -> dict:
    reg = byte_progress.load_registry(ROOT)
    ws = reg['windows'] if isinstance(reg, dict) else reg
    out = dict()
    for w in ws:
        if w.get('target', 'node115') != 'node115':
            continue
        a = w['start']
        out[int(a, 16) if isinstance(a, str) else a] = (w.get('label') or '')[:80]
    return out


def refs(e: Elf, va: int, lab: dict) -> list:
    out = []
    for x in MD.disasm(e.fn(va), va):
        t = rip_target(x)
        if t is None or x.mnemonic.startswith('j'):
            continue
        r = dict(at=hex(x.address), insn=x.mnemonic, ref=hex(t))
        if t in e.relative:
            r['relative_word_at_ref'] = hex(e.relative[t])
            r['label'] = lab.get(e.relative[t], '')
        elif x.mnemonic == 'call':
            r['label'] = lab.get(t, '')
        out.append(r)
    return out


def sret_stores(e: Elf, va: int) -> list:
    insns = list(MD.disasm(e.fn(va), va))
    i0 = next(i for i, x in enumerate(insns) if rip_target(x) == BUILD_MODE_STATE)
    out = []
    for x in insns[i0:]:
        if x.mnemonic == 'ret':
            break
        m = re.match(r'(qword|dword|xmmword) ptr \[rbx(?: \+ (0x[0-9a-f]+))?\], (.*)', x.op_str)
        if x.mnemonic in ('mov', 'movups') and m:
            out.append(dict(off=int(m.group(2) or '0', 16), width=m.group(1), src=m.group(3)))
        if x.mnemonic == 'movabs' and x.op_str.startswith('rax, '):
            out.append(dict(imm=x.op_str[5:]))
    return out


def node_layout(stores: list) -> dict:
    f64 = next(i for i, s in enumerate(stores) if s.get('imm') == '0x4014000000000000')
    rest = stores[f64 + 2:]
    return dict(interval=str(stores[f64 + 1]['off']),
                last_check=str(next(s['off'] for s in rest if s.get('src') == '0' and s.get('width') == 'dword')),
                reloads=str(next(s['off'] for s in rest if s.get('src') == '0' and s.get('width') == 'qword')),
                mtime=str(next(s['off'] for s in rest if s.get('width') == 'dword' and s.get('src') != '0')))


def pick(d: dict) -> dict:
    return dict((k, d[k]) for k in ('interval', 'last_check', 'reloads', 'mtime'))


def analyze() -> dict:
    data = (ROOT / TARGET_REL).read_bytes()
    require(sha(data) == TARGET_SHA256, 'target sha256')
    e = Elf(data)
    lab = labels()
    node = e.fn(FN_VA)
    tmpl = e.read(0x4415B4, 36)
    rec = dict(schema='re015-node-config-watcher-v1', target_sha256=TARGET_SHA256, status='partial')
    rec['function'] = dict(start=hex(FN_VA), end=hex(e.fde_end[FN_VA]), size=len(node), node_sha256=sha(node), registered=FN_VA in lab)
    rec['template_0x4415b4'] = dict(hex=tmpl.hex(), text=tmpl[2:].split(bytes(1))[0].decode())
    rec['refs'] = refs(e, FN_VA, lab)
    rec['sret_stores'] = sret_stores(e, FN_VA)
    sib = e.fn(SIB_VA)
    rec['sibling'] = dict(start=hex(SIB_VA), end=hex(e.fde_end[SIB_VA]), size=len(sib), registered=SIB_VA in lab,
                          refs=refs(e, SIB_VA, lab), sret_stores=sret_stores(e, SIB_VA))
    lay = dict()
    for line in (HERE / 'layout.txt').read_text().splitlines():
        p = line.split()
        lay[p[0]] = dict(kv.split('=') for kv in p[1:])
    rec['layout'] = lay
    n7, n4 = node_layout(rec['sret_stores']), node_layout(rec['sibling']['sret_stores'])
    rec['layout_match'] = dict(node_fn=n7, node_sibling=n4,
                               fixed_offset_fn=pick(lay['Fixed7']) == n7, fixed_offset_sibling=pick(lay['Fixed4']) == n4,
                               naive_fn=pick(lay['Naive7']) == n7, naive_sibling=pick(lay['Naive4']) == n4,
                               u64_fn=pick(lay['U64x7']) == n7)
    ours = (HERE / 'ours.bin').read_bytes()
    seqs = [[norm(x, st) for x in MD.disasm(c, 0)] for st in (False, True) for c in (ours, node)]
    match = lambda a, b: sum(m.size for m in difflib.SequenceMatcher(None, a, b, autojunk=False).get_matching_blocks())
    mo, mn = masked(ours), masked(node)
    rec['rebuild'] = dict(ours_size=len(ours), ours_sha256=sha(ours), node_size=len(node), equal=ours == node,
                          masked_equal=mo == mn, positional_masked_equal_bytes=sum(x == y for x, y in zip(mo, mn)),
                          ours_insns=len(seqs[0]), node_insns=len(seqs[1]), matched_insns=match(seqs[0], seqs[1]),
                          matched_insns_stack_offsets_masked=match(seqs[2], seqs[3]))
    return rec


def as_recorded(rec: dict, saved: dict) -> dict:
    """rec, without the names of referents that had no registered window when saved was written.

    Labels come from the live registry, and a later packet may register a referent. A recorded name must stay.
    """
    rec = json.loads(json.dumps(rec), object_pairs_hook=_strict_object_pairs_269_0204)
    for key in ('function', 'sibling'):
        if saved[key].get('registered') is False and rec[key].get('registered') is True:
            rec[key]['registered'] = False
    for now, then in ((rec, saved), (rec['sibling'], saved['sibling'])):
        for r, s in zip(now['refs'], then['refs']):
            if s.get('label') == '' and 'label' in r:
                r['label'] = ''
    return rec


def build() -> None:
    harness = HERE / 'harness'
    tdir = Path(os.environ.get('RE015_NCW_TARGET_DIR', Path(tempfile.gettempdir()) / 're015-ncw-target'))
    env = dict(os.environ, CARGO_TARGET_DIR=str(tdir))
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '-q'], cwd=harness, env=env, check=True)
    lay = subprocess.run([str(tdir / 'release' / 'layout')], capture_output=True, text=True, check=True).stdout
    (HERE / 'layout.txt').write_text(lay)
    data = (tdir / 'release' / 'app').read_bytes()
    elf = ELFFile(io.BytesIO(data))
    sym = next(s for s in elf.get_section_by_name('.symtab').iter_symbols() if SYM in s.name)
    code = Elf(data).read(sym['st_value'], sym['st_size'])
    (HERE / 'ours.bin').write_bytes(code)
    (HERE / 'ours.json').write_text(json.dumps(dict(symbol=sym.name, size=len(code), sha256=sha(code)), indent=1) + chr(10))
    print('build:', sym.name, len(code), 'B sha256', sha(code))


def main() -> None:
    if '--build' in sys.argv:
        build()
    rec = analyze()
    text = json.dumps(rec, indent=1, sort_keys=True) + chr(10)
    if '--check' in sys.argv:
        saved = (HERE / 'records.json').read_text()
        kept = json.dumps(as_recorded(rec, json.loads(saved, object_pairs_hook=_strict_object_pairs_269_0204)), indent=1, sort_keys=True) + chr(10)
        require(saved == kept, 'records.json drift')
        print('check: records.json reproduces')
    else:
        (HERE / 'records.json').write_text(text)
    r = rec['rebuild']
    print('fn', rec['function']['start'], rec['function']['size'], 'B; ours', r['ours_size'], 'B; masked_equal', r['masked_equal'],
          '; positional masked-equal bytes', r['positional_masked_equal_bytes'], '; insns matched', r['matched_insns'], '/', r['node_insns'],
          '; with stack offsets masked', r['matched_insns_stack_offsets_masked'], '/', r['node_insns'])
    print('layout', json.dumps(rec['layout_match'], sort_keys=True))


if __name__ == '__main__':
    main()
