"""Verify the two default paths, operands, CFI and exception tables of Staking."""
from collections import Counter
import csv
import json
from pathlib import Path
import struct
import subprocess
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
OLD = Path('research/work-items/RE-001-node115-seven-component-closure')
sys.path.insert(0, str(OLD))
from hip3 import base, resolve, sha

REV = 'f4f914116abf294a168f9a7126805fde0849af4c'
N = 9999
LOW = 0x1989970
CALLERS = {
    LOW: [(0x1850600, 0x1851851), (0x18bd120, 0x18bd14d)],
    0x31cf310: [(0x2fd7260, 0x2fd8459), (0x3042f60, 0x3042f8d)],
    0x4963c70: [(0x4827e70, 0x48290c1), (0x4890af0, 0x4890b1d)],
}
FIELDS = 'epoch_states active_epoch cur_epoch_state cur_epoch epoch_duration_seconds allowed_validators'.split()
SYMBOL = 'any_inner::<<alt_state_decode::staking::Staking as serde_core::de::Deserialize>'
DEFAULTS = (0x1a5c, 0x1a82)


def unwind(path, entry):
    """This build uses zPLR, PC-relative signed four-byte LP data and a ULEB128 type-table offset."""
    with path.open('rb') as f:
        elf = ELFFile(f)
        hdr = elf.get_section_by_name('.eh_frame_hdr')
        h = hdr.data()
        if not (h[:4] == bytes.fromhex('011b033b')):
            raise AssertionError()
        (off,) = [y for x, y in struct.iter_unpack('<ii', h[12:]) if x+hdr['sh_addr'] == entry]
        va = hdr['sh_addr'] + off
        s = elf.get_section_by_name('.eh_frame')
        f.seek(s['sh_offset'] + va - s['sh_addr'])
        raw = f.read(84)
        n, cie, rel, size, length, d = struct.unpack_from('<IIiIBi', raw)
        if not (n == 80 and va+8+rel == entry and size == N and length == 4):
            raise AssertionError()
        f.seek(s['sh_offset'] + va + 4 - cie - s['sh_addr'])
        common = f.read(32)
        if not (common[:19].hex() == '1c00000000000000017a504c5200017810079b'):
            raise AssertionError()
        if not (common[23:25].hex() == '1b1b'):
            raise AssertionError()
        tab = elf.get_section_by_name('.gcc_except_table')
        addr = va + 17 + d
        if not (tab['sh_addr'] <= addr <= tab['sh_addr'] + tab['sh_size'] - 328):
            raise AssertionError()
        f.seek(tab['sh_offset'] + addr - tab['sh_addr'])
        lsda = f.read(328)
        # Omitted LPStart, indirect PC-relative type table at +4+320,
        # ULEB call-site table of 314 bytes. Compare all seven following bytes without inferring types.
        if not (lsda[:7].hex() == 'ff9bc00201ba02' and lsda[321:328].hex() == '7f000000000000'):
            raise AssertionError()
        return dict(fde=hex(va), lsda=hex(addr)), dict(cie_prefix=common[:19].hex(),
            cie_suffix=common[23:].hex(), instructions=raw[21:].hex(), exception_data=lsda.hex())


def select(folder):
    pairs = []
    for p in base.objects(folder/'deps', 'alt_state_decode'):
        if b'Staking' not in p.read_bytes():
            continue
        obj = base.Obj(p)
        for f in obj.funcs:
            if len(f[1]) == N and SYMBOL in base.demangle([f[0]])[0]:
                pairs.append((obj, f))
    (pair,) = pairs
    return pair


def compiled(folder):
    obj, f = select(folder)
    path = folder/'alt_state_decode_bin'
    nm = subprocess.check_output(['nm', '-S', '-C', path], text=True)
    (line,) = [x for x in nm.splitlines() if SYMBOL in x]
    pc, size = (int(x, 16) for x in line.split()[:2])
    if not (size == N):
        raise AssertionError()
    return obj, f, unwind(path, pc)


def callers(t, a, member):
    if not (member['proposed'] == 'staking' and member['comparison'] == 'open'):
        raise AssertionError()
    if not (int(member['end'],16) == t.fde[a] == a+N and a+1 not in t.fde):
        raise AssertionError()
    if not ({int(x,16) for x in member['sample'].split(',')} == {x for x, _ in CALLERS[a]}):
        raise AssertionError()
    if not (int(member['referrers']) == 2):
        raise AssertionError()
    out = []
    for start, pc in CALLERS[a]:
        if not (start <= pc <= t.fde[start]-5 and t.read(pc,1) == b'\xe8'):
            raise AssertionError()
        if not (resolve(t,pc+1) == a and resolve(t,pc+2) != a):
            raise AssertionError()
        out.append([hex(start), hex(t.fde[start]), hex(pc), t.read(pc,5).hex()])
    return out


def inspect(t, a, obj, f, control, registry):
    target = t.read(a,N)
    rows = base.rows_for(f)
    if not (Counter(r['type'] for r in rows) == {2:65, 4:67, 9:31}):
        raise AssertionError()
    result = base.byte_progress.compare(f[1],target,rows)
    if not (result['relocation_qualified'] and result['non_relocation_bytes'] == 9347):
        raise AssertionError()
    old = base.byte_progress.compare(control[1],target,base.rows_for(control))
    diff = [p+i for p in DEFAULTS for i in range(4)]
    if not (old['non_relocation_difference_offsets'] == diff):
        raise AssertionError()
    if not ([i for i,(u,v) in enumerate(zip(f[1],control[1])) if u != v] == diff):
        raise AssertionError()
    for off, opcode in zip(DEFAULTS,(0xbe,0xbf)):
        if not (target[off-1:off+4] == bytes([opcode])+struct.pack('<I',3153600000)):
            raise AssertionError()
        if not (control[1][off-1:off+4] == bytes([opcode])+struct.pack('<I',3600)):
            raise AssertionError()
    if not (rows[-1]["offset"] == N-4 and rows[-1]["type"] == 9):
        raise AssertionError()
    # Four positional fields lead directly to the default. A present map
    # field instead replaces the default via cmovne from r8.
    if not (target[0x1a51:0x1a5b].hex() == '4183fd040f8569020000'):
        raise AssertionError()
    if not (target[0x1a7e:0x1a81].hex() == '4d85c0'):
        raise AssertionError()
    if not (target[0x1a86:0x1a8a].hex() == '490f45f8'):
        raise AssertionError()
    for off in [0,N-5,*diff]:
        damaged = bytearray(target)
        damaged[off] ^= 1
        if not (not base.byte_progress.compare(f[1],damaged,rows)['relocation_qualified']):
            raise AssertionError()
    if not (not base.byte_progress.compare(f[1],t.read(a+1,N),rows)['relocation_qualified']):
        raise AssertionError()
    counts,bad,text = base.operand_check(t,obj,f,a)
    if not (not bad and counts['jump-table'] == 5 and all(x.encode() in text for x in FIELDS)):
        raise AssertionError()
    operands = {}
    for off,k,sym,d in f[2]:
        b = resolve(t,a+off)-4-d
        if k == 9:
            if not (b in t.rel and t.rel[b] in t.fde):
                raise AssertionError()
            operands[off] = ['got',hex(b),hex(t.rel[b])]
        elif b in t.fde:
            operands[off] = ['branch' if k == 4 else 'address',hex(b)]
        elif k == 4:
            if not (sym.name == '_Unwind_Resume' and b == 0x63f0a50):
                raise AssertionError()
            operands[off] = ['plt',hex(b)]
        elif off in (0x1066,0x1237,0x165a,0x1840):
            if not (t.read(b,24) == struct.pack('<QQQ',0,16,8)):
                raise AssertionError()
            if not (t.rel[b+24] == 0x5c4f180 and b+25 not in t.rel):
                raise AssertionError()
            operands[off] = ['vtable',hex(b),hex(t.rel[b+24])]
        elif off in (0x105f,0x1230,0x1653,0x1839):
            if not (t.read(b+8,8) == struct.pack('<Q',30)):
                raise AssertionError()
            if not (t.read(t.rel[b],30) == b'struct Staking with 6 elements'):
                raise AssertionError()
            operands[off] = ['expected',hex(b),hex(t.rel[b])]
        elif b in t.rel:
            n,line,col = struct.unpack('<QII',t.read(b+8,16))
            if not (n < 256):
                raise AssertionError()
            raw = t.read(t.rel[b],n)
            if raw.endswith(b'rmp-serde/src/decode.rs'):
                if not ((line,col) in [(621,17),(588,17),(569,17),(574,61)]):
                    raise AssertionError()
                operands[off] = ['decode.rs',hex(b),line,col]
            else:
                if not (raw == b'failed to fill whole buffer'):
                    raise AssertionError()
                operands[off] = ['short-read',hex(b),hex(t.rel[b])]
        else:
            operands[off] = ['pc32',hex(b)]
    refs = {int(v[-1],16) for v in operands.values() if v[0] in ('got','branch','address','vtable')}
    ids = {hex(b):registry.get(b) for b in sorted(refs)}
    print(hex(a),result['raw_equal_bytes'],len(ids),sum(not v for v in ids.values()),flush=True)
    return dict(end=hex(a+N),target_body_sha256=sha(target),operands=operands,counts=dict(counts),
                referenced_windows=ids,control_offsets=diff,**result)


def main():
    t = base.Target()
    data = subprocess.check_output(['git','show',REV+':research/catalogue/byte-coverage.json'])
    cat = json.loads(data)
    if not (cat['targets']['node115']['sha256'] == base.SHA):
        raise AssertionError()
    reg = {r['start']:r['id'] for r in cat['windows'] if r['target']=='node115'}
    if not (not reg.keys() & CALLERS.keys()):
        raise AssertionError()
    with (OLD/'members.tsv').open() as stream:
        members = {int(r['start'],16):r for r in csv.DictReader(stream,delimiter='\t')}
    _,control = select(Path('work/hip3-a/release'))
    obj,f,(source_addr,program) = compiled(Path('work/epoch4/a/target/release'))
    other,g,(other_addr,second) = compiled(Path('work/epoch4/b/target/release'))
    if not (source_addr == other_addr and program == second):
        raise AssertionError()
    if not (f[:2] == g[:2] and base.rows_for(f) == base.rows_for(g)):
        raise AssertionError()
    results = {}
    for a in CALLERS:
        addr,actual = unwind(Path('artifacts/node/115/hl-node'),a)
        if not (program == actual):
            raise AssertionError()
        record = inspect(t,a,obj,f,control,reg)
        if not (record == inspect(t,a,other,g,control,reg)):
            raise AssertionError()
        results[hex(a)] = dict(callers=callers(t,a,members[a]),unwind=addr,**record)
    if not (len({r['operands'][0x1ed][-1] for r in results.values()}) == 3):
        raise AssertionError()
    r = results[hex(LOW)]
    w = dict(start=LOW,end=LOW+N,component='staking',dependency=None,offset=0,
             symbol='Staking MessagePack reader with 3153600000-second epoch default',
             target_body_sha256=r['target_body_sha256'],body_sha256=sha(f[1]),
             raw_equal_bytes=r['raw_equal_bytes'],relocations=base.rows_for(f))
    doc = dict(target_sha256=base.SHA,revision=REV,coverage_sha256=sha(data),
               symbol=base.demangle([f[0]])[0],control_sha256=sha(control[1]),
               unwind=program,source_addresses=source_addr,comparisons=results,
               windows=[w],windows_total=1,bytes_total=N,raw_equal_bytes=w['raw_equal_bytes'])
    for path,blob in [(HERE/'bodies.bin',f[1]),(HERE/'census.json',(json.dumps(doc,indent=1,sort_keys=True)+'\n').encode())]:
        if '--write' in sys.argv:
            path.write_bytes(blob)
        if not (path.read_bytes()==blob):
            raise AssertionError()
    base.HERE=HERE
    base.verify()


if __name__ == '__main__':
    main()
