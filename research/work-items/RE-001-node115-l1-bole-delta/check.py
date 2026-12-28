"""Static #115 BOLE guard and caller comparisons for RE-001 #3929."""
from pathlib import Path
import importlib.util
import io
import json
import re
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
BASE = Path('research/work-items')
PACKET = 'research/work-items/RE-001-node115-l1-bole-delta'
PREFIX = 'node115-l1-bole-delta-'
A = 0x36945b0
E = 0x36a0040
SEARCH = 0x455b7b0
SLOT = 0x64e7838
CALLERS = (0x2bb52a0, 0x2bb7270, 0x2bb98a0, 0x2c62820, 0x369be70,
           0x548ebd0, 0x5491190, 0x55defd0, 0x55e16d0)


EXPECTED_README_MD_EXACT = ['# RE-001 #3929 · BOLE position and equity checks', '', 'Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256', 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.', 'ELF virtual addresses, exclusive ends. Source snapshot 5b75fa47b9.', 'Can the same exchange routine account for the 0x11 test in the', '[withdrawal retry loop](../RE-001-node115-bole-three-attempt-selection/)', 'and the write-off in [SetBole](../RE-010-node115-set-bole-adl/)?', '', '## Observations', '', 'The only RELATIVE slot pointing at [0x36945b0,0x369491c) is 0x64e7838.', 'Scanning .text for RIP-relative FF 15 and FF 25 references to this slot', 'and 0x64e7830 gives nine paired callers. [check.py](check.py) decodes', 'each full containing FDE and checks the two calls, return tag and', 'conditional branch. Each has an earlier call site for equity in address', 'order. This is not a dominance test. [windows.json](windows.json)', 'retains their body digests, site VAs, post-call instructions and', 'Location references. Eight load l1/src/bole/user_state.rs line 239', 'column 44. The write-off lacks this Location and passes 1 in both R8D and R9D.', '', '| Caller | Bytes | Equity | Guard | Test for 17 |', '| --- | ---: | --- | --- | --- |', '| 0x2bb52a0 | 5686 | 0x2bb57be | 0x2bb644f | 0x2bb645c |', '| 0x2bb7270 | 9763 | 0x2bb885a | 0x2bb8ca3 | 0x2bb8cab |', '| 0x2bb98a0 | 2133 | 0x2bb99e4 | 0x2bba023 | 0x2bba02d |', '| 0x2c62820 | 8258 | 0x2c63d85 | 0x2c6426d | 0x2c64279 |', '| 0x369be70 | 3476 | 0x369c2a3 | 0x369cabe | 0x369cac4 |', '| 0x548ebd0 | 2132 | 0x548ed0b | 0x548f323 | 0x548f32d |', '| 0x5491190 | 4772 | 0x549175d | 0x5491cd9 | 0x5491ce3 |', '| 0x55defd0 | 9978 | 0x55e099f | 0x55e0e74 | 0x55e0e80 |', '| 0x55e16d0 | 8338 | 0x55e2c75 | 0x55e316d | 0x55e3179 |', '', 'For each pair the verifier finds a direct control-flow path from the', 'equity return to the guard. It checks the tag test and the copy of', 'output +8 through a saved stack word to RDX, accounting for stack', 'adjustments. For example, 0x2bb589a reads +0x190, 0x2bb58a2 saves', 'to +0x2f0 and 0x2bb6439 reads +0x2f8 after RSP falls by eight.', 'Each flow record names all three sites. The last caller-log column', 'counts instructions along one path with calls treated as fallthrough.', 'Explicit overlapping RSP-relative writes are excluded between save', 'and reload. Aliases, exceptional edges, path feasibility and other', 'paths remain open.', '', 'Within the guard, the stack argument selects a reserve. R8B inverted', 'indexes the pair of 32-byte sides, reading the index at +0x58 or +0x78.', 'RSI and then RDI supply a map, RCX the key. Each lookup accepts a tree', 'or a ring with 40-byte entries. A miss contributes zero. At 0x36946df', 'and 0x369484d the chosen 16-byte leg supplies shares at +8. Both', 'products use unsigned wide division by 10^14. When R8B is set a', 'remainder rounds up. The high quotient check yields 3. The check', 'for zero input and nonzero result would yield 2, unreachable under', 'this arithmetic.', '', 'At 0x36948cd..0x36948e3 clear R9B requires the first amount <= the', 'second. Set R9B requires the first >= the second. Either admits equality.', 'Failure returns 16 before another equity call. At 0x36948ef the guard', 'calls 0x36a0040 through 0x64e7830, forwards its error byte or compares', 'the returned word at +8 with the saved RDX. Less than RDX gives 16,', 'otherwise 17. Thus 17 indicates acceptance of this inner check.', '[guard.rs](guard.rs) interprets the amounts as before and after, R8B', 'as borrow and RDX as previous equity using the', '[withdrawal](../RE-010-node115-backstop-withdrawal/) and write-off', 'paths. Original types, unused tags and all upstream arguments remain', 'inferred.', '', '## Implementation and controls', '', 'Two clean rustc 1.95.0 builds agree on six probe objects and the', 'separate equity control. The [build](build.sh) reuses the MIT', '[minimum-leg model](../RE-010-node115-exchange-three-bodies/leg.rs)', 'and [report counter](../RE-010-node115-exchange-utilization/report.rs).', 'The reserve projection uses the first sixteen words. Error tag zero', 'bounds a layout experiment so `Result<(), Error>` uses 17 for success.', '[reserve.rs](reserve.rs) returns a 16-byte tagged projection, tightening', 'the earlier indirect result model at this caller. No executable is run.', '', '* The guard matches 858/876 bytes raw, 856/856 outside five four-byte', '  fields with addend -4. The two PLT32 relocations at +0xd0 and +0x252', '  name the same VecDeque search at 0x455b7b0, raw equal for all 284', '  bytes. GOTPCREL +0x159 and +0x2c7 resolve through 0x64dfaf8 to', '  0x63efec0. GOTPCREL +0x341 names the rebuilt equity symbol.', '  The 24-byte CIE agrees and the 76-byte FDE agrees after setting', '  its CIE distance and PC-relative start. There is no LSDA.', '* Equity matches 401/441 raw and 401/401 outside ten fields. Its', '  overflow site references 0x6487478 (l1/src/qtys/impl_wei.rs, 6, 1)', '  and uses 0x64e4ea8 to reach 0x4524e40. The local source Location', '  differs and reporting is contracted. The separate control without', '  forced inner inlining and without the paired conversion differs at', '  30 bytes. Keeping forced inlining alone also matched in exploration.', '* [Offline results](offline.log) include one low-bit change at each', '  of 876 guard bytes, five symbol changes, three slot changes and', '  both one-byte extent errors. Reversing direction, refusing equal', '  equity, always rounding down, and even writing the same final', '  comparison with operands reversed all fail. The last is a code', '  generation control. [Object bytes](bodies.bin) stay unplaced.', '  Placement uses observed destinations. No claim of independent', '  link layout, reporting identity or recursive dependency closure.', '', '## Provisional inventory', '', '[owners.py](owners.py) overlays the [row](../RE-001-node115-l1-ust-row/)', 'and guard comparisons on the indicated snapshot and repeats the', '[eight-component walk](../RE-001-node115-l1-size-readers/). It uses', 'the nine paired callers as additional open exchange roots. All nine', 'were unresolved in the earlier walk. The proposed allocation follows', 'the joint position and reserve checks plus the BOLE Location or the', 'SetBole write-off. It is an inference about the operation. The shared', 'Location alone would put eight in l1-shared, and the callers also reach', 'risk, quantity and dispatch code. Holding all nine out would leave', '894 exchange members with seven open.', '', 'The nine full caller digests differ and span 54,536 bytes. In particular', 'the 2,133 and 2,132 byte callers have different extents despite similar', 'tag sequences. Count each physical start once. No common source or', 'separate comparison credit for apparent twins is assumed. The search,', 'equity and division are already registered. Only the guard is newly', 'registered. No vtable is referenced by its five fields. Calls through', 'registers and other data paths may add callers.', '', '[delta.tsv](delta.tsv) updates two starts and adds twenty to the row', 'inventory, including eleven registrations from main. [inventory.log](inventory.log)', "pins the emitted member list and residuals. The walk's new/removed", 'line compares with its older tracker baseline. Counts include failed', 'comparisons in the compared column.', '', '| Component | Members | Compared | Failed | Open |', '| --- | ---: | ---: | ---: | ---: |', '| action-wire | 4165 | 4154 | 1 | 11 |', '| action-dispatch | 717 | 666 | 0 | 51 |', '| exchange | 903 | 887 | 3 | 16 |', '| orderbook | 1316 | 1310 | 28 | 6 |', '| risk | 906 | 901 | 25 | 5 |', '| assets | 831 | 823 | 4 | 8 |', '| fees | 422 | 422 | 6 | 0 |', '| vaults | 260 | 260 | 0 | 0 |', '| Union | 9520 | 9423 | 67 | 97 |', '', '2,465 raw, 6,891 relocation-qualified only, 13 aligned differences', 'and 54 unequal extents. Another 2,829 unresolved starts including', 'vendor paths can change the allocation. No gate change. Next compare', 'the paired reserve mutations in 0x2bb98a0 and 0x548ebd0.', '', '## Replay', '', 'From the checkout root on Linux x86-64 with Python 3.12.3, pyelftools', '0.33, Capstone 5.0.7 and rustc 1.95.0. Use unused work paths.', 'The graph needs the snapshot in local Git history.', '', '```sh', 'set -eu', 'p=research/work-items/RE-001-node115-l1-bole-delta', 'mkdir -p work/bole82/live', 'bash "$p/build.sh" work/bole82/a', 'bash "$p/build.sh" work/bole82/b', 'python3 "$p/check.py" work/bole82/a work/bole82/b >work/bole82/check.log', 'cmp "$p/offline.log" work/bole82/check.log', 'python3 "$p/owners.py" --export work/bole82/live >work/bole82/inventory.log', 'cmp "$p/inventory.log" work/bole82/inventory.log', '(cd "$p" && sha256sum -c MANIFEST.sha256)', 'python3 tools/byte_window_overlaps.py', 'make verify catalogue-check reproduce', '```', '', 'Append --register to the check.py command for registration followed', 'by make catalogue.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['1af2d7d9738a96ed5b4dde6ea3c0b081dc84c71137a4a5b770da5127554dfc6c  README.md', '635dba4e9de7d195478f2c2a54d407e887a1a2027e99099f9c70b836235c38d7  guard.rs', '3ad96382fce892bdc01a63367016fb4449916b70404d6c1e1df7a35f981ac1a3  reserve.rs', '5a71692e22cfe3491a355e4d20d58d81d6325a760ff36aa6b9388c1789c06bf5  build.sh', '0000000000000000000000000000000000000000000000000000000000000000  check.py', 'c25340a365b8d8bae46388bdb3bf86ff851f4728a4eeaa03e3d944a5d1ed2dac  bodies.bin', 'bacb89084a09dbdb8018afa114904be2cee443aa41597443b11faa2a19267328  windows.json', '473766e85f12b6452b3d8b7d7d22996586beb6f1fa36d2f1087d3eae8185ceb3  offline.log', 'bd2650d22bd0d5de9e3bd945570a7f844e13c463722fb25a5d6b828c9c048296  owners.py', '5950904adead3205e166a12e797c222f01dd406c21886aa80b4c73fe3527c170  inventory.log', '9f5b6b07ca86980576ddacf14eb33ff4456f3d2e98bd84dd5b5f5e8428ee94ee  delta.tsv']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

from pathlib import Path as _ExactPath
_exact_dir = _ExactPath(__file__).resolve().parent
if readme_md_exact_mismatch((_exact_dir / 'README.md').read_text().splitlines()):
    raise AssertionError('README.md exact mismatch')
if manifest_sha256_exact_mismatch((_exact_dir / 'MANIFEST.sha256').read_text().splitlines()):
    raise AssertionError('MANIFEST.sha256 exact mismatch')

def load(name, path):
    spec = importlib.util.spec_from_file_location(name, BASE/path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


v = load('legs', 'RE-010-node115-exchange-three-bodies/verify.py')
from fde_extents import eh_frame_records
from byte_progress import digest

DIV = (9, -4, 0x64dfaf8, 0x63efec0, '__udivti3')
FIND = (4, -4, SEARCH, None, 'binary_search_by')
REPORT = (9, -4, 0x64e4ea8, 0x4524e40, '6report17h')
LOCATION = (2, -4, 0x6487478, None, 'qtys/impl_wei.rs')
v.BODIES['guard'] = (A, 0x369491c, '11check_delta17h', {
    0xd0: FIND, 0x159: DIV, 0x252: FIND, 0x2c7: DIV, 0x341: (9,-4,0x64e7830,E,'6equity17h')})
v.BODIES['reserve'] = (E, 0x36a01f9, '6equity17h', {
    0x39: DIV, 0xa1: DIV, **dict.fromkeys((0xf4,0x123,0x178,0x19d), LOCATION),
    **dict.fromkeys((0xff,0x12e,0x180,0x1a5), REPORT)})


def read(im, a, n):
    i = im.offset(a)
    return im.blob[i:i+n]


def frame(im, obj):
    elf = ELFFile(io.BytesIO(obj))
    table = elf.get_section_by_name('.symtab')
    sym, = [s for s in table.iter_symbols() if '11check_delta17h' in s.name]
    assert sym['st_info']['type']=='STT_FUNC' and sym['st_size']==876 and sym['st_value']==0
    rel, = [r for r in elf.get_section_by_name('.rela.eh_frame').iter_relocations()
            if table.get_symbol(r['r_info_sym'])['st_shndx']==sym['st_shndx']]
    assert (rel['r_info_type'],rel['r_addend'])==(2,0)
    data = elf.get_section_by_name('.eh_frame').data()
    pos = rel['r_offset']-8
    size,back,pc,length = struct.unpack_from('<4I',data,pos)
    assert (size,pc,length)==(72,0,876)
    cie = pos+4-back
    row, = [r for r in eh_frame_records(im.blob)[1] if r['start']==A]
    assert row['lsda'] is None and data[cie:cie+24]==read(im,row['cie'],24)
    f = row['fde']
    placed = bytearray(data[pos:pos+76])
    struct.pack_into('<Ii',placed,4,f+4-row['cie'],A-f-8)
    assert placed==read(im,f,76)
    print('unwind',hex(row['cie']),hex(f),'24+76')
    return dict(row, cie_hex=data[cie:cie+24].hex(), source=data[pos:pos+76].hex(), placed=placed.hex())


# Equity output at +8, copy to a local word, reload for the guard.
# The 0x2bb52a0 call adjusts RSP by eight just before its reload.
COPIES = {
    0x2bb52a0: (0x2bb589a,0x2bb58a2,0x2bb6439),
    0x2bb7270: (0x2bb8878,0x2bb8892,0x2bb8c98),
    0x2bb98a0: (0x2bb9a1b,0x2bb9a27,0x2bba00c),
    0x2c62820: (0x2c63da6,0x2c63dae,0x2c64262),
    0x369be70: (0x369c2b7,0x369c2cd,0x369caaa),
    0x548ebd0: (0x548ed42,0x548ed50,0x548f30c),
    0x5491190: (0x549184a,0x5491852,0x5491ca0),
    0x55defd0: (0x55e09c0,0x55e09c8,0x55e0e66),
    0x55e16d0: (0x55e2c96,0x55e2c9e,0x55e3162),
}


def equity_path(p, ins, lookup, pre, post):
    from capstone.x86 import X86_REG_RSP, X86_REG_RDX, X86_OP_MEM, X86_OP_IMM
    from collections import deque
    load,store,reload = COPIES[p]
    a,b,c = (lookup[x] for x in COPIES[p])
    src,dst,last = (ins[k] for k in (a,b,c))
    assert all(x.mnemonic=='mov' for x in (src,dst,last))
    for op in (src.operands[1],dst.operands[0],last.operands[1]):
        assert op.type==X86_OP_MEM and op.size==8 and op.mem.base==X86_REG_RSP and not op.mem.index
    assert src.operands[0].reg==dst.operands[1].reg and last.operands[0].reg==X86_REG_RDX
    assert not any(src.operands[0].reg in x.regs_access()[1] for x in ins[a+1:b])
    assert not any(X86_REG_RDX in x.regs_access()[1] or x.mnemonic=='call'
                   for x in ins[c+1:lookup[post]])
    test = ins[lookup[pre]+1]
    assert test.mnemonic=='cmp' and test.op_str==f'byte ptr [rsp + {src.disp-8:#x}], 1'
    # Require one direct-branch path, with no explicit writes over the
    # saved word. Calls fall through. No alias or path feasibility claim.
    todo = deque([(lookup[pre]+1,0,0,0)])
    seen = set()
    while todo:
        i,step,depth,count = todo.popleft()
        if (i,step,depth) in seen or not 0<=i<len(ins) or abs(depth)>128:
            continue
        seen.add((i,step,depth))
        x = ins[i]
        if x.address==post:
            if step==3:
                return dict(load=load,store=store,reload=reload,output=src.disp-8,
                            saved=dst.disp,reloaded=last.disp,path_length=count)
            continue
        if step==2:
            if i==c:
                assert last.disp-depth==dst.disp
                step=3
            elif any(op.type==X86_OP_MEM and op.mem.base==X86_REG_RSP and
                     op.access & capstone.CS_AC_WRITE and op.mem.disp-depth<dst.disp+8 and
                     op.mem.disp-depth+op.size>dst.disp for op in x.operands):
                continue
        elif step==0 and i==a:
            step=1
        elif step==1 and i==b:
            step=2
        if x.mnemonic=='push':
            depth+=8
        elif x.mnemonic=='pop':
            depth-=8
        elif x.mnemonic in ('sub','add') and x.op_str.startswith('rsp, '):
            depth+=x.operands[1].imm*(1 if x.mnemonic=='sub' else -1)
        if x.mnemonic.startswith('j') and x.operands[0].type==X86_OP_IMM:
            todo.append((lookup[x.operands[0].imm],step,depth,count+1))
        if x.mnemonic not in ('ret','jmp','ud2'):
            todo.append((i+1,step,depth,count+1))
    raise AssertionError(hex(p))


def peers(im, relative):
    # Find FF 15 / FF 25 candidates, then require actual instruction boundaries.
    assert [s for s,p in relative.items() if p==A]==[SLOT]
    start, text = im.text_bytes()
    sites = {}
    for m in re.finditer(rb'\xff[\x15\x25]',text):
        i = m.start()
        slot = start+i+6+struct.unpack_from('<i',text,i+2)[0]
        if slot in (SLOT,0x64e7830):
            p,end = im.fde(start+i)
            assert (p,slot) not in sites
            sites[p,slot] = start+i
    assert set(sites)=={(p,s) for p in CALLERS for s in (SLOT,0x64e7830)} | {(A,0x64e7830)}
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    md.detail = True
    rows = []
    for p in CALLERS:
        end = im.exact_fde(p)[1]
        body = read(im,p,end-p)
        ins = list(md.disasm(body,p))
        assert ins[-1].address+ins[-1].size==end
        lookup = {x.address:i for i,x in enumerate(ins)}
        pre,post = sites[p,0x64e7830],sites[p,SLOT]
        assert pre<post
        for site,slot in ((pre,0x64e7830),(post,SLOT)):
            x = ins[lookup[site]]
            assert x.mnemonic=='call' and x.size==6 and x.address+6+x.disp==slot
        j = lookup[post]
        guard, = [x for x in ins[j+1:j+5] if x.mnemonic=='cmp' and x.op_str.endswith(', 0x11')]
        branch, = [x for x in ins[j+1:j+6] if x.mnemonic=='jne']
        assert guard.address<branch.address and int(branch.op_str,16) in lookup
        # The comparison may use a saved copy of AL or a spill.
        if guard.op_str == 'cl, 0x11':
            assert ins[j+1].op_str == 'ecx, eax'
        elif guard.op_str == 'byte ptr [rsp + 0x10], 0x11':
            assert ins[j+1].op_str == 'dword ptr [rsp + 0x10], eax'
        else:
            assert guard.op_str == 'al, 0x11'
        locations = []
        for x in ins:
            if x.mnemonic=='lea' and 'rip' in x.op_str:
                s = x.address+x.size+x.disp
                if s in relative and read(im,relative[s],25)==b'l1/src/bole/user_state.rs':
                    assert im.location(s,relative)==('l1/src/bole/user_state.rs',239,44)
                    locations.append([x.address,s])
        assert bool(locations)==(p!=0x369be70)
        if not locations:
            assert [x.op_str for x in ins[j-16:j] if x.mnemonic=='mov' and
                    x.op_str in ('r8d, 1','r9d, 1')]==['r8d, 1','r9d, 1']
        flow = equity_path(p,ins,lookup,pre,post)
        rows.append(dict(start=p,end=end,sha256=digest(body),equity=pre,delta=post,flow=flow,
                         tag=guard.address,branch=branch.address,locations=locations,
                         sequence=body[post-p:branch.address+branch.size-p].hex()))
        print('caller',*map(hex,(p,end,pre,post,guard.address)),len(locations),flow["path_length"])
    assert len({r['sha256'] for r in rows})==9
    assert sum(r['end']-r['start'] for r in rows)==54536
    return rows


def save(name,data):
    path = HERE/name
    if '--write' in sys.argv:
        path.write_bytes(data)
    assert path.read_bytes()==data
    print(name,digest(data))


def main(left,right):
    assert left.resolve()!=right.resolve()
    im = v.load_image(expected=v.TARGET)
    rel = im.relative()
    print(v.TARGET)
    assert im.location(0x6487478,rel)==('l1/src/qtys/impl_wei.rs',6,1)
    callers = peers(im,rel)
    def obj(key):
        file = key+'.o'
        data = (left/file).read_bytes()
        assert data==(right/file).read_bytes()
        return data
    guard = obj('guard')
    frames = frame(im,guard)
    binary = ELFFile(io.BytesIO(guard))
    search, = [s for s in binary.get_section_by_name('.symtab').iter_symbols()
               if 'binary_search_by' in s.name and s['st_info']['type']=='STT_FUNC']
    search_body = binary.get_section(search['st_shndx']).data()
    assert im.exact_fde(SEARCH)==(SEARCH,SEARCH+284)
    assert search['st_size']==len(search_body)==284 and search_body==read(im,SEARCH,284)
    print('search',hex(SEARCH),284,digest(search_body))
    records = []
    for key in ('guard','reserve'):
        a,b,marker,fields = v.BODIES[key]
        assert im.exact_fde(a)==(a,b)
        body,ops = v.function([obj(key)],marker)
        linked = read(im,a,b-a)
        bindings,masks,metrics = v.bind(key,body,ops,linked,im,rel)
        assert all(im.exact_fde(value or target)[0]==(value or target)
                   for kind,_,target,value,_ in fields.values() if kind!=2)
        placed = bytearray(body)
        for i,(_,_,target,_,_) in fields.items():
            assert body[i:i+4]==bytes(4)
            struct.pack_into('<i',placed,i,target-a-i-4)
        assert placed==linked
        row = dict(start=a,end=b,body=body.hex(),target_body_sha256=digest(linked),
                   placed=placed.hex(),comparison=metrics,relocations=masks,bindings=bindings,
                   symbols=[op[3] for op in ops])
        if key=='guard':
            code = body
            row.update(source_offset=0,source_body_sha256=digest(body))
            assert ops[0][3]==ops[2][3]=='.text.'+search.name
            row['controls'] = v.controls(key,body,ops,linked,im,rel)
            for bad in (body[:-1],body+b'\0'):
                assert v.rejected(key,bad,ops,linked,im,rel)=='extent'
            print(row['controls'])
        else:
            assert records[0]['symbols'][-1] in [s.name for s in
                ELFFile(io.BytesIO(obj(key))).get_section_by_name('.symtab').iter_symbols()
                if s['st_info']['type']=='STT_FUNC' and s['st_size']==441]
        print(key,len(body),metrics['raw_equal_bytes'],metrics['equal_non_relocation_bytes'])
        records.append(row)
    separate,ops = v.function([obj('separate')],'6equity17h')
    assert v.rejected('reserve',separate,ops,read(im,E,441),im,rel)=='instruction mismatch'
    offsets = [i for i,(x,y) in enumerate(zip(body,separate,strict=True)) if x!=y]
    assert len(offsets)==30
    print('separate',len(separate),len(offsets))
    negatives = {'separate':dict(body=separate.hex(),diffs=offsets)}
    for k in ('reverse','strict','floor','reversed_cmp'):
        body,ops = v.function([obj(k)],'11check_delta17h')
        reason = v.rejected('guard',body,ops,read(im,A,876),im,rel)
        diffs = [i for i,(x,y) in enumerate(zip(code,body)) if x!=y] if len(body)==876 else None
        negatives[k] = dict(body=body.hex(),reason=reason,diffs=diffs)
        print(k,len(body),reason,diffs)
    path = PACKET+'/windows.json'
    w = dict(id=PREFIX+'36945b0',component='exchange',target='node115',
             label='BOLE before/after position direction and reserve equity check (0x36945b0)',
             start=A,end=A+876,target_body_sha256=records[0]['target_body_sha256'],
             boundary_basis='Full .eh_frame FDE and STT_FUNC, nine GOT callers, placed CIE and FDE',
             source_kind='Rust 1.95.0 release layout probe with L1Map and reserve projection',
             source=dict(path=PACKET+'/bodies.bin',offset=0,length=876,encoding='binary',body_sha256=digest(code)),
             evidence=path,relocations=dict(path=path,pointer=['records',0,'relocations']))
    doc = dict(target=dict(path='artifacts/node/115/hl-node',sha256=v.TARGET),records=records,
               windows=[w],unwind=frames,callers=callers,controls=negatives,search=digest(search_body))
    save('bodies.bin',code)
    save('windows.json',(json.dumps(doc,indent=1)+'\n').encode())


if __name__=='__main__':
    main(*map(Path,sys.argv[1:3]))
    if '--register' in sys.argv:
        assert HERE==Path(PACKET).resolve()
        reg = load('registration','RE-006-node115-orderbook-fde-rebuild/register.py')
        reg.PACKET,reg.PREFIX = PACKET,PREFIX
        reg.DEFAULT_SHARD = 'research/byte-windows/fp-exchange.json'
        reg.PINNED = ('README.md','check.py','guard.rs','reserve.rs','build.sh','windows.json','bodies.bin')
        reg.main()
