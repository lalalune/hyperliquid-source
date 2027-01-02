"""Static RE-001 account deletion caller and RE-009 slot sibling."""
import hashlib
import io
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ITEMS = Path('research/work-items')
sys.path[:0] = ['tools', str(ITEMS/'RE-001-node115-fde-component-ownership')]
from ownership import Image, TARGET, SHA, load_fdes
from fde_extents import eh_frame_records

import os
import shutil

PROBE = ITEMS/'RE-009-node115-db-table-delete'
WINDOW_PREFIX = 'node115-storage-account-delete-'
START = 0x3d4c310
GOT = {0x64e7390:0x5d34a00, 0x64df4a0:0x635de30, 0x64e96b0:0x5d34ac0,
       0x64e96b8:0x5d34a40, 0x64e6f80:0x5d3a910}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def build_delta(records, bodies_sha, census_sha):
    packet = str(ITEMS/HERE.name)
    evidence, source = packet+'/census.json', packet+'/bodies.bin'
    r, = records
    if not (r['start']==START and r['end']==START+301):
        raise AssertionError()
    w = dict(id=WINDOW_PREFIX+'3d4c310', component='storage', target='node115',
             label='RocksDB account table delete via address key (0x3d4c310)',
             start=START, end=r['end'], target_body_sha256=r['target_body_sha256'],
             source_kind='first-party clean-room rebuild',
             boundary_basis='Whole #115 .text FDE and rustc 1.95.0 ThinLTO symbol, 15 call references checked against key and slot sibling',
             evidence=evidence, source=dict(path=source,encoding='binary',offset=0,
             length=301,body_sha256=r['source_body_sha256']),
             relocations=dict(path=evidence,pointer=['records',0,'relocations']))
    return dict(windows=[w],evidence_sha256={source:bodies_sha,evidence:census_sha})


def build(root,negative=False):
    ws = root/'ws'
    src = (HERE/'delete.rs').read_text()
    if negative:
        src = src.replace('Address::new(std::array::from_fn(|i| k[i]))','*k')
    (ws/'src/main.rs').write_text(src)
    env = dict(os.environ,CARGO_NET_OFFLINE='true',CARGO_BUILD_JOBS='3')
    subprocess.run(['bash',ws/'build.sh',root/'out'],env=env,check=True,stdout=sys.stderr)
    found, writes = [], []
    for obj in (root/'out/release/deps').glob('db_table_delete-*.db_table_delete*.rcgu.o'):
        elf = ELFFile(io.BytesIO(obj.read_bytes()))
        for sym in elf.get_section_by_name('.symtab').iter_symbols():
            if sym['st_info']['type']=='STT_FUNC' and 'DBCommon' in sym.name and '5write17h' in sym.name:
                writes.append(elf.get_section(sym['st_shndx']).data())
            if sym['st_info']['type']=='STT_FUNC' and 'Tables' in sym.name and '6delete17h' in sym.name:
                sec = elf.get_section(sym['st_shndx'])
                if not (sym['st_value']==0 and sym['st_size']==sec.data_size):
                    raise AssertionError()
                found.append((elf,sec))
    pair, = found
    if not negative:
        write, = writes
        if not (len(write)==370):
            raise AssertionError()
        print('DBCommon write',len(write),digest(write))
    return pair


def compare(elf,sec,img,ends,row):
    def read(va,n):
        off = img.offset(va)
        return img.data[off:off+n]
    def relative(buf,base,off):
        return base+off+4+struct.unpack_from('<i',buf,off)[0]
    raw = sec.data()
    a = START
    if not (img.within(a,'.text') and a+len(raw)==ends[a]==row['end']==a+301):
        raise AssertionError()
    target = read(a,301)
    if not (read(0x3c27ce8,1)==b'\xe8' and relative(read(0x3c27ce8,5),0x3c27ce8,1)==a):
        raise AssertionError()
    if not (ends[0x3c27ba0]==0x3c27d08):
        raise AssertionError()
    sibling, = json.loads((PROBE/'match.json').read_bytes())['records']
    slot = sibling['start']
    other = read(slot,ends[slot]-slot)
    if not (slot==0x3d4c6a0 and digest(other)==sibling['target_body_sha256']):
        raise AssertionError()
    fields,bindings = [],[]
    syms = elf.get_section_by_name('.symtab')
    rels = list(elf.get_section_by_name('.rela'+sec.name).iter_relocations())
    if not (len(rels)==15):
        raise AssertionError()
    for j,(r,ref) in enumerate(zip(rels,sibling['relocations'],strict=True)):
        off,kind = r['r_offset'],r['r_info_type']
        sym = syms.get_symbol(r['r_info_sym'])
        name = sym.name or elf.get_section(sym['st_shndx']).name
        if not (r['r_addend']==-4 and raw[off:off+4]==bytes(4)):
            raise AssertionError()
        if not (kind==ref['type'] and kind in (4,9)):
            raise AssertionError()
        prefix = b'\xe8' if kind==4 else b'\xff\x15'
        if not (raw[off-len(prefix):off]==prefix):
            raise AssertionError()
        dst = relative(other,slot,ref['offset'])
        if not (dst==int(ref['destination'],16)):
            raise AssertionError()
        if j==1:
            if not ('3key17h' in name and dst==0x3d47d20):
                raise AssertionError()
            dst = 0x3d48020
            if not (dst in ends):
                raise AssertionError()
        else:
            if not (name.split('17h')[0]==ref['symbol'].split('17h')[0]):
                raise AssertionError((name,ref))
        if kind==9:
            if not (img.relative[dst]==GOT[dst] and GOT[dst] in ends):
                raise AssertionError()
        fields.append(dict(offset=off,type=kind,size=4,addend=-4))
        bindings.append(dict(offset=off,symbol=name,destination=dst,via_got=GOT.get(dst),
                             sibling_site=slot+ref['offset'],sibling_bound=ref['bound']))
    mask = {f['offset']+j for f in fields for j in range(4)}
    if not (len(mask)==60):
        raise AssertionError()
    def accepts(buf):
        return (len(buf)==301 and all(i in mask or buf[i]==v for i,v in enumerate(raw))
                and all(relative(buf,a,b['offset'])==b['destination'] for b in bindings))
    if not (accepts(target) and not accepts(target[:-1]) and not accepts(target+b'\x00')):
        raise AssertionError()
    for j in range(len(target)):
        bad = bytearray(target)
        bad[j] ^= 1
        if not (not accepts(bad)):
            raise AssertionError()
    frame = elf.get_section_by_name('.eh_frame').data()
    rel = {r['r_offset']:syms.get_symbol(r['r_info_sym'])['st_shndx']
           for r in elf.get_section_by_name('.rela.eh_frame').iter_relocations()}
    pos, = [o-8 for o,k in rel.items() if k==elf.get_section_index(sec.name)]
    lsda = elf.get_section(rel[pos+17])
    if not (lsda.name=='.gcc_except_table.'+sec.name[6:]):
        raise AssertionError()
    f,g = frame[pos:pos+60],read(row['fde'],60)
    if not (f[:4]==g[:4]==struct.pack('<I',56) and f[12:17]==g[12:17] and f[21:]==g[21:]):
        raise AssertionError()
    for off,va in [(8,a),(17,row['lsda'])]:
        if not (relative(g,row['fde'],off)-4==va):
            raise AssertionError()
    if not (lsda.data_size==20 and lsda.data()==read(row['lsda'],20)):
        raise AssertionError()
    return dict(start=a,end=ends[a],source_offset=0,symbol=sec.name,source_body_sha256=digest(raw),
                target_body_sha256=digest(target),target_hex=target.hex(),relocations=fields,
                bindings=bindings,raw_equal=sum(x==y for x,y in zip(raw,target)),fixed=241,
                source_fde=f.hex(),target_fde=g.hex(),fde_va=row['fde'],
                lsda_va=row['lsda'],lsda_hex=lsda.data().hex()),raw


def helpers(img,ends,rec):
    # Resolve the six batch calls left open in the older slot packet.
    base = 'fbdd8dc83d536dbe299ba3ef8c869e163f369704'
    by_va = {}
    for suffix in ('01','02'):
        path = f'research/byte-windows/dep-native-libraries-{suffix}.json'
        doc = json.loads(subprocess.check_output(['git','show',base+':'+path]))
        for w in doc['windows']:
            if w['start'] in GOT.values() and w['target']=='node115':
                by_va[w['start']] = w
    seen = []
    for b in rec['bindings']:
        if not b['symbol'].startswith('rocksdb_writebatch_'):
            continue
        a = b['via_got']
        w = by_va[a]
        if not (w['label'].split()[-1]==b['symbol'] and w['dependency']=='native-libraries'):
            raise AssertionError()
        src = w['source']
        body = Path(src['path']).read_bytes()[src['offset']:src['offset']+src['length']]
        if not (w['end']==ends[a]==a+len(body)):
            raise AssertionError()
        if not (digest(body)==src['body_sha256']==w['target_body_sha256']):
            raise AssertionError()
        if not (body==img.data[img.offset(a):img.offset(a)+len(body)]):
            raise AssertionError()
        seen.append(a)
    if not (len(seen)==6 and len(set(seen))==4):
        raise AssertionError()
    print('Batch callees (linked)',*[hex(a) for a in seen])


def main():
    img = Image(TARGET.read_bytes())
    if not (digest(img.data)==SHA):
        raise AssertionError()
    ends = dict(load_fdes(img.data))
    row, = [r for r in eh_frame_records(img.data)[1] if r['start']==START]
    pin = digest((PROBE/'MANIFEST.sha256').read_bytes())
    if not (pin=='8fbbe12ac4b05aae87b39c8e13cff7974b1bb4e1a350366acc23815940f652b6'):
        raise AssertionError()
    subprocess.run(['sha256sum','-c','MANIFEST.sha256'],cwd=PROBE,check=True,stdout=sys.stderr)
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        root = Path(tmp)
        shutil.copytree(PROBE,root/'ws')
        rec,blob = compare(*build(root),img,ends,row)
        if not ((rec,blob)==compare(*build(root),img,ends,row)):
            raise AssertionError()
        ctrl = build(root,True)[1].data()
        if not (len(ctrl)==282):
            raise AssertionError()
    helpers(img,ends,rec)
    if not (ends[0x3d5eba0]==0x3d5ed0d):
        raise AssertionError()
    if not (any(b['destination']==0x3d5eba0 and '5write17h' in b['symbol'] for b in rec['bindings'])):
        raise AssertionError()
    doc = dict(sha256=SHA,reference_manifest=pin,records=[rec],copy_control=ctrl.hex())
    print('node #115',SHA)
    print(hex(START),len(blob),'bytes',rec['raw_equal'],'raw equal, 241 fixed, 15 fields')
    print('Two builds agree. Fixed CFI and 20 LSDA bytes agree. Copy control',len(ctrl))
    print('Rejected one flip per byte and both length mutations.')
    for name,data in [('bodies.bin',blob),('census.json',(json.dumps(doc,indent=2)+'\n').encode())]:
        if sys.argv[1:]==['--write']:
            (HERE/name).write_bytes(data)
        else:
            if not ((HERE/name).read_bytes()==data):
                raise AssertionError()


if __name__=='__main__':
    main()
