"""RE-001 #3929. Bind the status filter to the shared Vec collector, without linking."""
import json
import subprocess
import sys
import tempfile
from io import BytesIO
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent/'RE-001-node115-l1-margin-closure'))
from rebuild import (own, sha, check, ELFFile, symbols, section, refs, name, frames, dest,
                     compare, FREE, ERROR, RESUME, RESERVE)

KEYS, NEXT = 0x3d71740, 0x37c3570
CALLS = [('Iterator', NEXT), ('_rjem_malloc', 0x64df480, 0x6355830), ('Iterator', NEXT),
         ('do_reserve_and_handle', RESERVE), ERROR, FREE, RESUME]


def save(filename, data):
    path = HERE/filename
    if sys.argv[1:] == ['--write']:
        path.write_bytes(data)
    check(path.exists() and path.read_bytes() == data, filename)
    print(filename, sha(data))


def build(folder, limit=True, wrong=False):
    lib = folder/'keys.a'
    cmd = ['rustc', '+1.95.0', '--edition=2024', '-O', '-Coverflow-checks=yes',
           '--crate-type=staticlib', '-Clto=thin', '-Ccodegen-units=16', '-Cllvm-args=-threads=2']
    if limit:
        cmd.append('-Cllvm-args=-import-instr-limit=50')
    if wrong:
        cmd.extend(['--cfg','wrong_status'])
    subprocess.run(cmd+[HERE/'spot.rs','-o',lib],check=True)
    funcs = {}
    for member in subprocess.check_output(['ar','t',lib],text=True).splitlines():
        if not member.startswith('keys.spot.'):
            continue
        obj = ELFFile(BytesIO(subprocess.check_output(['ar','p',lib,member])))
        for s in symbols(obj).iter_symbols():
            if s['st_info']['type']=='STT_FUNC' and s['st_size']:
                funcs[s.name] = obj,s
    obj,s = funcs['tokens']
    label, = [name(obj,y).removeprefix('.text.') for r,y in refs(obj,section(obj,s))
              if 'SpecFromIterNested' in name(obj,y)]
    return funcs,label


def extract(funcs, label, im, fdes, a):
    o,s = funcs[label]
    sec = section(o,s)
    b = sec.data()
    check(not s['st_value'] and len(b)==s['st_size'], label)
    i = im.offset(a)
    t = im.data[i:i+fdes[a]['end']-a]
    fields = []
    for r,y in refs(o,sec):
        j = r['r_offset']
        check(r['r_info_type'] in (2,4,9) and r['r_addend']==-4 and b[j:j+4]==bytes(4),j)
        fields.append(dict(offset=j,width=4,type=r['r_info_type'],addend=-4,symbol=name(o,y)))
    row = dict(start=a,end=a+len(t),symbol=label,source_hex=b.hex(),target_hex=t.hex(),
               source_body_sha256=sha(b),target_body_sha256=sha(t),relocations=fields)
    if len(b)!=len(t):
        row['extent_mismatch'] = True
    else:
        row.update(compare(b,t,fields))
        if row['relocation_qualified']:
            row['unwind'] = frames(o,sec,im,fdes[a])
    return row


def verify(im, fdes, imports, folder):
    funcs,label = build(folder)
    r = extract(funcs,label,im,fdes,KEYS)
    check(r.get('relocation_qualified') and r['end']==0x3d71a56,'collector')
    b,t = (bytes.fromhex(r[k+'_hex']) for k in ('source','target'))
    helpers = {}
    bindings = []
    for x,expected in zip(r['relocations'],CALLS,strict=True):
        pattern,v,*got = expected
        i = x['offset']
        check(pattern in x['symbol'] and dest(t,KEYS,i)==v and x['type']==(9 if got else 4)
              and (b[i-2:i]==b'\xff\x15' if got else b[i-1]==232),hex(v))
        if got:
            check(im.within(v,'.got') and im.relative[v]==got[0],hex(v))
        elif expected==RESUME:
            stub = im.data[im.offset(v):im.offset(v)+6]
            check(stub[:2]==b'\xff\x25' and imports[dest(stub,v,2)]==(7,pattern),'PLT')
        else:
            h = extract(funcs,x['symbol'].removeprefix('.text.'),im,fdes,v)
            check(helpers.setdefault(hex(v),h)==h,hex(v))
        bindings.append([i,hex(v),*map(hex,got)])
    reserve = helpers[hex(RESERVE)]
    check(reserve.get('relocation_qualified'),'reserve')
    reserve['bindings'] = []
    code = bytes.fromhex(reserve['target_hex'])
    for x,(symbol,v,*got) in zip(reserve['relocations'],[ERROR,('finish_grow',0x43bd550),ERROR],strict=True):
        check(symbol in x['symbol'] and dest(code,RESERVE,x['offset'])==v and
              x['type']==(9 if got else 4) and (not got or im.relative[v]==got[0]),hex(v))
        reserve['bindings'].append([x['offset'],hex(v),*map(hex,got)])
    check(len(bytes.fromhex(helpers[hex(NEXT)]['source_hex']))==440 and fdes[NEXT]['end']-NEXT==472,'next')
    r.update(bindings=bindings,source_offset=0)
    mask = {i+j for i,*_ in bindings for j in range(4)}
    for j in range(len(t)):
        bad = bytearray(t)
        bad[j] ^= 1
        check(compare(b,bad,r['relocations'])['relocation_qualified']==(j in mask),j)
        if j in mask:
            check(any(dest(bad,KEYS,i)!=int(v,16) for i,v,*_ in bindings),j)
    return r,helpers


def main():
    im = own.Image(own.TARGET.read_bytes())
    check(sha(im.data)==own.SHA and sha((ROOT/'src/node115-base/src/l1_map.rs').read_bytes())==
          '078e5d6b1a638c2642d48f4c360d5cdb114a634bb6e99f8783a0caa649743fdf','inputs')
    fdes = {r['start']:r for r in own.fde_extents(im.data)[1] if r['section']=='.text'}
    elf = ELFFile(BytesIO(im.data))
    dyn = elf.get_section_by_name('.dynsym')
    imports = {r['r_offset']:(r['r_info_type'],dyn.get_symbol(r['r_info_sym']).name)
               for r in elf.get_section_by_name('.rela.plt').iter_relocations()}
    print(own.SHA,subprocess.check_output(['rustc','+1.95.0','--version'],text=True).strip())
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        r,helpers = verify(im,fdes,imports,Path(tmp))
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        check((r,helpers)==verify(im,fdes,imports,Path(tmp)),'second build')
    print(hex(KEYS),r['raw_equal_bytes'],r['equal_non_relocation_bytes'],r['bindings'])
    controls = {}
    for key,limit,wrong in [('default',False,False),('status_one',True,True)]:
        with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
            funcs,label = build(Path(tmp),limit,wrong)
            c = extract(funcs,label,im,fdes,KEYS)
        print(key,len(c['source_hex'])//2,c.get('non_relocation_difference_offsets',[])[:12])
        check(not c.get('relocation_qualified'),key)
        if wrong:
            check(c['non_relocation_difference_offsets']==[143,210,515,568],'status byte')
        else:
            check(len(c['source_hex'])==2*1074,'default length')
        controls[key] = c
    save('bodies.bin',bytes.fromhex(r['source_hex']))
    save('census.json',(json.dumps(dict(sha256=own.SHA,records=[r],helpers=helpers,controls=controls),
                                   indent=2)+'\n').encode())


if __name__=='__main__':
    main()
