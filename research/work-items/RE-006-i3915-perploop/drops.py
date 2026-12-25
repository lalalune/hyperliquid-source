"""RE-006 #3915. Rebuild and interpret the owned quote and sweep cleanups.
Run only the independent Rust tests natively. The compared ELFs are data.
"""
import argparse
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

from compare import (
    HERE, TARGET, NONE, SAME, ELFFile, Rebuild, as_text,
    compact, decoder, digest, emit, previous, r, require, run, x,
)

STEP, SWEEP = 0x5948250, 0x5949730
EXTENTS = {
    STEP: (195, '303a598b632858b30001f36afadd19ece8d0a0751ad836b216043d84a46736d7'),
    SWEEP: (1080, '6c9a898c44a447c244519a1046edad9e8c4417d00dcfaec171c7dd1c84b33d6c')
}
SOURCE = 'research/work-items/RE-006-i3915-perploop/drop.rs'


def compile_rust(directory, which):
    flags = ['rustc', '--edition=2021', '-Copt-level=3', '-Cpanic=unwind',
             '-Coverflow-checks=yes']
    if which == STEP:
        obj = directory/'step.o'
        run(flags+['--crate-type=lib', '--cfg', 'step_only', '-Ccodegen-units=1',
                   '--emit=obj', '-o', obj, SOURCE])
        return [obj]
    # With rust-src installed, rustc expands the sysroot source path in
    # B-tree panic locations. Use the same stable path as the matching
    # rust-std distribution, including its exact compiler commit.
    sysroot = Path(run(['rustc', '--print', 'sysroot']).strip())
    commit, = (line.split()[1] for line in run(['rustc', '-Vv']).splitlines()
               if line.startswith('commit-hash:'))
    require(commit=='59807616e1fa2540724bfbac14d7976d7e4a3860','Rust 1.95.0 commit')
    flags += [f'--remap-path-prefix={sysroot}/lib/rustlib/src/rust=/rustc/{commit}']
    archive = directory/'trial.a'
    run(flags+['--crate-type=staticlib', '--crate-name', 'closes', '-Ccodegen-units=16',
               '-Cembed-bitcode=yes', '-Clto=thin', '-o', archive, SOURCE])
    names = [n for n in run(['ar', 't', archive]).splitlines()
             if n.startswith('trial.closes.') and n.endswith('.rcgu.o')]
    require(names and all('/' not in n for n in names), 'crate objects')
    subprocess.run(['ar','x',archive,*names],cwd=directory,check=True)
    return [directory/n for n in names]


def symbol(name, which):
    return name == 'drop_step' if which == STEP else (
        'drop_in_place' in name and 'closes..Sweep$GT$' in name)


def unlinked(objects, which, exact=None):
    matches = []
    for obj in objects:
        with obj.open('rb') as f:
            file = ELFFile(f)
            symbols = file.get_section_by_name('.symtab')
            for s in symbols.iter_symbols():
                if s['st_info']['type'] == 'STT_FUNC' and (
                        s.name==exact if exact else symbol(s.name,which)):
                    section = file.get_section(s['st_shndx'])
                    require(s['st_value'] == 0 and s['st_size'] == section.data_size, 'symbol extent')
                    reloc = file.get_section_by_name('.rela'+section.name)
                    records = []
                    for rel in reloc.iter_relocations():
                        sym = symbols.get_symbol(rel['r_info_sym'])
                        dest = sym.name
                        if not dest:
                            dest = file.get_section(sym['st_shndx']).name
                        records.append([rel['r_offset'], rel['r_info_type'], rel['r_addend'], dest])
                    matches.append((section.data(),records))
    require(len(matches)==1,'selected local section')
    return matches[0]


class DropBuild:
    read = Rebuild.read
    def __init__(self, directory, which, personality):
        self.which = which
        obj = compile_rust(directory,which)
        self.objects = obj
        original,relocations = unlinked(obj,which)
        self.unplaced = original
        start = 0x8100000 if which == STEP else 0x8200000
        elf = directory/'probe.elf'
        entry = 'drop_step' if which == STEP else 'DROP_SWEEP'
        names = {line.split()[-1] for line in run(['nm','-u',*obj]).splitlines()
                 if line.split() and ' U ' in line}
        required = {'sized_free':SAME['free'], 'rust_eh_personality':personality,
                    '_Unwind_Resume':SAME['_Unwind_Resume']}
        for name in names:
            if name.endswith('panic_in_cleanup'):
                required[name] = SAME['panic_in_cleanup']
            if name.endswith('unwrap_failed'):
                required[name] = SAME['missing']
        run(['ld','--gc-sections','--no-relax','-Ttext',hex(start),'-e',entry,
             *[f'--defsym={key}={v:#x}' for key,v in sorted(required.items())],
             '-o',elf,*obj])
        elf.chmod(0o600)
        with elf.open('rb') as f:
            image = ELFFile(f)
            self.regions = [(s['p_vaddr'],s['p_vaddr']+s['p_filesz'],s.data())
                            for s in image.iter_segments() if s['p_type']=='PT_LOAD']
            names = {}
            self.ends = {}
            for s in image.get_section_by_name('.symtab').iter_symbols():
                if s['st_info']['type']=='STT_FUNC' and s['st_size']:
                    va = s['st_value']
                    names[va] = s.name
                    self.ends[va] = va+s['st_size']
            self.start, = (va for va,name in names.items() if symbol(name,which))
            self.stop = self.ends[self.start]
            self.body = self.read(self.start,self.stop-self.start)
            text = image.get_section_by_name('.text')
            self.low = text['sh_addr']
            self.high = self.low+text.data_size
            self.code = text.data()+bytes(16)
            require(len(self.body)==len(original) and
                    all(0x8000000<lo<hi<0x8400000 for lo,hi,_ in self.regions),'standalone image')
            self.meta = dict(entry=hex(self.start),body=digest(self.body),bytes=len(self.body),
                             unlinked=digest(original),rela=relocations,
                             text=digest(text.data()),linked=digest(elf.read_bytes()),
                             defined={hex(k):v for k,v in sorted(names.items())})


class Owner(r.World):
    def __init__(self,image,build):
        super().__init__(image)
        self.build_body = build
        self.releases = []
        self.replaying = False
        if build:
            self.real.ends = dict(self.real.ends)
            self.real.ends.update(build.ends)
            base_read = self.memory.bytes_at
            def overlay(va,n):
                if 0x8000000 <= va < 0x8400000:
                    return build.read(va,n)
                return base_read(va,n)
            self.memory.bytes_at = overlay

    def read_code(self,va,n):
        build = self.build_body
        if build and build.low <= va < build.high:
            return build.code[va-build.low:va-build.low+n]
        return super().read_code(va,n)

    def free(self,c):
        if self.replaying:
            a,n,flags = [c.regs[j] for j in (x.RDI,x.RSI,x.RDX)]
            require(flags & 0xffffffff == 0,'deallocator flags')
            self.releases.append((a,n))
        super().free(c)

    def allocate(self,n):
        if not n:
            return 8
        addr = self.zero(n)
        self.live[addr] = n
        return addr

    def owned_vec(self,addr,cap,stride,length=None):
        data = self.allocate(cap*stride)
        self.words(addr,cap,data,cap if length is None else length)
        return data

    def fill_row(self,a,mode):
        for side in (0,1):
            p = a+0x120*side
            self.words(p,1)
            if mode & (1<<side):
                self.owned_vec(p+0xb8,side+2,32,1)
            else:
                self.words(p+0xb8,NONE)
            if mode & (4<<side):
                self.words(p+0x30,side)
                self.owned_vec(p+0x58,side+5,32,2)
            else:
                self.words(p+0x30,2)
        self.words(a+0x240,50000,1,50,2500000)

    def quote(self,mode,cap):
        a = self.zero(0x2a8)
        if mode is None:
            self.words(a,2)
        else:
            self.fill_row(a,mode)
        if cap < NONE:
            text = self.owned_vec(a+0x278,cap,1)
            if cap:
                self.memory.put_bytes(text,b'X'*cap)
        else:
            self.words(a+0x278,cap)
        self.words(a+0x298,25,3)
        return a

    def owners(self,at,n):
        for j in range(n):
            user = self.new(20,bytes([(j*7)%251+1])*20)
            self.call(SAME['insert_user'],(at,user))
        require(len(self.address_set(at))==n,'set fixture')

    def pending(self,at,n):
        self.ring(at)
        if n < 0:
            # Two disjoint live spans around the end of the ring.
            buf = self.allocate(48*5)
            self.words(at,5,buf,3,4)
            for i in range(4):
                item = buf+48*((3+i)%5)
                self.memory.put_bytes(item,bytes([i+5])*20)
                self.owned_vec(item+24,i+1,8)
            return
        for i in range(n):
            user = self.new(20,bytes([(i*13)%251+1])*20)
            tmp = self.zero(0x100)
            self.call(SAME['deferred_entry'],(tmp,at,user))
            p = self.call(SAME['deferred_get'],(tmp,))
            self.owned_vec(p,1+i%3,8)
        require((self.q(at)==NONE)==(n>=65),f'ring/tree boundary n={n} tag={self.q(at)}')

    def sweep(self,track,owners,fills,cancels,pending):
        a = self.zero(0xb8)
        self.words(a,track)
        self.owners(a+0x98,owners)
        if track:
            self.owners(a+8,owners//2)
        self.owned_vec(a+0x20,fills,32)
        start = self.owned_vec(a+0x38,fills,0x278)
        for j in range(fills):
            self.fill_row(start+j*0x278,15-j%16)
        self.owned_vec(a+0x50,cancels,40)
        self.pending(a+0x68,pending)
        return a

    def exercise(self,which,values,wrong=False):
        require(not self.live and not self.logs,'isolated heap')
        self.releases.clear()
        self.seen.clear()
        self.steps = 0
        base = self.top
        addr = self.quote(*values) if which==STEP else self.sweep(*values)
        fixture = sorted((a-base,n) for a,n in self.live.items())
        self.seen.clear()
        self.steps = 0
        if wrong:
            off = 0xb8 if which==STEP else 0x50
            self.words(addr+off,self.q(addr+off)+1)
        entry = self.build_body.start if self.build_body else which
        self.replaying = True
        try:
            self.call(entry,(addr,))
        finally:
            self.replaying = False
        require(not self.live and not self.logs,'released every allocation')
        if self.build_body:
            require(not any(a<=v<a+length for v in self.seen for a,(length,_) in EXTENTS.items()),
                    'original destructor reached')
        trace = [(a-base,n) for a,n in self.releases]
        require(sorted(trace)==fixture,'one release per owned allocation')
        return trace


def exercises(which):
    if which==STEP:
        for mode in (None,0,1,2,4,8,15):
            for cap in (NONE+27,NONE,NONE+6,0,17):
                yield mode,cap
        return
    for track in (0,1):
        for row in [(0,0,0,0),(1,1,1,1),(13,3,2,-1),(27,4,4,32),(2,1,0,63),(25,7,3,64),(27,5,2,65),(33,6,2,77)]:
            yield (track,*row)


def compare_drops(image,which,source):
    left = Owner(image,None)
    right = Owner(image,source)
    rows = []
    for values in exercises(which):
        lhs = left.exercise(which,values)
        rhs = right.exercise(which,values)
        require(lhs==rhs,'drop order '+str(values))
        rows.append(dict(inputs=values,frees=lhs,
                         target_steps=left.steps,candidate_steps=right.steps))
    controls = []
    for w,name in ((left,'target'),(right,'candidate')):
        bad = (15,17) if which==STEP else (1,1,2,3,4)
        try:
            w.exercise(which,bad,True)
        except x.Halt as exc:
            require(str(exc).startswith('free '),'wrong reason for corruption failure')
            controls.append([name,bad,str(exc)])
        else:
            raise AssertionError('accepted false allocation size')
    return rows,controls


def step_comparison(image, target, source):
    # Independently select the deallocator's GOT slot from the ELF relocation
    # table and the allocator ABI. Placement does not inspect the target code.
    got = image.named['.got']
    lo,hi = got['address'],got['address']+got['size']
    slot, = (va for va,value in image.relative().items()
             if lo<=va<hi and value==SAME['free'])
    original = source.unplaced
    expected = [[i,9,-4,'sized_free'] for i in (46,86,117,148,189)]
    require(source.meta['rela']==expected,'five GOTPCREL free calls')
    require(len(original)==EXTENTS[STEP][0],'compiled step extent')
    for i,kind,addend,name in expected:
        require(2<=i<=len(original)-4 and original[i:i+4]==bytes(4) and
                original[i-2:i] in (b'\xff\x15', b'\xff\x25'),'relocation operand')

    def place(entry,cell):
        body = bytearray(original)
        for i,kind,addend,name in expected:
            struct.pack_into('<i',body,i,cell+addend-(entry+i))
        return bytes(body)

    placed = place(STEP,slot)
    require(placed==target and original!=target,'placed Step matches all 195 bytes')
    controls = {'place_plus_one':place(STEP+1,slot),'adjacent_slot':place(STEP,slot+8)}
    for i in (0,len(placed)//2,len(placed)-1,*(rel[0] for rel in expected)):
        changed = bytearray(placed)
        changed[i] ^= 1
        controls['flip_'+str(i)] = bytes(changed)
    require(all(body!=target for body in controls.values()),'corruption sensitivity')
    differences = [[i,a,b] for i,(a,b) in enumerate(zip(original,placed)) if a!=b]
    return dict(mode='placed',masks=[],target_length=len(target),candidate_length=len(placed),
                entry=hex(STEP),slot=hex(slot),free=hex(SAME['free']),
                target=digest(target),placed=digest(placed),object_body=original.hex(),
                differences=differences,controls={k:digest(v) for k,v in controls.items()})


# These addresses are fixed before comparing Sweep bytes. Distinguish the
# two dying_next instances by the B-tree node size used at deallocation.
FILL, FILLS, PENDING, SET = 0x5b118c0,0x59480c0,0x5948b60,0x5242510
ITERATORS = {0x148:0x51dc470,0x250:0x51dcf80}
NESTED = {
    SET:(139,'6cf9daa41107758f100c8171b585e6946324ecd04b2e7401ee1e35ec6a77d2a1'),
    PENDING:(504,'3e1c82aa2b91e88da0183406a481b308ceed20b517360064007c4e7fe46dfe44'),
    FILLS:(194,'53868773c9035ab7cba5fcb6d0eda4c087255bf32f47bf03546edcf64caa91dd'),
    FILL:(185,'d42f6f3b8e8f8d8a27fb28f7951f88de096af3ee441fc1b3129ee125a0fc3382'),
    0x51dc470:(938,'46d6927cb8bf1656ffa9f9ec683f0f92a2da5bfd3a136b7d36a76fe178a393e5'),
    0x51dcf80:(938,'4300f3dc2944ec207ce93ca36614a12bd2cd3e29d0e213105c82518e36a33b5b'),
}


def iterator_role(body):
    widths = {int(i.op_str.split(', ')[1],0) for i in decoder(body,0)
              if i.mnemonic=='mov' and i.op_str.startswith('esi, 0x')}
    width, = widths & set(ITERATORS)
    return ITERATORS[width]


def role(name,body):
    if 'dying_next' in name:
        return iterator_role(body)
    if 'BTreeMap' in name and 'Drop' in name:
        return SET
    require('drop_in_place' in name,'destructor name')
    if 'closes..Fill' in name:
        return FILLS if 'vec..Vec' in name else FILL
    if 'closes..Pending' in name:
        return PENDING
    require('closes..Sweep' in name,'sweep name')
    return SWEEP


def sweep_comparison(image,source):
    # Only linker input is the compiled objects and a fixed placement map.
    # The captured functions below supply independent equality checks.
    got=image.named['.got']
    lo,hi=got['address'],got['address']+got['size']
    relative=image.relative()
    slots={}
    for label in ('free','panic_in_cleanup'):
        slots[label],=(va for va,value in relative.items() if lo<=va<hi and value==SAME[label])
    targets={}
    instances={}
    for where,name in source.meta['defined'].items():
        begin=int(where,0)
        original,fields=unlinked(source.objects,SWEEP,name)
        addr=role(name,original)
        require(addr not in instances and source.ends[begin]==begin+len(original),'unique definition')
        targets[name]=addr
        instances[addr]=(where,original,fields)
    require(set(instances)=={SWEEP,*NESTED},'six nested functions')
    records={}
    for addr,(where,original,fields) in instances.items():
        raw=previous.fde_body(image,addr)
        entry=hex(addr)
        require((len(raw),digest(raw))==(EXTENTS[SWEEP] if addr==SWEEP else NESTED[addr]) and
                len(original)==len(raw),'nested complete FDE')
        record=records[entry]=dict(linked_entry=where,target=digest(raw),bytes=len(raw),
               object_body=original.hex(),relocations=fields,masks=[])
        if addr in ITERATORS.values():
            # Their internal code differs. Keep raw disagreement evidence
            # and do not apply, mask or credit any of their relocations.
            require(iterator_role(raw)==addr,'iterator node size')
            linked=source.read(int(where,0),len(raw))
            different=[i for i,(a,b) in enumerate(zip(raw,linked)) if a!=b]
            require(len(different)>len(fields)*4,'dying_next body remains different')
            record.update(mode='scratch-mismatch',linked_body=linked.hex(),
                          raw_different_offsets=different)
            continue
        placed=bytearray(original)
        writes=[]
        rip_fields={i.address+i.disp_offset:i.mnemonic for i in decoder(original,0)
                    if 'rip' in i.op_str and i.disp_size==4}
        for off,kind,add,name in fields:
            require(2<=off<=len(placed)-4 and placed[off:off+4]==bytes(4) and
                    add==-4 and kind in (4,9),'only ordinary GOTPCREL and PLT32 calls')
            if kind==9:
                require(rip_fields.get(off) in ('mov','call','jmp'),'RIP-relative GOT operand')
                require(name=='sized_free' or name.endswith('panic_in_cleanup'),'GOT helper')
                dest=slots['free' if name=='sized_free' else 'panic_in_cleanup']
            else:
                require(placed[off-1] in (0xe8,0xe9),'direct operand')
                dest=SAME[name] if name=='_Unwind_Resume' else targets[name.removeprefix('.text.')]
            value=dest+add-(addr+off)
            struct.pack_into('<i',placed,off,value)
            writes.append([off,hex(dest),value])
        require(placed==raw and original!=raw,'fully placed body '+entry)
        checks={}
        for i in (0,len(placed)//2,len(placed)-1,*(i for i,_,_ in writes)):
            altered=bytearray(placed)
            altered[i]^=1
            require(altered!=raw,'one-bit control '+entry)
            checks['flip_'+str(i)]=digest(altered)
        displaced=bytearray(placed)
        for i,_,value in writes:
            struct.pack_into('<i',displaced,i,value-1)
        require(displaced!=raw,'placement control '+entry)
        checks['place_plus_one']=digest(displaced)
        record.update(mode='placed',placed=digest(placed),controls=checks,writes=writes,
                      differences=[[i,a,b] for i,(a,b) in enumerate(zip(original,placed)) if a!=b])
    main=records.pop(hex(SWEEP))
    main['nested']=records
    return main


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--save',action='store_true')
    args = ap.parse_args()
    image = x.load_image()
    require(digest(image.blob)==TARGET,'node #115')
    cies,fdes = x.eh_frame_records(image.blob,image.sections)
    cie = cies[next(f['cie'] for f in fdes if f['start']==SWEEP)]
    personality = image.relative()[cie['personality_slot']]
    report = dict(target=TARGET,source=digest((HERE/'drop.rs').read_bytes()),bodies={})
    data = b''
    for which in (STEP,SWEEP):
        raw = previous.fde_body(image,which)
        require((len(raw),digest(raw))==EXTENTS[which],'target cleanup FDE')
        with TemporaryDirectory() as directory, TemporaryDirectory() as other:
            first = DropBuild(Path(directory),which,personality)
            second = DropBuild(Path(other),which,personality)
            require(first.meta==second.meta and first.body==second.body,'independent builds')
            rows,controls = compare_drops(image,which,first)
            summary = step_comparison(image,raw,first) if which==STEP else sweep_comparison(image,first)
            report['bodies'][hex(which)] = dict(comparison=summary,build=first.meta,
                cases=rows,controls=controls,target_instructions=len(decoder(raw,which)),
                candidate_instructions=len(decoder(first.body,first.start)))
            data += first.body
            print(hex(which),len(first.body),'vs',len(raw),'bytes',
                  len(rows),'cases',sum(len(z['frees']) for z in rows),'frees',
                  len(controls),'capacity controls',summary['mode'],
                  len(summary.get('controls',{})),'placement controls',flush=True)
            for key,item in summary.get('nested',{}).items():
                print('  ',key,item['bytes'],item['mode'],len(item.get('controls',{})),
                      'placement controls',len(item.get('raw_different_offsets',[])),'unresolved bytes')
    emit(HERE/'drops.bin',data,args.save)
    emit(HERE/'drops.json',as_text([compact(report)]),args.save)


if __name__=='__main__':
    main()
