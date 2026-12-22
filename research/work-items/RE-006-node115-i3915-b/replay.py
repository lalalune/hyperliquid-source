"""Static #115 matching fee caller slices. Run from repo root."""
import importlib.util
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("fee_fixture",
    HERE.parent / "RE-010-node115-exchange-perp-match-fees/verify.py")
f = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = f
spec.loader.exec_module(f)
x = f.x
image = x.load_image(expected=f.TARGET)
CTRL = f.STATE + 0x3c00
SLOT = 0x64e5b18
# Maker and taker role stores, calls, asset stack lane and tracker displacement
paths = [
    (0x5912052,0x591209b,0x18,0x7d8),
    (0x5912131,0x591217f,0x18,0x7d8),
    (0x59129c2,0x5912a0b,0x18,0x1348),
    (0x5912aa1,0x5912aef,0x18,0x1348),
    (0x23f5699,0x23f56e0,0x20,0x7d8),
    (0x23f577a,0x23f57c5,0x20,0x7d8),
]

class Returned(Exception):
    pass

class Slice(f.Replay):
    def run(self, entry, args):
        self.real = f.REAL | {entry, 0x3ed2910}
        self.memory.statics[SLOT] = entry
        self.calls[0x47172c0] = self.digest_input
        self.start, self.call, self.lane, self.offset = paths[self.path]
        self.setup = True
        try:
            super().run(self.start, args)
        except Returned:
            return
        raise AssertionError("no caller return")

    def digest_input(self,c):
        assert c.regs[x.RDX] == self.f.asset
        c.regs[x.RAX] = (37 << 57) | 30

    def step(self,row):
        m,r = self.memory,self.regs
        if self.setup:
            self.setup = False
            r[x.RSP] -= 0x300
            sp = r[x.RSP]
            base = 0x1b0 if self.path >= 4 else 0x170
            r[x.R12] = f.CH
            r[x.R14] = f.TRACKER - self.offset
            r[x.RSI] = f.TRACKER
            r[x.RAX] = r[x.RCX] = r[x.RBX] = r[x.R15] = 0
            f.put(m,sp+0x30,r[x.R14])
            f.put(m,sp+self.lane,self.f.asset)
            m.write(sp+0x17,1,1)
            m.put_bytes(sp+base+24,self.user)
            f.put(m,f.CH+0x3c0,4,f.CONFIG,4,CTRL,31)
            controls = bytearray([255]*32)
            # First lane collides. Last candidate wraps or needs another group.
            if self.deep:
                for j in range(16):
                    controls[(30+j)%32] = 128
            for slot,index in [(30,2),(31,0),(16 if self.deep or self.gap else 1,1),(15 if self.deep else 0,4 if self.bad else 3)]:
                controls[slot] = 37
                f.put(m,CTRL-8*(slot+1),index)
            m.put_bytes(CTRL,controls+controls[:16])
            for i,(rate,tag) in enumerate([(0.25,0),(2.,2),(3.,1),(1.5,self.tag)]):
                addr = f.CONFIG+48*i
                m.put_bytes(addr,struct.pack('<dB',rate,tag))
                f.put(m,addr+40,10000+i)
        if row.va == f.MAIN:
            assert m.bytes_at(r[x.RSI],47) == m.bytes_at(f.ARG,47)
            assert r[x.RDI] == f.CH
        if row.va == 0x3c15ba0:
            a = r[x.RDX]
            self.quote = (m.read(a,8),m.read(a+8,8),m.read(a+16,1),m.read(a+60,1))
        if row.va == self.call+6:
            raise Returned
        if row.va == 0x3ed29f1:
            assert (r[x.RDI],r[x.RSI]) == (4,4)
            raise IndexError("index=4 len=4")
        return super().step(row)

def trial(path,key,tag,deep,bad=False,patch=None,gap=False):
    c = Slice(image,patch)
    c.gap = gap
    c.path,c.tag,c.deep,c.bad = path,tag,deep,bad
    case = f.Fixture(asset=key,scale=1,taker=path%2,side=path%2)
    result = c.probe(case)
    assert {0x448812d,0x3ed2910,0x4488080,0x44880d7} <= c.seen
    assert (0x3ed29b2 in c.seen) == (deep and key not in (0,2) and not patch)
    return c.quote,result

def edges():
    import csv
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    from elftools.elf.elffile import ELFFile
    with open(x.BINARY,'rb') as stream:
        rel = next(r for r in ELFFile(stream).get_section_by_name('.rela.dyn').iter_relocations()
                   if r['r_offset'] == SLOT)
        assert rel['r_info_type'] == 8 and rel['r_addend'] == f.MAIN
    with open('work/index/node-115-fde.tsv') as stream:
        ends = {int(r['start_va'],16):int(r['end_va'],16)
                for r in csv.DictReader(stream,delimiter='\t')}
    md = Cs(CS_ARCH_X86,CS_MODE_64)
    md.detail = True
    def instructions(start):
        off = image.offset(start)
        return list(md.disasm(image.blob[off:off+ends[start]-start],start))
    for pair,(engine,step) in enumerate([(0x5901dd0,0x5911dd0),(0x5909b30,0x5912740),
                                          (0x23ebea0,0x23f5460)]):
        hits = [i.address for i in instructions(engine) if i.mnemonic=='call'
                and i.op_str==hex(step)]
        sites = [i.address for i in instructions(step) if i.mnemonic=='call'
                 and i.address+i.size+i.disp==SLOT]
        assert len(hits)==2 and sites==[paths[2*pair+j][1] for j in range(2)]
        print(hex(engine),*map(hex,hits),'->',hex(step),*map(hex,sites),'->',hex(SLOT),hex(f.MAIN))
    assert {0x3ed2910,0x3c15ba0} <= ends.keys()

def main():
    assert __debug__
    print(f.TARGET)
    edges()
    binary = 'work/i3915-b-model'
    subprocess.run(['rustc','+1.95.0','--edition=2021','-O',HERE/'model.rs','-o',binary],check=True)
    expected = {}
    for line in subprocess.check_output([binary],text=True).splitlines():
        role,tag,key,on,bits,reduced,debit,rate = map(int,line.split())
        expected[role,tag,key-10000] = (on,None if not on else bits,reduced,role,debit,rate)
    assert len(expected)==40
    print('role tag key active scale_bits reduced role debit rate_bits')
    count = 0
    for path in range(6):
        for deep in (False,True):
            for key,tag in [(0,0),(1,0),(2,0),(4,0)]+[(3,t) for t in range(4)]:
                quote,result = trial(path,key,tag,deep)
                on,bits,reduced,role = quote
                got = (on,bits if on else None,reduced,role,*map(int,result.split()))
                want = expected[path%2,tag,key]
                assert got == want, (path,deep,key,tag,got,want)
                if path<2 and not deep:
                    print(role,tag,10000+key,*got)
                count += 1
    print(count,'equal including debit and XMM0')
    # Retain the initial misplaced-slot counterexample.
    wrong = trial(0,1,0,False,gap=True)[1]
    right = trial(0,1,0,False)[1]
    assert wrong != right
    print("key 10001 beyond empty group",wrong,"reachable",right)
    for deep in (False,True):
        try:
            trial(0,3,1,deep,True)
        except IndexError as err:
            assert str(err)=='index=4 len=4'
            print('deep',deep,'0x3ed29f1',err)
        else:
            raise AssertionError('index guard missed')
    assert image.blob[image.offset(0x3ed2998)]==0x75
    for path in range(6):
        original = trial(path,3,0,True)[1]
        changed = trial(path,3,0,True,patch={0x3ed2998:0x74})[1]
        assert original != changed
        print(hex(paths[path][1]),'jne->je',original,'->',changed)

if __name__ == '__main__':
    main()
