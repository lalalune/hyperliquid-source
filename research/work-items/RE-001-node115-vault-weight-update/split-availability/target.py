"""Follow both mode-4 calls inside the original availability FDE statically."""
from pathlib import Path
import runpy
import capstone
import vault_base_conversion115 as b

here = Path(__file__).resolve().parent
a = runpy.run_path(str(here.parent/'address-probes/replay.py'))
base, image = a['base'], a['image']
entry, predicate = 0x446bdd0, 0x421a520
for slot, dest in [(0x64e5078,entry),(0x64e5ae8,predicate),(b.SLOT_LOOP,b.LOOP),(b.SLOT_CALLEE,b.CALLEE)]:
    print(hex(slot),base['rel'][slot])
    if not (base['rel'][slot][:2] == (8,dest)):
        raise AssertionError()
decoder = base['decoder']
decoder.detail = True
def instructions(start):
    end = image.exact_fde(start)[1]
    return decoder.disasm(base['image'].get(start,end-start), start)

refs = [r for r in instructions(0x44af2f0) if r.mnemonic=='call' and r.address+r.size+r.disp==0x64e5078]
if not (len(refs)==2):
    raise AssertionError()
for r in refs:
    base['window'](*image.exact_fde(0x44af2f0),r.address,r.address+r.size)
for addr in [entry,predicate]:
    base['window'](*image.exact_fde(addr),*image.exact_fde(addr))
parts = [base['image'].get(r.address+r.size+r.disp,16) for r in instructions(predicate) if r.mnemonic=='pcmpeqb']
print([x.hex() for x in parts])
if not (len(parts)==16 and all(x[4:]==bytes(12) for x in parts[::2])):
    raise AssertionError()
special = [head+tail[:4] for tail,head in zip(parts[::2],parts[1::2])]
ctx, key, held = [b.HEAP_BASE+i for i in (0x18000,0x19000,0x1a000)]


class Source(b.Harness):
    def __init__(self, patches=None):
        super().__init__(image,patches)
        m = self.machine
        m.real |= {b.LOOP}
        m.memory.statics.update({b.SLOT_LOOP:b.LOOP,0x64e5ae8:predicate,0x64fdaf8:0})
        m.calls.update({0x4716be0:self.lookup,0x47171f0:self.reserve})
        m.slots[predicate] = self.exempt
        slot = 0x446bf59+0x2073747
        m.memory.statics[slot] = slot
        m.slots[slot] = self.range_stop

    def lookup(self,m):
        if not (m.regs[b.RDI]==ctx+0x60 and m.memory.bytes_at(m.regs[b.RSI],20)==self.address):
            raise AssertionError()
        m.regs[b.RAX] = b.SELF

    def reserve(self,m):
        if not (m.regs[b.RDI]==ctx+0xa8 and m.regs[b.RSI]==key):
            raise AssertionError()
        m.regs[b.RAX] = held if self.value is not None else 0

    def exempt(self,m):
        if not (m.regs[b.RDI]==key):
            raise AssertionError()
        m.regs[b.RAX] = int(self.address in special)

    def range_stop(self,m):
        raise b.Panicked('range')

    def on_event(self,m):
        if m.regs[b.RSI]==0x446bef2+0x200a6ae:
            self.log.append(('overflow','D'))
        else:
            super().on_event(m)

    def read(self,case,address,value):
        self.address,self.value = address,value
        self.fresh(case)
        m = self.machine
        mem = m.memory
        mem.put_bytes(ctx+0x148,mem.bytes_at(b.ARRHDR,24))
        mem.write(ctx+0x509,1,case.capb)
        mem.put_bytes(key,address)
        mem.write(held+0x48,8,value or 0)
        try:
            result = str(m.run(entry,{b.RDI:ctx,b.RSI:key}))
        except b.Panicked as e:
            result = str(e)
        except b.Halt as e:
            if not str(e).startswith('division by zero at '):
                raise
            result = 'division'
        letters = {b.LOC_SIGNED:'S',b.LOC_UNSIGNED:'U',b.LOC_CALLEE:'R','D':'D'}
        return result+' -'+''.join(letters[x] for kind,x in self.log if kind=='overflow')
