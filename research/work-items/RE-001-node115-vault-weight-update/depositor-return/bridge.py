"""Transfer and weight static interpreters exchange the actual ring at the call."""
from pathlib import Path
import runpy
import vault_move_115 as move

here = Path(__file__).resolve().parent
w = runpy.run_path(str(here.parent/'packed-writeback/replay.py'))
v, image = w['v'], w['image']
owner, key, seed, rows = (w[k] for k in ('owner','key','seed','rows'))
if not (image.exact_fde(move.OWNER) == (move.OWNER, move.EXT_END)):
    raise AssertionError()
if not (image.exact_fde(w['entry']) == (0x44ad9e0, 0x44ae31f)):
    raise AssertionError()
if not (move.CALLEES['settle'] == w['entry']):
    raise AssertionError()
if not (w['shared']['total']['base']['rel'][0x64eabf8][:2] == (8,0x455e070)):
    raise AssertionError()
install = move.install_stubs


def read(vm, ptr, size):
    return vm.load(ptr,size).to_bytes(size,'little')


class Bridge(w['Update']):
    def install(self, vm, layout, case, calls):
        install(vm,layout,case,calls)
        previous = vm.stubs[w['entry']]

        def settle(vm):
            ptr = vm.regs[7]
            if not (ptr == move.VAULT_AT):
                raise AssertionError()
            size = 72*vm.load(ptr+80,8)
            if not (vm.load(ptr+88,8) == move.RING_AT):
                raise AssertionError()
            self.fresh(self.setup(0,702,0,0,1))
            m = self.machine
            m.real |= w['helpers'] | {0x455e070}
            mem = m.memory
            mem.put_bytes(owner,read(vm,ptr,184))
            mem.put_bytes(rows,read(vm,move.RING_AT,size))
            mem.write(owner+88,8,rows)
            mem.put_bytes(key,read(vm,vm.regs[6],20))
            mem.put_bytes(seed,read(vm,vm.regs[8],12))
            for slot,hook in [(0x64e67d0,self.grow),(0x64df588,self.resize),
                              (0x64df568,self.copy),(0x64df480,self.alloc),
                              (0x64df4a0,self.free),(0x64dfb50,self.compare)]:
                mem.statics[slot]=slot
                m.slots[slot]=hook
            mem.statics[0x64eabf8]=0x455e070

            def amount(m):
                if not (m.regs[v.RDI] == v.CTX):
                    raise AssertionError()
                if not (mem.bytes_at(m.regs[v.RSI],20) == case['addr']):
                    raise AssertionError()
                m.regs[v.RAX] = min(self.initial+case['amount'],2**63-1)

            m.calls[v.FEE]=amount
            self.live=False
            m.run(w['entry'],{v.RDI:owner,v.RSI:key,v.RDX:vm.regs[2],
                              v.RCX:vm.regs[1],v.R8:seed,v.R9:v.CTX})
            if not (not self.live and mem.read(owner+88,8)==rows):
                raise AssertionError()
            if not (72*mem.read(owner+80,8)==size):
                raise AssertionError()
            vm.store(ptr+96,16,mem.read(owner+96,16))
            vm.store(move.RING_AT,size,int.from_bytes(mem.bytes_at(rows,size),'little'))
            previous(vm)

        vm.stubs[w['entry']] = settle
