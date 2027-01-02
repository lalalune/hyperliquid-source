"""Extend the detached #115 replay with two DEX maps and one spot map."""
import importlib.util, struct, json
from pathlib import Path
spec = importlib.util.spec_from_file_location('approval_target',Path('research/work-items/RE-010-node115-agent-approval/verify.py'))
t = importlib.util.module_from_spec(spec)
spec.loader.exec_module(t)

class Multi(t.cpu.Machine):
    def run(self, entry, args, stack=()):
        if not (entry==t.TOP):
            raise AssertionError()
        def put(addr, *words):
            self.memory.put_bytes(addr,struct.pack('<'+'Q'*len(words),*words))
        put(t.EX+0x7c8,t.DEX,2)
        for i,v in enumerate(self.lanes[:2]):
            row=t.ROWS+i*0x100
            put(t.DEX+i*0x510+0x68,row,1)
            self.memory.put_bytes(row+0x80,t.USER)
            put(row+0x50,v,self.other)
        put(t.EX+0x3f8,t.ROWS+0x200,1)
        self.memory.put_bytes(t.ROWS+0x258,t.USER)
        put(t.ROWS+0x240,self.lanes[2],self.other)
        return super().run(entry,args,stack)

def extra():
    m=Multi(t.cpu.load_image(expected=t.SHA))
    for other in (0,t.MAX):
        m.other=other
        for lanes in [(0,0,0),(1,2,9999996),(1,2,9999997),(1,9999999998,1),
                      (699999999998,1,1),(t.MAX,1,0),(1,0,t.MAX),(t.MAX,t.MAX,t.MAX)]:
            m.lanes=lanes
            yield [lanes,other,t.replay(m,name='x')]

if __name__=='__main__':
    for row in extra():
        print(json.dumps(row))
