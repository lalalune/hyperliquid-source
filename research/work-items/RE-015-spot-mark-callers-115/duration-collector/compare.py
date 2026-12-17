"""Static whole-function comparisons for price duration promotion."""
from hashlib import sha256
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent/'duration-owners'))
from replay import TARGET, data, secs, rela, decode, validate

assert __debug__
slots = {s:d for s,t,d in struct.iter_unpack('<QQq',data[rela['offset']:rela['offset']+rela['size']]) if t==8}


def lines(*args):
    return subprocess.check_output(args, text=True).splitlines()


def verify_calls(slot_map):
    for slot,addr in slot_map.items():
        assert slots[slot] == addr
        print('RELATIVE',hex(slot),hex(addr))
    plt, = [s for s in secs if s['name']=='.plt']
    off = plt['offset']+0x63f0a50-plt['address']
    assert data[off:off+6] == bytes.fromhex('ff2522d70f00')
    entry, = [l for l in lines('readelf','-Wr',TARGET) if l.startswith('00000000064ee178')]
    assert 'JUMP_SLOT' in entry and '_Unwind_Resume' in entry
    print('0x63f0a50 ff2522d70f00',entry)


def show(ins):
    for i in ins:
        print(hex(i.address),i.bytes.hex(),(i.mnemonic+' '+i.op_str).rstrip())


def compare(src, options, token, addr, bindings):
    for tool in ('rustc','objdump','readelf'):
        print(lines(tool,'--version')[0])
    print(src.name,sha256(src.read_bytes()).hexdigest())
    cmd = ['rustc','--edition=2021','--crate-type=cdylib','-O','--emit=obj',*options]
    print(*cmd)
    ins = decode(addr)
    show(ins)
    target = b''.join(i.bytes for i in ins)

    def build():
        with tempfile.TemporaryDirectory(dir='work') as folder:
            subprocess.run([*cmd,'--out-dir',folder,str(src)],check=True)
            matches = []
            for obj in sorted(Path(folder).glob('*.o')):
                for line in lines('objdump','-h',obj):
                    f = line.split()
                    if f and f[0].isdigit() and f[1].startswith('.text.') and token in f[1]:
                        sec,n,p = f[1],int(f[2],16),int(f[5],16)
                        refs = [l.split() for l in lines('objdump','-r','-j',sec,obj) if 'R_X86_64_' in l]
                        symbols = [l.split() for l in lines('nm','-S',obj)
                                   if l.split() and l.split()[-1]==sec[6:]]
                        symbol, = symbols
                        assert int(symbol[0],16)==0 and int(symbol[1],16)==n
                        matches.append((sec,obj.read_bytes()[p:p+n],refs))
            result, = matches
            return result

    section,b,refs = build()
    assert (section,b,refs)==build()
    print(section,len(b),sha256(b).hexdigest())
    print('raw',b.hex())
    print('target',target.hex())
    assert len(b)==len(target) and len(refs)==len(bindings)
    placed = bytearray(b)
    for (pos,kind,expr),(name,dest) in zip(refs,bindings):
        p = int(pos,16)
        assert expr.endswith(name+'-0x0000000000000004')
        got = kind=='R_X86_64_GOTPCREL'
        assert got or kind=='R_X86_64_PLT32'
        assert b[p-(2 if got else 1):p]==(b'\xff\x15' if got else b'\xe8')
        assert b[p:p+4]==bytes(4)
        struct.pack_into('<i',placed,p,dest-4-addr-p)
        print(pos,kind,expr,hex(dest))
    print('placed',placed.hex())
    assert placed==target and b!=target and placed[:-1]!=target
    for j in range(len(b)):
        bad = placed.copy()
        bad[j] ^= 1
        assert bad!=target
    print('PASS',hex(addr),len(b),'raw differences',sum(x!=y for x,y in zip(b,target)),
          'relocations',len(refs),'placed differences 0','flips rejected',len(b),'truncations rejected 1')


if __name__=='__main__':
    caller = decode(0x387e760)
    validate(caller,0x3dcbe40,[0x2c])
    show([i for i in caller if i.address<0x387e7a4])
    verify_calls({0x64df498:0x141e264,0x64df480:0x6355830,0x64df4a0:0x635de30})
    compare(here/'collector.rs',['-Clto=fat','-Ccodegen-units=1'],'collect_rows',0x3dcbe40,
            [('handle_error',0x64df498),('malloc',0x64df480),('sdallocx',0x64df4a0),
             ('sdallocx',0x64df4a0),('_Unwind_Resume',0x63f0a50)])
