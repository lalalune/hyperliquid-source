"""Compare both failure routes of the aligned ledger append, statically."""
import struct
from edges import node, exe, target, built, symbol, read, follow, pair, dest

assert __debug__
total = fields = raw = redirects = 0


def body(frame, va, size, key, offsets):
    global total, fields, raw
    a, n = symbol(key)
    x, y = read(node, va, size), read(exe, a, n)
    for f in offsets:
        assert x[f-2:f] == b'\xff\x15' or x[f-1] == 0xe8 or x[f-3:f] in (
            b'\x48\x8d\x3d', b'\x48\x8d\x15', b'\x48\x8b\x05', b'\x48\x8b\x0d')
    total += size
    fields += 4*len(offsets)
    raw += sum(i == j for i,j in zip(x,y))
    return pair(0xca6ed8+frame, va, size, key, offsets)


def bind(edge, va, key):
    global redirects
    follow(edge, va, key)
    t, b = edge
    built[b] ^= 1
    try:
        follow(edge, va, key)
    except AssertionError:
        redirects += 1
        print("redirect rejected")
    else:
        raise AssertionError("redirect accepted")
    finally:
        built[b] ^= 1


def data(edge, n):
    a,b = edge
    x,y = read(node,a,n), read(exe,b,n)
    print(hex(a),hex(b),n,x)
    assert x == y and x != y[:-1]+bytes([y[-1]^1])
    return x


def indirect(t,b):
    for elf,pc in ((node,t),(exe,b)):
        assert read(elf,pc,2) == b'\xff\x15'
    return dest(t,read(node,t,6),2), dest(b,read(exe,b,6),2)


bind(indirect(0x51ca538,symbol('6ledger6append')[0]+23),0x5962a80,'8grow_one17')
bind(indirect(0x5962ade,symbol('8grow_one17')[0]+94),0x141e264,'12handle_error')
cap,alloc = body(0x330,0x141e264,21,'12handle_error',[11,17])
bind(cap,0x141e280,'17capacity_overflow')
bind(alloc,0x141e251,'18handle_alloc_error')
msg,loc,panic = body(0x34c,0x141e280,29,'17capacity_overflow',[7,14,25])
bind(panic,0x1680e80,'9panicking9panic_fmt')
assert data(msg,17) == b'capacity overflow'
assert struct.unpack('<QII',data(tuple(i+8 for i in loc),16)) == (80,28,5)
assert data((target[loc[0]],built[loc[1]]),80).endswith(b'/alloc/src/raw_vec/mod.rs')
handler, = body(0x314,0x141e251,19,'18handle_alloc_error',[15])
bind(handler,0x5c827a0,'26___rust_alloc_error_handler')
oom, = body(0x33a9cc,0x5c827a0,19,'26___rust_alloc_error_handler',[15])
rust = 'NtCsjrHSEGnQ3l9_3std5alloc8rust_oom'
bind(oom,0x5c9af00,'_RNv'+rust)
short, = body(0x33b64c,0x5c9af00,26,'_RNv'+rust,[22])
key = 'short_backtraceNCNvNtB6_5alloc8rust_oom'
bind(short,0x5c78370,key)
closure, = body(0x33a218,0x5c78370,9,key,[5])
assert closure == (0x5c81140,symbol('8rust_oom0B5_')[0])
hook,default,abort = body(0x33a794,0x5c81140,44,'8rust_oom0B5_',[3,18,40])
bind(hook,0x64fffb8,'5alloc4HOOK')
bind(default,0x5c9ad9a,'_RNvNtCsjrHSEGnQ3l9_3std5alloc24default_alloc_error_hook')
bind(abort,0x5c9b050,'7process5abort')
for elf,addr in ((node,target[hook[0]]),(exe,built[hook[1]])):
    bss = elf.get_section_by_name('.bss')
    assert bss['sh_type']=='SHT_NOBITS' and 0 <= addr-bss['sh_addr'] <= bss['sh_size']-8
print('PASS raw',raw,'total',total,'outside',total-fields,'field bytes',fields,
      'redirect controls',redirects,'data',17+16+80)

# Derive the transition from the matched grow_one and target finish_grow.
growth = read(node,0x5962a80,100)
alignment = int.from_bytes(growth[40:44],'little')
stride = int.from_bytes(growth[46:50],'little')
assert (alignment,stride) == (8,248)
finish = read(node,0x5963650,233)
print('finish_grow',hex(0x5963650),finish.hex())
assert finish[20:29].hex() == '48f7e14989c60f90c0'
assert finish[29:50].hex() == '48b900000000000000804c29f94939ce0f97c108c1'
limit = (1<<63)-alignment
last = limit//stride//2
for cap in [0,1,2,last,last+1,limit//stride]:
    size = max(4,2*cap)*stride
    rejected = size >= 1<<64 or (size & ((1<<64)-1)) > limit
    assert rejected == (cap > last)
    print('capacity',cap,'requested',size,'layout overflow',rejected)
