"""Propagate input byte labels through fixed straight-line transfer blocks."""
import runpy
from pathlib import Path

lib = runpy.run_path(str(Path(__file__).resolve().parents[1]/'i11358-referrer-merge-order/replay.py'))
cs, ins, frame, show, compare, corrupt, rip, slots = (
    lib[k] for k in 'cs ins frame show compare corrupt rip slots'.split())
for f in (0xf2f3cc,0xf309a4,0x134c5f8,0xf2da70,0xf3a9d8,0xf3aba0):
    frame(f)
compare(0x4e73cd0,0x4e913b0,{0x64eb3d0:0x64eb600,0x4f9c660:0x4fa0780},ins)
for delta in (0,0x1d6e0):
    base = 0x4e73cd0+delta
    if not (slots[rip(ins[0x4e74123+delta])] == base):
        raise AssertionError()
    if not (rip(ins[0x4e73d80+delta]) == 0x64dfb50):
        raise AssertionError()
    for site in (0x4e73d87,0x4e73d97):
        if not (ins[site+delta].op_str == 'r14'):
            raise AssertionError()
    show(0x4e73d80+delta,0x4e73d9a+delta)
for a,b in [(0x4e73cef,0x4e73d1a),(0x4e73d40,0x4e73d49),(0x4e73e3f,0x4e7413d),
            (0x4e74140,0x4e74414)]:
    show(a,b)

MASK = 2**64-1


def transfer(code, pc, end, bases, memory):
    # XMM loads and stores only. Scalar induction variables supplied at block entry.
    vectors = {}
    while pc < end:
        i = code[pc]
        pc += i.size
        if i.mnemonic != 'movups':
            continue
        d,s = i.operands
        load = d.type == cs.CS_OP_REG
        m = (s if load else d).mem
        address = (bases[i.reg_name(m.base)] + m.disp +
                   (bases[i.reg_name(m.index)]*m.scale if m.index else 0)) & MASK
        if load:
            vectors[d.reg] = [memory[address+k] for k in range(16)]
        else:
            memory.update(enumerate(vectors[s.reg],address))
    if not (pc == end):
        raise AssertionError()


def partition(code, keys, pivot, inclusive):
    n = len(keys)
    scratch = 0x10000
    end = scratch+80*n
    mem = dict(enumerate(range(80*n)))
    count = 0
    for j,key in enumerate(keys):
        src = j*80
        back = end-src
        offset = count*80
        if j == pivot:
            if inclusive:
                transfer(code,0x4e7421d,0x4e7424e,
                         dict(r13=src,rsi=scratch,rax=offset),mem)
            else:
                transfer(code,0x4e73f48,0x4e73f75,
                         dict(rbp=src,rbx=back,rax=offset),mem)
            front = inclusive
        else:
            negative = keys[pivot] < key if inclusive else key < keys[pivot]
            condition = code[0x4e741b6 if inclusive else 0x4e73ee5].mnemonic
            front = {'cmovs':negative,'cmovns':not negative}[condition]
            if not (front == (not negative if inclusive else negative)):
                raise AssertionError()
            a,b = (0x4e741c6,0x4e741f7) if inclusive else (0x4e73ef8,0x4e73f24)
            transfer(code,a,b,dict(rbp=src,r13=src,rcx=offset,
                                   rax=scratch if front else back-80),mem)
        count += front
    if not (count == sum(x<=keys[pivot] if inclusive else x<keys[pivot] for x in keys)):
        raise AssertionError()
    # memcpy of the prefix. The other end is restored in pairs, then one odd row.
    mem.update((k,mem[scratch+k]) for k in range(80*count))
    pairs = (n-count)&~1
    mask = code[0x4e742e1 if inclusive else 0x4e73fb4].operands[1].imm
    step = code[0x4e7436b if inclusive else 0x4e7408b].operands[1].imm
    for t in range(0,pairs,2):
        first = end-80+step*(t//2)
        second = ((mask^t)*80)&MASK
        if not ((end+second)&MASK == first-80):
            raise AssertionError()
        dest = 80*(count+t)
        if inclusive:
            transfer(code,0x4e742f3,0x4e74364,dict(r9=first,r8=end,rsi=second,rcx=dest),mem)
        else:
            transfer(code,0x4e74013,0x4e74084,dict(r11=first,r10=end,r8=second,rdx=dest),mem)
    if (n-count)%2:
        if inclusive:
            transfer(code,0x4e74394,0x4e743ce,dict(r8=end,rcx=80*~pairs,r15=80*count,rax=80*pairs),mem)
        else:
            transfer(code,0x4e740b4,0x4e740e9,dict(r10=end,rdx=80*~pairs,rax=80*count,rcx=80*pairs),mem)
    expected = sorted(range(n),key=lambda j: keys[j]>keys[pivot] if inclusive else keys[j]>=keys[pivot])
    if not ([mem[k] for k in range(80*n)] == [80*j+k for j in expected for k in range(80)]):
        raise AssertionError()
    return count


def check(code,verbose=False):
    for n in (33,34,63,64,65):
        for inclusive in (False,True):
            counts = []
            for keys,pivot in [([1]*n,n//2),([1]+[2]*(n-1),0),([2]+[1]*(n-1),0),
                               ([1]*(n-1)+[2],n-1),([j%3 for j in range(n)],1),
                               ([1]*(n-1)+[2],0)]:
                counts.append(partition(code,keys,pivot,inclusive))
            if verbose:
                print(n,'<=' if inclusive else '<','prefix lengths',*counts)


check(ins,True)
corrupt(check,0x4e73ee5,'480f48c6','480f49c6')
corrupt(check,0x4e741b6,'480f49c6','480f48c6')
corrupt(check,0x4e73fb4,'49b9feffffffffffff0f','49b9ffffffffffffff0f')
corrupt(check,0x4e7424a,'0f110406','0f110c06')
