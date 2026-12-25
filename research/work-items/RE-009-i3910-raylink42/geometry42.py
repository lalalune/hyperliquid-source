"""Infer field widths without reading the target code or any target binding list.

The stack walk extends RE-001-node115-bound-fields/slots.py to symbolic
indices in a newly compiled Rust model. A RIP load names its own ET_REL
offset, so the walk cannot recover a destination from the displacement.
"""
import capstone
from itertools import combinations, permutations
from model import P, BOUND, read, require, only


def stack(raw, *, exterior=None):
    regs = {'rdi':0}
    slots = {}
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    md.detail = True
    for i in md.disasm(raw,0):
        if i.mnemonic=='cmp':
            break
        if i.mnemonic=='lea':
            dst,src = i.operands
            base = i.reg_name(src.mem.base)
            require(base in ('rdi','rip') and not src.mem.index, 'receiver base')
            if base=='rdi':
                val = regs['rdi'] + src.mem.disp
            elif exterior is not None:
                val = exterior+i.address+i.size+src.mem.disp
            else:
                require(src.mem.disp==0 and i.disp_size==4, 'nonempty model field')
                val = i.address+i.disp_offset
            regs[i.reg_name(dst.reg)] = val
        elif i.mnemonic in ('add','sub') and i.op_str.startswith('rdi, '):
            regs['rdi'] += i.operands[1].imm * (1 if i.mnemonic=='add' else -1)
        elif i.mnemonic=='mov' and '[rsp' in i.op_str:
            dst,src = i.operands
            require(dst.size==8 and not dst.mem.index and dst.mem.disp not in slots,'stack write')
            slots[dst.mem.disp] = regs[i.reg_name(src.reg)]
        else:
            require(i.mnemonic=='push' or i.op_str.startswith('rsp, ') or
                    i.op_str in ('al, 1','ecx, ecx'), 'unexpected receiver instruction')
    require(sorted(slots)==list(range(min(slots),max(slots)+8,8)), 'receiver slots')
    return [(slots[k],slots[k+8]) for k in range(min(slots),max(slots),16)]


def widths(view, a, pairs):
    parents = {p:d for p,d in view.tables.items() if d[3]==a}
    n = only({d[0] for d in parents.values()}, 'receiver length')
    offsets = sorted(o for o,f in pairs)
    require(offsets==sorted(set(offsets)) and offsets[0]==0 and offsets[-1]<n, 'receiver partition')
    gaps = {o:q-o for o,q in zip(offsets,offsets[1:]+[n],strict=True)}
    # Neighbor gaps are upper bounds. Repeated loads of one symbol use
    # the smallest gap as a conservative layout model.
    return {f:min(gaps[o] for o,t in pairs if t==f) for _,f in pairs}


def clusters(view, unused, maximum):
    runs = []
    for p in sorted(unused):
        if runs:
            prev = runs[-1][-1]
            if ((p-prev)%40==0 and p-prev<=40*(maximum+1)
                    and all(q in view.tables for q in range(prev,p,40))):
                runs[-1].extend(range(prev+40,p+40,40))
                continue
        runs.append([p])
    return runs


def bindings(view, measures, run):
    table = [view.tables[t][0] for t in run]
    for keys in combinations(measures,len(run)):
        if [measures[key] for key in keys]==table:
            yield dict(zip(keys,run,strict=True))


def common(items):
    return {k:v for k,v in items[0].items() if all(d.get(k)==v for d in items)}


def predict(view, codes, collections):
    placed = {t for row in collections.values() for t in row.values()}
    unexplained = set(view.orphans)-placed
    runs = clusters(view,unexplained,2)
    require(len(runs)==len(BOUND), 'unexpected residual descriptor clusters')
    shapes = {}
    measurements = {}
    fresh = read(P/'compiler.json')['normal']
    for a in BOUND:
        pairs = stack(bytes.fromhex(codes[a]['body']))
        measure = widths(view,a,pairs)
        model = fresh[hex(a)]['descriptors']
        require(list(measure.items())==[(k,n) for k,sec,n in model], 'Rust field geometry')
        require(list(measure)==[f['offset'] for f in codes[a]['fields'] if f['kind']==2],
                'field order')
        measurements[a] = measure
        shapes[hex(a)] = dict(stack=pairs, widths=list(measure.items()))
    options = {(a,j):list(bindings(view,m,r)) for a,m in measurements.items()
               for j,r in enumerate(runs)}
    assignment = only((perm for perm in permutations(range(len(runs)))
                       if all(options[a,j] for a,j in zip(BOUND,perm))), 'ordered matching')
    result = {}
    for a,j in zip(BOUND,assignment,strict=True):
        opts = options[a,j]
        picked = common(opts)
        for p in set(picked.values()):
            require(p in view.tables, 'unknown descriptor')
        result[a] = picked
        shapes[hex(a)].update(tables=[hex(p) for p in runs[j]],
                             unseen=[hex(p) for p in runs[j] if p in unexplained],
                             ways=[len(options[a,k]) for k in range(len(runs))], run=j,
                             assignments=[{hex(f):hex(t) for f,t in q.items()} for q in opts],
                             certain={hex(f):hex(t) for f,t in picked.items()})
    evidence = dict(total_tables=len(view.tables), orphans=list(map(hex,view.orphans)),
                    runs=[list(map(hex,run)) for run in runs], roots=shapes)
    return result,evidence
