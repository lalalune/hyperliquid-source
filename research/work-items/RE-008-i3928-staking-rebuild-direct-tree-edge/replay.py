#!/usr/bin/env python3
"""Static target inspection and compiled Rust tests only. Run at repository root."""
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
OUT = ROOT / 'work/worker36-direct-tree-edge'
PRIOR = ROOT / 'research/work-items/RE-008-i3928-staking-rebuild-tree-callee-data/replay.py'
spec = importlib.util.spec_from_file_location('prior_tree', PRIOR)
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)
m = p.m
FLAGS = p.FLAGS + ['-Cllvm-args=--inline-threshold=75']
sha = lambda data: hashlib.sha256(data).hexdigest()


def source():
    text = m.source()
    old = 'Self::Large(rows) => tree_step(rows)'
    assert text.count(old) == 1
    text = text.replace(old, 'Self::Large(rows) => rows.next()')
    old = '#[inline(always)]\nfn search'
    assert text.count(old) == 1
    text = text.replace(old, '#[inline(never)]\nfn search')
    # Preserve the borrowed-key ABI rather than permitting argument promotion.
    return text + '\n#[unsafe(no_mangle)]\npub static SEARCH_ABI: fn(&VecDeque<(u64, Snapshot)>, &u64) -> Result<usize,usize> = search;\n'


def check_caller(code, relocs, target, search, iterator):
    assert len(code) == len(target) == 838
    assert len(relocs) == 3
    masks = set()
    for actual, (at, symbol, dest) in zip(relocs, [(190, search, 0x4551810), (580, iterator, 0x37c5530), (679, 'drop_error', 0x36dae30)]):
        offset, kind, addend, name = actual
        assert (offset, kind, addend) == (at, 4, -4)
        assert name == symbol if at != 679 else symbol in name
        assert code[at-1] == target[at-1] == 0xe8
        assert 0x36c8430 + at + 4 + struct.unpack_from('<i', target, at)[0] == dest
        masks.update(range(at, at+4))
    assert all(code[i] == target[i] for i in range(838) if i not in masks)
    return masks


def cfg(body, start):
    md = m.capstone.Cs(m.capstone.CS_ARCH_X86, m.capstone.CS_MODE_64)
    instructions = list(md.disasm(body, start))
    assert sum(i.size for i in instructions) == len(body)
    starts = {i.address for i in instructions}
    edges = []
    for i in instructions:
        if i.mnemonic.startswith('j'):
            dest = int(i.op_str, 16)
            assert dest in starts
            edges.append([hex(i.address), hex(dest)])
    return instructions, edges


def compare(found, objects, node):
    search, (search_code, search_relocs) = m.find(found, '6search17')
    iterator, (tree, tree_relocs) = m.find(found, 'Iterator$GT$4next17')
    caller, relocs = found['is_active_validator']
    target = node.read(0x36c8430, 838)
    tree_target = node.read(p.START, p.SIZE)
    assert node.fdes({0x36c8430, p.START, 0x4551810}) == {0x36c8430:838, p.START:553, 0x4551810:283}
    mask = check_caller(caller, relocs, target, search, iterator)
    tree_mask = p.check_helper(tree, tree_relocs, tree_target)
    locations = []
    for at, kind, addend, symbol in tree_relocs:
        if kind != 2:
            continue
        address = next(row[2] for row in p.PLAN if row[0] == at)
        want = p.target_location(node, address)
        data, pointers = p.symbol_data(objects, symbol)
        assert len(pointers) == 1 and pointers[0][:3] == (0, 1, 0)
        filename, empty = p.symbol_data(objects, pointers[0][3])
        assert not empty
        p.check_location(data, filename, want)
        locations.append(dict(target=want, compiled_hex=data.hex(), filename_hex=filename.hex(), relocation=pointers[0]))
        for index in [8, 16, 20]:
            changed = bytearray(data); changed[index] ^= 1
            assert p.rejected(lambda: p.check_location(changed, filename, want))
        changed = bytearray(filename); changed[0] ^= 1
        assert p.rejected(lambda: p.check_location(data, changed, want))
    assert node.relative(0x64df830) == 0x1680c10
    # Relocation from an actual exported static keeps a borrowed-key ABI.
    abi, abi_relocs = p.symbol_data(objects, 'SEARCH_ABI')
    assert abi == bytes(8) and abi_relocs == [(0, 1, 0, search)]
    assert not search_relocs and len(search_code) == 285
    assert search_code != node.read(0x4551810, 283)
    records = []
    for name, start, code, original, rs, excluded, comparator in [
        ('caller',0x36c8430,caller,target,relocs,mask,lambda c,r,t:check_caller(c,r,t,search,iterator)),
        ('tree',p.START,tree,tree_target,tree_relocs,tree_mask,p.check_helper),
    ]:
        instructions, edges = cfg(original,start)
        for index in range(len(code)):
            if index in excluded:
                continue
            changed = bytearray(code); changed[index] ^= 1
            assert p.rejected(lambda: comparator(changed, rs, original))
        for index, row in enumerate(rs):
            changed = bytearray(original); changed[row[0]] ^= 1
            assert p.rejected(lambda: comparator(code, rs, changed))
            bad = copy.deepcopy(rs); item=list(bad[index]); item[2]=0; bad[index]=tuple(item)
            assert p.rejected(lambda: comparator(code,bad,original))
        records.append(dict(name=name,start=hex(start),end=hex(start+len(original)),extent=len(original),
            compiled_hex=code.hex(),compiled_sha256=sha(code),target_sha256=sha(original),
            raw_equal_bytes=sum(a==b for a,b in zip(code,original)),
            nonrelocation_equal_bytes=len(code)-len(excluded),mask_offsets=sorted(excluded),
            relocations=rs,instructions=len(instructions),branches=edges))
    # Relabeling the old wrapper as the callee must not pass the edge check.
    bad=copy.deepcopy(relocs);bad[1]=(*bad[1][:3], 'tree_step')
    assert p.rejected(lambda:check_caller(caller,bad,target,search,iterator))
    drop = found[relocs[2][3]][0]
    return dict(target_sha256=m.base.TARGET,windows=records,locations=locations,
        search=dict(symbol=search,extent=len(search_code),target_extent=283,compiled_hex=search_code.hex(),
                    sha256=sha(search_code),relocations=search_relocs,comparison='extent-mismatch'),
        abi_static=dict(bytes=abi.hex(),relocations=abi_relocs),
        error_drop=dict(compiled_extent=len(drop),compiled_hex=drop.hex(),target='0x36dae30',target_extent=842,status='opaque placeholder, unclosed'),
        controls=dict(nonrelocation_mutations=1363,redirected_target_operands=7,wrong_addends=7,location_mutations=8,wrong_tree_symbol=1))


def main():
    # Installed, explicitly selected toolchain; never install or contact a network.
    os.environ['RUSTUP_TOOLCHAIN'] = '1.95.0'
    version=subprocess.check_output(['rustc','--version'],text=True).strip()
    assert version.startswith('rustc 1.95.0 ')
    OUT.mkdir(parents=True,exist_ok=True)
    node=m.base.Node(); text=source()
    first,objects=p.build(text,OUT/'first',FLAGS)
    result=compare(first,objects,node)
    second,objects=p.build(text,OUT/'second',FLAGS)
    assert result==compare(second,objects,node)
    # Reuse the existing exhaustive search/caller and tree boundary suites.
    extra=(p.HERE/'checks.rs').read_text(encoding="utf-8")+'\n'+(HERE/'checks.rs').read_text(encoding="utf-8")
    m.run_tests(text+'\n'+extra,OUT/'tests',True)
    mutant=text.replace('Self::Large(rows) => rows.next()', 'Self::Large(rows) => rows.next_back()')
    assert mutant!=text
    m.run_tests(mutant+'\n'+extra,OUT/'reverse-tests',False)
    mutated,objects=p.build(mutant,OUT/'reverse-object',FLAGS)
    assert p.rejected(lambda:compare(mutated,objects,node))
    result['controls']['backwards_source']='Rust assertions and actual edge comparison rejected'
    result['flags']=FLAGS
    result['tools']=dict(rustc=version,capstone=m.capstone.__version__,python=sys.version.split()[0])
    result['source_sha256']=sha(text.encode())
    inputs=[Path(__file__),HERE/'checks.rs',PRIOR,p.PRIOR,m.BASE,m.PARENT,m.HERE/'search.rs',m.HERE/'checks.rs',p.HERE/'checks.rs',ROOT/'tools/elf_index.py',ROOT/'tools/byte_progress.py']
    result['inputs']={str(f.relative_to(ROOT)):sha(f.read_bytes()) for f in inputs}
    result['reference_revision']='b659f4b9efc79b7f76fd80ae79360d08b696bdea'
    (OUT/'comparison.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
    raw=[]
    for start,size in [(0x36c8430,838),(p.START,553)]:
        for i in cfg(node.read(start,size),start)[0]:
            if i.mnemonic=='call' or 'rip' in i.op_str:
                raw.append(f'{i.address:x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}')
    (OUT/'original.tsv').write_text('\n'.join(raw)+'\n', encoding="utf-8")
    print('Two builds identical. Direct caller/tree edge: 826/826 + 537/537 nonrelocation bytes.')
    print('Search 285 != 283; diagnostic placeholder unclosed; no full path identity.')

if __name__=='__main__':main()
