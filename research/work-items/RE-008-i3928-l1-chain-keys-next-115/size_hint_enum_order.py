"""Negative result: swapping the L1Map Iter variant order changes next but not size_hint."""
import importlib.util,sys
from pathlib import Path
P=Path('research/work-items/RE-008-i3928-l1-chain-keys-next-115')
sp=importlib.util.spec_from_file_location('v',P/'verify.py'); v=importlib.util.module_from_spec(sp); sp.loader.exec_module(v)
src=(P/'probe.rs').read_text()
a="    Small(vec_deque::Iter<'a, (K, V)>),\n    Large(btree_map::Iter<'a, K, V>),"
b="    Large(btree_map::Iter<'a, K, V>),\n    Small(vec_deque::Iter<'a, (K, V)>),"
code,_=v.build(src.replace(a,b))[v.HINT]
t=v.base.Node().read(0x3D3B230,331)
print('enum order swapped: size_hint', len(code),'bytes,', sum(x==y for x,y in zip(code,t)),'raw equal of 331 (control not usable for size_hint)')
