"""Write a variant of src/node115-risk-indexmap-lookups/src/main.rs.

usage: variants.py N KIND M OUT
  N siblings of KIND (get_mut or insert) per map, M raw_entry_v1 siblings per map.
  1 insert 1 reproduces the committed src/main.rs byte for byte.
"""
import sys
H=chr(35)
n=int(sys.argv[1]); kind=sys.argv[2] if len(sys.argv)>2 else 'get_mut'; m=int(sys.argv[3]) if len(sys.argv)>3 else 0
s=H+'''![forbid(unsafe_code)]
'''+H+'''![allow(dead_code)]
use indexmap::IndexMap;
use indexmap::map::RawEntryApiV1;
use std::hint::black_box;

'''+H+'''[repr(u16)]
pub enum RiskError {
    Msg(String) = 0,
    Pair(String, String) = 2,
    Missing = 0xfc,
    Last = 0x1a1,
}

'''+H+'''[derive(Clone)]
pub struct Row {
    pub wide: u128,
    pub rest: [u64; 16],
}

'''+H+'''[repr(C)]
pub struct Book {
    pub head: [u8; 0x90],
    pub rows: IndexMap<u64, Row>,
}

'''+H+'''[repr(C)]
pub struct Table {
    pub head: [u8; 0x48],
    pub vals: IndexMap<u64, u64>,
}

'''+H+'''[inline(never)]
pub fn require_row(book: &Book, key: u64) -> Result<(), RiskError> {
    if book.rows.contains_key(&key) {
        Ok(())
    } else {
        Err(RiskError::Missing)
    }
}

'''+H+'''[inline(never)]
pub fn value_of(t: &Table, key: u64) -> Option<u64> {
    t.vals.get(&key).copied()
}
'''
fns=[]
for i in range(n):
    if kind=='get_mut':
        s+=H+'[inline(never)]\npub fn other_row_%d(b: &mut Book, k: u64) -> u64 { b.rows.get_mut(&k).map_or(%d, |r| { r.rest[%d] += 1; r.rest[0] }) }\n'%(i,i,i)
        s+=H+'[inline(never)]\npub fn other_val_%d(t: &mut Table, k: u64) -> u64 { t.vals.get_mut(&k).map_or(%d, |r| { *r += %d; *r }) }\n'%(i,i,i+1)
    elif kind=='insert':
        s+=H+'[inline(never)]\npub fn other_row_%d(b: &mut Book, k: u64) -> u64 { b.rows.entry(k).or_insert_with(|| Row{wide:%d,rest:[%d;16]}).rest[1] }\n'%(i,i,i)
        s+=H+'[inline(never)]\npub fn other_val_%d(t: &mut Table, k: u64) -> u64 { *t.vals.entry(k).or_insert(%d) }\n'%(i,i)
    fns.append(i)
for j in range(m):
    s+=H+'[inline(never)]\npub fn raw_row_%d(b: &Book, h: u64, k: u64) -> u64 { b.rows.raw_entry_v1().from_key_hashed_nocheck(h, &k).map_or(%d, |r| r.1.rest[%d]) }\n'%(j,j,j)
    s+=H+'[inline(never)]\npub fn raw_val_%d(t: &Table, h: u64, k: u64) -> u64 { t.vals.raw_entry_v1().from_key_hashed_nocheck(h, &k).map_or(%d, |r| *r.1) }\n'%(j,j)
s+='fn main() {\n'
for j in range(m):
    s+='    black_box(raw_row_%d as fn(&Book, u64, u64) -> u64);\n    black_box(raw_val_%d as fn(&Table, u64, u64) -> u64);\n'%(j,j)

for i in fns:
    s+='    black_box(other_row_%d as fn(&mut Book, u64) -> u64);\n    black_box(other_val_%d as fn(&mut Table, u64) -> u64);\n'%(i,i)
s+='    black_box(require_row as fn(&Book, u64) -> Result<(), RiskError>);\n    black_box(value_of as fn(&Table, u64) -> Option<u64>);\n}\n'
open(sys.argv[4] if len(sys.argv)>4 else 'src/main.rs','w').write(s)
