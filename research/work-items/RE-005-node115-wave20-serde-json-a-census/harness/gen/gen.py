#!/usr/bin/env python3
"""Generate harness lib.rs (independently authored instantiation driver)."""
import sys
out = sys.argv[1]
HEAD = open(sys.argv[2]).read()  # handwritten prelude (opaque types, helpers)
types = []
def add(name, ty):
    types.append((name, ty))
std = [
 ('u64','u64'),('u32','u32'),('u16','u16'),('u8','u8'),('i64','i64'),('i32','i32'),('usize','usize'),
 ('bool','bool'),('f64','f64'),('f32','f32'),('u128','u128'),('i128','i128'),('string','String'),
 ('opt_u64','Option<u64>'),('opt_u32','Option<u32>'),('opt_bool','Option<bool>'),('opt_f64','Option<f64>'),
 ('opt_string','Option<String>'),('vec_u64','Vec<u64>'),('vec_u8','Vec<u8>'),('vec_string','Vec<String>'),
 ('vec_u32','Vec<u32>'),('vec_f64','Vec<f64>'),('vec_bool','Vec<bool>'),('vec_tu64','Vec<(u64, u64)>'),
 ('tu64','(u64, u64)'),('arr_u8_32','[u8; 32]'),('arr_u8_20','[u8; 20]'),('btree_s_u64','BTreeMap<String, u64>'),
 ('btree_u64_u64','BTreeMap<u64, u64>'),('hmap_s_s','HashMap<String, String>'),('hset_u64','HashSet<u64>'),
 ('bset_u64','BTreeSet<u64>'),('value','serde_json::Value'),('char','char'),('unit','()'),('disp','DispU64'),
 ('opaque','OpaqueA'),('opt_opaque','Option<OpaqueA>'),('vec_opaque','Vec<OpaqueA>'),('box_opaque','Box<OpaqueA>'),
]
for n,t in std: add(n,t)
elems = [(f'o8_{n}', f'O8<{n}>') for n in (1,2,3,4,5,6,7,8,9,10,11,12,14,16,20,24,32)]
elems += [(f'o4_{n}', f'O4<{n}>') for n in (1,3,5,7)]
elems += [(f'o1_{n}', f'O1<{n}>') for n in (1,2,3)]
elems += [(f'o16_{n}', f'O16<{n}>') for n in (1,2,3,4)]
conts = [('vec','Vec<{}>'),('vdq','VecDeque<{}>'),('opt','Option<{}>'),('box','Box<{}>'),
         ('bms','BTreeMap<String, {}>'),('hms','HashMap<String, {}>'),('bmu','BTreeMap<u64, {}>'),('arr2','[{}; 2]')]
for en,et in elems:
    for cn,ct in conts:
        add(f'{cn}_{en}', ct.format(et))
with open(out,'w') as f:
    f.write(HEAD)
    f.write('\npub mod zoo;\n')
    for n,t in types:
        f.write(f'sj_suite!(t_{n}, {t});\n')
    f.write('\npub fn exercise_all(b: &[u8], s: &str) -> usize {\n    let mut n = reserve_mix(b.len());\n')
    for n,t in types:
        f.write(f'    n += t_{n}::run(b, s);\n')
    f.write('    n += zoo::run_all(b, s);\n    black_box(n)\n}\n')
print(len(types),'suites')
