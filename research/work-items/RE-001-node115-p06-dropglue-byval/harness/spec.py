J="serde_json::Error"; drop_(J)
DEFS="""
"""+chr(35)+"""[inline(never)] pub fn opq(p:&[u64]){if std::hint::black_box(p.len())==77{panic!()}}
pub struct O<const N:usize,const W:usize>([u64;N]);
impl<const N:usize,const W:usize> Drop for O<N,W>{"""+chr(35)+"""[inline(always)] fn drop(&mut self){if W>0{opq(&self.0[..1])} if W>1{opq(&self.0[..0]);opq(&self.0[..1])} if W>3{opq(&self.0[..0]);opq(&self.0[..1]);opq(&self.0[..0]);opq(&self.0[..1]);opq(&self.0[..0])}}}
"""

def w5(c):
    add(c,f"(String,{c})",f"Result<(String,{c}),{E}>",f"Result<(String,{c}),{J}>",f"Result<{c},{E}>",f"Result<{c},{J}>",f"Box<{c}>",f"Option<{c}>")
    for a in range(0,5):
        for b in (0,1,2):
            add(f"Result<S<{a},{c},{b}>,{E}>")
            if b<2: add(f"Result<S<{a},{c},{b}>,{J}>")
    for q in (1,2,3,4,5,6,8): add(f"Q<{q},{c}>",f"S<{q},String,0>",f"(String,S<{q},{c},0>)")
for n in (1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,20,22,24,26,28,32,33,38,43):
    for w in (1,8):
        for pin in (0,1):
            v=f"O<{n},{w}>"; k="u64" if pin else "i64"
            if pin: drop_(f"std::collections::btree_map::IntoIter<{k},{v}>"); next_(k,v)
            w5(f"L1<{k},{v}>")
        w5(f"VecDeque<{v}>"); w5(f"Vec<{v}>"); w5(f"BTreeMap<{k},{v}>")
for k,v in [("A20",x) for x in ("()","u32","P<1>","A20","P<2>","P<3>","P<4>","P<5>","P<6>","P<7>","P<10>","P<13>","P<20>")]+[("u64",x) for x in ("()","P<1>","P<2>","A20")]+[("u32","()"),("A20","u8"),("H32","()"),("H32","P<1>"),("H32","P<2>")]:
    next_(k,v); w5(f"L1<{k},{v}>"); w5(f"BTreeMap<{k},{v}>")
for k,v in (("u64","P<22>"),("u64","P<8>"),("H32","P<5>"),("u64","[u32;3]"),("u32","P<2>"),("P<2>","P<5>"),("u64","P<6>"),("P<8>","P<5>"),("P<4>","P<9>"),("u64","P<9>"),("u64","[u128;0]")):
    next_(k,v); w5(f"L1<{k},{v}>")
for n in (5,12,16):
    for w in (1,4,8):
        k='u64'; v=f'O<{n},{w}>'
        drop_(f'std::collections::btree_map::IntoIter<{k},{v}>'); next_(k,v)
        add(f'Result<L1<{k},{v}>,{J}>', f'L1<{k},{v}>')
