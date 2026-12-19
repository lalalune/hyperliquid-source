J="serde_json::Error"; drop_(J)
DEFS="""
"""+chr(35)+"""[inline(never)] pub fn opq(p:&[u64]){if std::hint::black_box(p.len())==77{panic!()}}
pub struct O<const N:usize,const W:usize>([u64;N]);
impl<const N:usize,const W:usize> Drop for O<N,W>{"""+chr(35)+"""[inline(always)] fn drop(&mut self){if W>0{opq(&self.0[..1])} if W>1{opq(&self.0[..0]);opq(&self.0[..1])} if W>3{opq(&self.0[..0]);opq(&self.0[..1]);opq(&self.0[..0]);opq(&self.0[..1]);opq(&self.0[..0])}}}
"""


for n in (9,10):
    for w in (1,4,8):
        for k in ("u64","i64"):
            v=f"O<{n},{w}>"
            drop_(f"std::collections::btree_map::IntoIter<{k},{v}>"); next_(k,v)
            add(f"Result<L1<{k},{v}>,{E}>")
