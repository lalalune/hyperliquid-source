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


for n in (7, 11, 18):
    k, v = "u64", f"O<{n},2>"
    w5(f"L1<{k},{v}>")
