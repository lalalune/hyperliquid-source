J="serde_json::Error"; drop_(J)
for k in ("u64","A20","H32","u32","u8","u16"):
    for v in ("String","Vec<u64>","Vec<P<2>>","Vec<P<3>>","Vec<P<4>>","(String,u64)","(u64,String)","Option<String>","(String,String)"):
        next_(k,v); m=f"L1<{k},{v}>"
        add(m,f"Result<{m},{E}>",f"Result<{m},{J}>",f"(String,{m})",f"Result<S<0,{m},1>,{E}>",f"Result<S<1,{m},0>,{E}>",f"Q<1,{m}>",f"Q<2,{m}>",f"Q<3,{m}>",f"Option<{m}>")
for v in ("u8","u16","u32","A20","H32","u64","()","P<2>","P<3>","P<4>","P<5>","P<6>","bool","String","Vec<u64>","(u64,u32)","[u32;3]"):
    next_("String",v); m=f"L1<String,{v}>"
    add(m,f"Result<{m},{E}>",f"Result<{m},{J}>",f"(String,{m})",f"Result<S<0,{m},1>,{E}>",f"Result<S<1,{m},0>,{E}>",f"Q<1,{m}>",f"Q<2,{m}>",f"Q<3,{m}>",f"Option<{m}>")
