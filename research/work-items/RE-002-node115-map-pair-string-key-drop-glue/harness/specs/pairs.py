DEFS="pub struct K20([u8;20]);\n"
A="L1<P<4>,P<9>>"; B="L1<K20,P<9>>"; B2="L1<A20,P<9>>"; C="L1<A20,P<1>>"; Dm="L1<u64,P<6>>"
next_("P<4>","P<9>"); next_("A20","P<1>"); next_("u64","P<6>"); next_("A20","P<9>")
for t in (f"({A},{B})",f"({B2},{B2})",f"Q<16,({C},{Dm})>",f"({C},{Dm})",f"(u8,{A},{B})"):
    add(t,f"Result<{t},{E}>",f"Option<{t}>")
