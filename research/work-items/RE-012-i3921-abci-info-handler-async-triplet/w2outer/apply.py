#!/usr/bin/env python3
# Apply the RE-012 issue 3921 outer-poll experiment to a copy of the RE-015 wave-2 harness.
# Usage: apply.py HARNESS_COPY_DIR OUTER_VARIANT.rs
# Edits (deterministic string insertions into the copied harness only):
#  1. mylib: output enum RO with 419 variants (V0 data variant, V1..V417 unit, VS(String)),
#     a no-op-Drop context type CtxD, the AsPP trait, the by-value conversion into_pp and the by-value check ob_check.
#  2. mylib: macro def_wa_str_pp_i, a copy of def_wa_str_pp whose outer fn is inlinable (no inline(never)),
#     whose ctx type is a parameter and whose bindings and params are ordered (arg, this, ctx).
#  3. mylib: the outer variant file is inserted after the wa_str_r112t419 instantiation.
#  4. mybin: main() calls AbciStateInfoHandler::ob_str (and ob_s32 when the variant defines it) once.
#  5. mylib (additive, unused unless a variant names them): enum R128RO (u128-tagged A([u64; 14]) / B(RO), the
#     128-byte result of the 0x2968470 outer) and macro def_wa_str_sc_k, a copy of def_wa_str_sc whose outer fn is
#     inlinable and whose params and bindings are ordered (arg, this, ctx).
#  6. mylib (additive, unused unless a variant names them): CtxM (a 16-byte array context with a no-op Drop, so it has
#     aggregate/memory ABI and is copied as one 16-byte block), CtxA2 (Copy array context), into_a2 (CtxM -> CtxA2) and
#     a2_pp (CtxA2 -> ReqCtxPP), plus macros def_wa_str_pp_m / def_wa_str_sc_m: copies of def_wa_str_pp_i / def_wa_str_sc_k
#     whose outer (wa) fn takes the aggregate ctx and converts it to the scalar-pair ReqCtxPP only when calling the inner fn.
import sys
from pathlib import Path

H = chr(35)
Q = chr(39)
root = Path(sys.argv[1])
variant = Path(sys.argv[2]).read_text()
lib_p = root / "mylib" / "src" / "lib.rs"
main_p = root / "mybin" / "src" / "main.rs"
s = lib_p.read_text()

variants = ",\n".join("    V%d" % i for i in range(1, 418))
extra = (
    H + "[allow(clippy::large_enum_variant)]\n"
    "pub enum RO {\n    V0 { a: u32, a2: u16, b: u64, c: u64, d: u64, e: [u128; 5] },\n" + variants + ",\n    VS(String)\n}\n"
    "impl Default for RO { fn default() -> Self { RO::V1 } }\n"
    "pub trait AsPP { fn pp(&self) -> ReqCtxPP; }\n"
    "impl AsPP for ReqCtxPP { " + H + "[inline(always)] fn pp(&self) -> ReqCtxPP { *self } }\n"
    "pub struct CtxD(pub &" + Q + "static u8, pub &" + Q + "static u8);\n"
    "impl Default for CtxD { fn default() -> Self { Self(&DUMMY_CTX, &DUMMY_CTX) } }\n"
    "impl Drop for CtxD { " + H + "[inline(always)] fn drop(&mut self) {} }\n"
    "impl AsPP for CtxD { " + H + "[inline(always)] fn pp(&self) -> ReqCtxPP { ReqCtxPP(self.0, self.1) } }\n"
    "pub fn into_pp(c: CtxD) -> ReqCtxPP { ReqCtxPP(c.0, c.1) }\n"
    "fn ob_check(v: String) -> Result<String, RO> { if v.len() > 100 { return Err(RO::V344); } Ok(v) }\n"
    + H + "[repr(u128)]\npub enum R128RO {\n    A([u64; 14]),\n    B(RO),\n}\n"
    "impl Default for R128RO { fn default() -> Self { Self::A([0; 14]) } }\n"
    "impl Drop for R128RO { " + H + "[inline(always)] fn drop(&mut self) {} }\n"
)
anchor = "macro_rules! def_enum_419"
assert s.count(anchor) == 1
s = s.replace(anchor, extra + anchor)

i = s.index("macro_rules! def_wa_str_pp {")
j = s.index("macro_rules! def_wa_ord")
m = s[i:j].replace("macro_rules! def_wa_str_pp {", "macro_rules! def_wa_str_pp_i {")
m = m.replace("        " + H + "[inline(never)]\n        pub fn $name", "        pub fn $name")
m = m.replace("($name:ident, $inner:ident, $A:ty, $R:ty, $T:literal)", "($name:ident, $inner:ident, $A:ty, $R:ty, $T:literal, $C:ty)", 1)
old_params = "            arg: $A,\n            ctx: ReqCtxPP,\n            this: &" + Q + "a AbciStateInfoHandler,\n"
assert m.count(old_params) == 2
m = m.replace(old_params, "            arg: $A,\n            this: &" + Q + "a AbciStateInfoHandler,\n            ctx: $C,\n")
old_lets = "let arg = arg;\n                let ctx = ctx;\n                let __self = this;"
assert m.count(old_lets) == 2
m = m.replace(old_lets, "let arg = arg;\n                let __self = this;\n                let ctx = ctx;")
assert m.count("LocalMeta::Ctx3(ctx)") == 1
m = m.replace("LocalMeta::Ctx3(ctx)", "LocalMeta::Ctx3(AsPP::pp(&ctx))")
assert m.count("Self::$inner(arg, ctx, __self)") == 1
m = m.replace("Self::$inner(arg, ctx, __self)", "Self::$inner(arg, __self, ctx)")
s = s[:j] + m + s[j:]

i = s.index("macro_rules! def_wa_str_sc {")
j = s.index("macro_rules! def_wa_str_pp {")
m = s[i:j].replace("macro_rules! def_wa_str_sc {", "macro_rules! def_wa_str_sc_k {")
assert m.count("        " + H + "[inline(never)]\n        pub fn $name") == 1
m = m.replace("        " + H + "[inline(never)]\n        pub fn $name", "        pub fn $name")
old_params = "            arg: $A,\n            ctx: ReqCtxPP,\n            this: &" + Q + "a AbciStateInfoHandler,\n"
assert m.count(old_params) == 2
m = m.replace(old_params, "            arg: $A,\n            this: &" + Q + "a AbciStateInfoHandler,\n            ctx: ReqCtxPP,\n")
old_lets = "let arg = arg;\n                let ctx = ctx;\n                let __self = this;"
assert m.count(old_lets) == 1
m = m.replace(old_lets, "let arg = arg;\n                let __self = this;\n                let ctx = ctx;")
assert m.count("Self::$inner(arg, ctx, this)") == 1
m = m.replace("Self::$inner(arg, ctx, this)", "Self::$inner(arg, this, ctx)")
s = s[:j] + m + s[j:]

extra6 = (
    "pub struct CtxM(pub [&" + Q + "static u8; 2]);\n"
    "impl Default for CtxM { fn default() -> Self { Self([&DUMMY_CTX, &DUMMY_CTX]) } }\n"
    "impl Drop for CtxM { " + H + "[inline(always)] fn drop(&mut self) {} }\n"
    + H + "[derive(Clone, Copy)]\npub struct CtxA2(pub [&" + Q + "static u8; 2]);\n"
    "pub fn into_a2(c: CtxM) -> CtxA2 { CtxA2(c.0) }\n"
    "pub fn a2_pp(c: CtxA2) -> ReqCtxPP { ReqCtxPP(c.0[0], c.0[1]) }\n"
)
anchor6 = "macro_rules! def_enum_419"
assert s.count(anchor6) == 1
s = s.replace(anchor6, extra6 + anchor6)
for src, dst, old_sig, new_sig, old_ctx, new_ctx, old_call, new_call in (
    ("def_wa_str_pp_i", "def_wa_str_pp_m", "$C:ty) =>", "$C:ty, $CO:ty, $conv:path) =>", "ctx: $C,", "ctx: $CO,",
     "Self::$inner(arg, __self, ctx).await", "Self::$inner(arg, __self, $conv(ctx)).await"),
    ("def_wa_str_sc_k", "def_wa_str_sc_m", None, None, "ctx: ReqCtxPP,", "ctx: CtxA2,",
     "Self::$inner(arg, this, ctx)", "Self::$inner(arg, this, a2_pp(ctx))"),
):
    i = s.index("macro_rules! " + src + " {")
    j = s.index("\n}\n", i) + 3
    m = s[i:j].replace("macro_rules! " + src + " {", "macro_rules! " + dst + " {")
    if old_sig:
        assert m.count(old_sig) == 1
        m = m.replace(old_sig, new_sig)
    k = m.index("pub fn $name")
    t = m[k:]
    assert t.count(old_ctx) == 1 and t.count(old_call) == 1
    t = t.replace(old_ctx, new_ctx).replace(old_call, new_call)
    s = s[:j] + m[:k] + t + s[j:]

inst = "    def_wa_str_pp!(wa_str_r112t419, qa_str_r112t419, String, R112T419, 50);\n"
assert s.count(inst) == 1
s = s.replace(inst, inst + variant)
lib_p.write_text(s)

t = main_p.read_text()
hook = "    if std::hint::black_box(false) {"
assert t.count(hook) == 1
calls = "    let _ = std::hint::black_box(AbciStateInfoHandler::ob_str(String::new(), &h, Default::default()));\n"
if "pub fn ob_s32" in variant:
    calls += "    let _ = std::hint::black_box(AbciStateInfoHandler::ob_s32(String::new(), 7, &h, Default::default()));\n"
t = t.replace(hook, calls + hook)
main_p.write_text(t)
