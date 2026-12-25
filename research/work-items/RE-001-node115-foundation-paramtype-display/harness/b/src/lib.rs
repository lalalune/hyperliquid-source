//! node 115 0x16a1660: <&ethabi::ParamType as Display>::fmt, instantiated by a format of a borrowed parameter type.
//! The caller 0x16a0ff0 formats "{} {}" with a &&ParamType (this function) and the parameter name.
use ethabi::Param;

#[inline(never)]
pub fn decl(params: &[Param]) -> Vec<String> {
    params.iter().map(|p| {
        let kind = &p.kind;
        format!("{} {}", kind, p.name)
    }).collect()
}
