//! Not part of the claim. With `index`, it moves `RawVec<u8>`'s drop out of the
//! constructor's codegen unit, as other code of the real crate must do.
pub fn join(parts: &[String]) -> String {
    let mut out = String::new();
    for part in parts {
        out.push_str(part);
        out.push(',');
    }
    out
}
