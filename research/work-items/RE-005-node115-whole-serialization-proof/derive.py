"""Specialize the project's MIT Body9 model for the observed writer boundary."""
from pathlib import Path
import sys

out = Path(sys.argv[1])
h = Path("research/work-items/RE-005-node115-serialization-forward-frame-encoders/harness")
size = (h / "body9_size.rs").read_text()
vec = (h / "forward_vec.rs").read_text()
lib = (h / "lib_vec.rs").read_text()
# Preserve the opaque helper call, with the address field outside it.
pair = vec[vec.index("    #[repr(C)] pub struct PairTail"):
           vec.index("    #[repr(C)] pub struct Signed")]
body = (size[:size.index("    #[repr(C)] pub struct PairRecInner")]
        + pair.replace("[u64; 8]", "[u64; 7]")
        + size[size.index("    #[repr(C)] pub struct HashNum"):])
body = body.replace("mut Sizer", "mut VecEnc").replace(
    "V6(PairRecInner)", "V6(PairRec, [u8; 20])").replace(
    "V6(x) => { 6u32.encode(e)?; x.encode(e)?;",
    "V6(x, a) => { 6u32.encode(e)?; x.encode(e)?; a.encode(e)?;")
body = "//! RE-005 Body9 VecWriter model\n" + body.split("\n", 1)[1]
body += """
const _: () = {
    assert!(std::mem::size_of::<m_body9::Body9>() == 0x178);
    assert!(std::mem::offset_of!(m_types::PairRec, tail) == 0x48);
    assert!(std::mem::size_of::<m_types::PairRec>() == 0x80);
};
"""
(out / "body.rs").write_text(body)
array = "impl<T: Encode, const N: usize> Encode for [T; N] {"
(out / "lib_vec.rs").write_text(lib.replace(array, array + "\n    #[inline(always)]"))
