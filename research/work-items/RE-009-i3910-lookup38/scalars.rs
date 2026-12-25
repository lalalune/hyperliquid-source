
type ScalarCases = (
    u8, u16, u32, u64, i8, i16, i32, i64, f32, f64, bool, String,
    Vec<u8>, [u8; 32], Vec<EvmTxLookup>, Option<u64>,
);

#[inline(never)]
pub fn retain_scalar_cases(input: &[u8]) -> Option<ScalarCases> {
    lookup(Some(input)).ok().flatten()
}
