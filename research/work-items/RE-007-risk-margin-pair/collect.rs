// SPDX-License-Identifier: MIT
#[inline(never)]
fn collect(
    m: &BTreeMap<u32, MarginTable>,
    out: &mut rmp_serde::Serializer<Vec<u8>>,
) -> Result<(), rmp_serde::encode::Error> {
    serde::Serializer::collect_seq(out, m)
}
