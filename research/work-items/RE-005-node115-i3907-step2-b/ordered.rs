// Included in the MIT VecWriter model in place of its two-width u64 stub.
#[inline(never)]
pub fn varint_u64_ordered<W: Writer>(w: &mut W, order: Endian, v: u64) -> Res {
    macro_rules! multi {
        ($tag:literal, $n:expr) => {{
            w.write(&[$tag])?;
            match order {
                Endian::Little => w.write(&$n.to_le_bytes()),
                Endian::Big => w.write(&$n.to_be_bytes()),
            }
        }};
    }
    match v {
        0..=250 => w.write(&[v as u8]),
        251..=0xffff => multi!(251, (v as u16)),
        0x10000..=0xffff_ffff => multi!(252, (v as u32)),
        _ => multi!(253, v),
    }
}
