// Independently authored MIT reconstruction of node #115 category-field encoding.
#[repr(C)]
pub struct Writer {
    pub out: Vec<u8>,
    pub config: [u8; 3],
    pub mode: u8,
}
#[repr(u8)]
#[derive(Clone, Copy)]
pub enum Category { Accelerated, Constitutional, Ecosystem, Electoral }
#[inline(always)]
fn text(out: &mut Vec<u8>, value: &[u8]) {
    out.extend_from_slice(&[0xa0 | value.len() as u8]);
    out.extend_from_slice(value);
}
#[no_mangle]
pub fn category(status: &mut [u64; 3], writer: &mut Writer, value: Category) {
    if writer.mode != 0 { text(&mut writer.out, b"category"); }
    match value {
        Category::Accelerated => text(&mut writer.out, b"accelerated"),
        Category::Constitutional => text(&mut writer.out, b"constitutional"),
        Category::Ecosystem => text(&mut writer.out, b"ecosystem"),
        Category::Electoral => text(&mut writer.out, b"electoral"),
    }
    status[0] = 0x8000000000000004;
}
