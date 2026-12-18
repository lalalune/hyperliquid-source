// Appended to the public host-layout probe for the ThinLTO build.
#[no_mangle]
pub static EIP_OFFSET: usize = offset_of!(CfgEnv, enable_amsterdam_eip8037);

fn main() {
    std::hint::black_box(&TABLE);
    std::hint::black_box(&LAYOUT);
    std::hint::black_box(&EIP_OFFSET);
}
