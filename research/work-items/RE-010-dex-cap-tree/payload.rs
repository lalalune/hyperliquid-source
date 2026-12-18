// DEX cap error diagnostic. These payloads model layout and distinct
// formatter identities only. No assertion about their rendered text.
pub type Order = S;
#[repr(align(16))]
pub struct Eth(u64, Inner);
pub struct Timestamp([u32; 3]);

macro_rules! opaque {
    ($t:ty) => {
        impl Display for $t {
            #[inline(never)]
            fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str(stringify!($t))
            }
        }
    };
}
opaque!(S);
opaque!(Eth);
opaque!(Timestamp);

const _: () = assert!(std::mem::size_of::<L1Error>() == 112);
const _: () = assert!(std::mem::align_of::<L1Error>() == 16);
