use node115_base::l1_map::OccupiedEntry;
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
macro_rules! roots {
    ($($name:ident: $k:ty => $v:ty,)*) => {
        $(
            #[unsafe(no_mangle)]
            static $name: fn(OccupiedEntry<'static, $k, $v>) -> ($k, $v) =
                OccupiedEntry::remove_entry;
        )*
        fn main() {
            $(std::hint::black_box(&$name);)*
        }
    };
}
// Keep both directions as controls for the displacements inside tree removal.
roots! {
    K8_V21: u64 => [u8;21],
    K21_V8: [u8;21] => u64,
    K8_V20: u64 => [u8;20],
    K20_V8: [u8;20] => u64,
    K84_V8: (u64,u32) => u64,
    K8_V84: u64 => (u64,u32),
    K4A_V8B: [u8;4] => (u64,bool),
    K4B_V8B: [u32;1] => (u64,bool),
    K4_V8B: u32 => (u64,bool),
    K8B_V4: (u64,bool) => u32,
}
