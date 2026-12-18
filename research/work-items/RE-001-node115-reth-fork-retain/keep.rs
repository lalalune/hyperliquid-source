#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub trait Named {
    fn a(&self);
    fn b(&self);
    fn c(&self);
    fn name(&self) -> &'static str;
}
macro_rules! names {
    ($($id:ident),*) => {
        pub enum Fork { $($id),* }
        impl Fork {
            fn name(&self) -> &'static str {
                match self { $(Self::$id => stringify!($id)),* }
            }
        }
    };
}
names!(
    Frontier,
    Homestead,
    Dao,
    Tangerine,
    SpuriousDragon,
    Byzantium,
    Constantinople,
    Petersburg,
    Istanbul,
    MuirGlacier,
    Berlin,
    London,
    ArrowGlacier,
    GrayGlacier,
    Paris,
    Shanghai,
    Cancun,
    Prague,
    Osaka,
    Bpo1,
    Bpo2,
    Bpo3,
    Bpo4,
    Bpo5,
    Amsterdam
);
pub enum Condition {
    Block(u64),
    Merge(Option<u64>, u64, [u64; 4]),
    Time(u64),
    Never,
}
type Row = (Box<dyn Named>, Condition);
#[no_mangle]
pub fn retain_other(v: &mut Vec<Row>, fork: &Fork) {
    v.retain(|(f, _)| f.name() != fork.name())
}
