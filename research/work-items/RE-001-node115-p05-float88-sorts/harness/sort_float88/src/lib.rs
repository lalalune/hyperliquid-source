//! Rows of 88 bytes ordered by the float bit key at 0x28.
#[derive(Clone, Copy)]
pub struct OrderedFloat(pub f64);
impl OrderedFloat {
    fn key(self) -> u64 {
        let bits = self.0.to_bits();
        if bits & (1 << 63) == 0 { bits | (1 << 63) } else { !bits }
    }
}
impl PartialEq for OrderedFloat { fn eq(&self, o: &Self) -> bool { self.key() == o.key() } }
impl Eq for OrderedFloat {}
impl PartialOrd for OrderedFloat { fn partial_cmp(&self, o: &Self) -> Option<std::cmp::Ordering> { Some(self.cmp(o)) } }
impl Ord for OrderedFloat { fn cmp(&self, o: &Self) -> std::cmp::Ordering { self.key().cmp(&o.key()) } }
/// The head has the layout of the enum dropped by 0x2ee8820; the float at 0x28 is the only field the order reads.
#[repr(C)]
pub struct Row {
    pub head: Result<std::collections::VecDeque<[u64; 4]>, std::collections::BTreeMap<u64, [u64; 3]>>,
    pub word: u64,
    pub value: OrderedFloat,
    pub rest: [u64; 5],
}
/// Descending by the float key.
#[inline(never)]
pub fn rows(v: &mut Vec<Row>) { v.sort_by_key(|r| std::cmp::Reverse(r.value)) }
/// Build device: a second user of the row-slice drop keeps it out of line.
#[inline(never)]
pub fn discard(v: Vec<Row>) { drop(v) }
/// Unrelated instances that only change how rustc splits the crate into codegen units.
#[cfg(companion = "few")]
#[inline(never)]
pub fn companion(a: &mut Vec<(u64, u32)>, b: &mut Vec<[u64; 12]>) { a.sort(); b.sort() }
#[cfg(companion = "many")]
#[inline(never)]
pub fn companion() {
    fn one<const N: usize>() { let mut v: Vec<[u64; N]> = std::hint::black_box(Vec::new()); v.sort(); std::hint::black_box(v); }
    one::<1>(); one::<2>(); one::<3>(); one::<4>(); one::<5>(); one::<6>(); one::<7>(); one::<8>(); one::<9>(); one::<10>();
    one::<11>(); one::<12>(); one::<13>(); one::<14>(); one::<15>(); one::<16>(); one::<17>(); one::<18>(); one::<19>(); one::<20>();
}

