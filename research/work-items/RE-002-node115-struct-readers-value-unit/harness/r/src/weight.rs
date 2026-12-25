//! Filler functions: rustc joins the smallest codegen units until the unit count is reached, so a module with much code keeps a unit of its own.
//! LLVM removes all but the last store at once, so they cost little time.
macro_rules! ten { ($($t:tt)*) => { $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* } }
macro_rules! weight { () => {
    #[inline(never)] fn weigh<const N: usize>(p: &mut u64) { ten! { ten! { ten! { ten! { *p = 1; } } } } *p = N as u64; }
    #[inline(never)] pub fn weight(p: &mut u64) { weigh::<0>(p); weigh::<1>(p); weigh::<2>(p); weigh::<3>(p); weigh::<4>(p); weigh::<5>(p); weigh::<6>(p); weigh::<7>(p); weigh::<8>(p); weigh::<9>(p);
        weigh::<10>(p); weigh::<11>(p); weigh::<12>(p); weigh::<13>(p); weigh::<14>(p); weigh::<15>(p); weigh::<16>(p); weigh::<17>(p); weigh::<18>(p); weigh::<19>(p); weigh::<20>(p); weigh::<21>(p); weigh::<22>(p); weigh::<23>(p); weigh::<24>(p); }
} }
