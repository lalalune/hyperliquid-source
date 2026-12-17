use types::*;

#[inline(never)]
fn forms<T: Both + Ord + std::hash::Hash>() {
    both::<Fields<T>>();
    both::<Keyed<T>>();
    both::<Wrap<T>>();
    both::<Duo<T>>();
    both::<Variants<T>>();
    both::<Tagged<T>>();
    both::<Adjacent<T>>();
    both::<Untagged<T>>();
    both::<Strict<T>>();
    both::<Flat<T>>();
}

fn main() {
    macro_rules! cases { ($($t:ty),* $(,)?) => { $(forms::<$t>();)* }; }
    cases!(
        bool, u8, u16, u32, u64, i64, String, Vec<u64>, Vec<String>, Option<u64>, Option<String>,
        (u64, u64), (String, u64), (u64, String), [u8; 20], [u8; 32],
        Octets<1>, Octets<2>, Octets<3>, Octets<16>, Octets<20>, Octets<21>, Octets<32>, Octets<40>,
        Halves<1>, Halves<2>, Halves<3>, Halves<5>, Halves<6>, Halves<7>,
        Words<1>, Words<2>, Words<3>, Words<4>, Words<5>, Words<6>, Words<7>, Words<8>, Words<9>,
        Words<10>, Words<12>, Words<16>, Words<20>, Words<24>, Words<32>,
        Owned<0>, Owned<1>, Owned<2>, Owned<3>, Owned<4>, Owned<5>, Owned<6>, Owned<8>, Owned<10>,
        Owned<12>, Owned<16>, Owned<24>,
    );
}
