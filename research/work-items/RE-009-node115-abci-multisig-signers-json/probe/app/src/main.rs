#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let v = std::hint::black_box(sig::Outer { a: 1, multi_sig: sig::MultiSig { user_to_multi_sig_signers: sig::Map56::Small(Default::default()) }, other: sig::Other { signers_other: sig::Map56::Small(Default::default()) }, b: 2, o0: sig::O0 { signers_o0: sig::Map56::Small(Default::default()), n0: 0 }, o1: sig::O1 { signers_o1: sig::Map56::Small(Default::default()), n1: 1 }, o2: sig::O2 { signers_o2: sig::Map56::Small(Default::default()), n2: 2 }, o3: sig::O3 { signers_o3: sig::Map56::Small(Default::default()), n3: 3 }, o4: sig::O4 { signers_o4: sig::Map56::Small(Default::default()), n4: 4 }, o5: sig::O5 { signers_o5: sig::Map56::Small(Default::default()), n5: 5 } });
    let mut w: Vec<u64> = std::hint::black_box(Vec::new());
    w.reserve(std::hint::black_box(7));
    w.push(3);
    let mut z: Vec<[u32; 3]> = std::hint::black_box(Vec::new());
    z.reserve(std::hint::black_box(9));
    std::hint::black_box((w, z));
    println!("{}", sig::write(&v));
}
