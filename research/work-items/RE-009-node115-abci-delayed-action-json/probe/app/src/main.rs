#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let v = std::hint::black_box(sig::DelayedAction {
        expires_after: Some(9),
        action: sig::Action([1; 30]),
        id: sig::HeightTxIndex { height: 1, tx_index: 2 },
        user: sig::H160([7; 20]),
        is_frontend: true,
        broadcaster: sig::Broadcaster::Broadcaster([3; 20]),
    });
    let mut w: Vec<u64> = std::hint::black_box(Vec::new());
    w.reserve(std::hint::black_box(7));
    w.push(3);
    let mut z: Vec<[u32; 3]> = std::hint::black_box(Vec::new());
    z.reserve(std::hint::black_box(9));
    std::hint::black_box((w, z));
    println!("{}", sig::write(&v));
    let mut m = std::collections::BTreeMap::new(); m.insert("a".to_string(), 1u64);
    println!("{}", sig::extra::write_map(&std::hint::black_box(m)));
    let mut m2 = std::collections::BTreeMap::new(); m2.insert("b".to_string(), sig::extra::Disp(2));
    println!("{}", sig::extra::write_map2(&std::hint::black_box(m2)));
    println!("{}", sig::extra::write_disp(&std::hint::black_box(vec![sig::extra::Disp(3)])));
    println!("{}", sig::write_all(std::slice::from_ref(&v)));
    println!("{}", sig::other::write_other(&std::hint::black_box(sig::other::Other { hash: sig::H256([5; 32]), owners: vec![sig::H160([6; 20])], is_frontend: false, flag_a: true, flag_b: false, expires_after: None, broadcaster: sig::Broadcaster::Evm([4; 32]) })));
}
