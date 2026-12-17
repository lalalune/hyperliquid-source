fn main() {
    let f: fn() -> _ = std::hint::black_box(arb_probe::contract_addresses as fn() -> _);
    let r = f();
    std::hint::black_box(&r);
}
