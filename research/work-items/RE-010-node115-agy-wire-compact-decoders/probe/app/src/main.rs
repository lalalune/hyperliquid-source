#![forbid(unsafe_code)]
fn main() {
    support::touch();
    let v: Vec<u8> = std::hint::black_box(vec![1, 2, 3, 4, 5]);
    let r1 = dec_order::decode_order(&v);
    std::hint::black_box(&r1);
    std::hint::black_box(dec_order::drop_err as fn(_));
    let r2 = dec_msig::decode_multi_sig(&v);
    std::hint::black_box(&r2);
    std::hint::black_box(dec_msig::drop_action as fn(_));
    dec_msig::keep_alive(&v, std::hint::black_box(true));
}
