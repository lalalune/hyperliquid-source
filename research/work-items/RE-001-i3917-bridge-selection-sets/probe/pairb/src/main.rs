// Program that links the pairl collects (MIT). Nothing here is run.
use std::hint::black_box;
fn main() {
    support::touch();
    black_box(pairl::pr_a(pairl::mk()));
    pairl::srt(black_box(&mut Vec::new()));
    black_box(pairl::big_a(pairl::mk2()));
    black_box(pairl::addr_map(black_box(&Default::default())));
    black_box(pairl::deficit_set(black_box(pairl::Rows::Large(Default::default()))));
    black_box(pairl::token_set(black_box(&pairl::SpotMeta { spot_infos: Vec::new(), token_infos: Vec::new() }), black_box(&2), 0, black_box(3)));
}
