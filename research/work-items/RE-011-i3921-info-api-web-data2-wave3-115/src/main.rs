#![forbid(unsafe_code)]
use std::hint::black_box;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

fn main() {
    use info_api_web_data2_wave3_115::m2::*;
    let mut buf = black_box(Vec::new());
    let mut ser = serde_json::Serializer::new(&mut buf);
    let aa: Option<Addr20> = None;
    let avu: Option<u64> = None;
    let mt = Meta64(Vec::new(), [0; 5]);
    let ac: Vec<TagC> = Vec::new();
    let tw = Twap32(None);
    let sp = SpotState168 {
        pmr: None,
        balances: Vec::new(),
        evm_escrows: Vec::new(),
        rest: [0; 13],
    };
    let sc: Vec<TagD> = Vec::new();
    let pc: std::collections::BTreeSet<u64> = std::collections::BTreeSet::new();
    let _ = black_box(ke_val8(&mut ser, black_box("a"), black_box(&Val8(0.0))));
    let _ = black_box(ke_float(&mut ser, black_box("a"), black_box(&FloatVal(0.0))));
    let _ = black_box(ke_u64(&mut ser, black_box("a"), black_box(&0u64)));
    let _ = black_box(ke_opt_u64(&mut ser, black_box("a"), black_box(&avu)));
    let _ = black_box(ke_bool(&mut ser, black_box("a"), black_box(&false)));
    let _ = black_box(ke_addr20(&mut ser, black_box("a"), black_box(&Addr20([0; 20]))));
    let _ = black_box(ke_opt_addr20(&mut ser, black_box("a"), black_box(&aa)));
    let _ = black_box(ke_str(&mut ser, black_box("a"), black_box(&String::new())));
    let _ = black_box(ke_opt_str(&mut ser, black_box("a"), black_box(&None)));
    let _ = black_box(ke_sidespecs(
        &mut ser,
        black_box("a"),
        black_box(&SideSpecs48([String::new(), String::new()])),
    ));
    let _ = black_box(ke_qtok(&mut ser, black_box("a"), black_box(&QuoteToken24(String::new()))));
    let _ = black_box(ke_chs(&mut ser, black_box("a"), black_box(&ChState112(Vec::new(), [0; 11]))));
    let _ = black_box(ke_spot(&mut ser, black_box("a"), black_box(&sp)));
    let _ = black_box(ke_meta(&mut ser, black_box("a"), black_box(&mt)));
    let _ = black_box(ke_twap(&mut ser, black_box("a"), black_box(&tw)));
    let _ = black_box(ke_vec_a(&mut ser, black_box("a"), black_box(&Vec::new())));
    let _ = black_box(ke_vec_b(&mut ser, black_box("a"), black_box(&Vec::new())));
    let _ = black_box(ke_vec_c(&mut ser, black_box("a"), black_box(&ac)));
    let _ = black_box(ke_vec_d(&mut ser, black_box("a"), black_box(&sc)));
    let _ = black_box(ke_set_e(&mut ser, black_box("a"), black_box(&pc)));
    let _ = black_box(ke_vec_f(&mut ser, black_box("a"), black_box(&Vec::new())));
    let _ = black_box(ksf_agent_addr(&mut ser, black_box(&aa), black_box(&aa), black_box(&aa), black_box(&aa)));
    let _ = black_box(ksf_agent_vu(&mut ser, black_box(&avu), black_box(&avu), black_box(&avu), black_box(&avu)));
    let _ = black_box(ksf_meta(&mut ser, black_box(&mt), black_box(&mt), black_box(&mt), black_box(&mt)));
    let _ = black_box(ksf_asset_ctxs(&mut ser, black_box(&ac), black_box(&ac), black_box(&ac), black_box(&ac)));
    let _ = black_box(ksf_twap(&mut ser, black_box(&tw), black_box(&tw), black_box(&tw), black_box(&tw)));
    let _ = black_box(ksf_spot(&mut ser, black_box(&sp), black_box(&sp), black_box(&sp), black_box(&sp)));
    let _ = black_box(ksf_spot_ctxs(&mut ser, black_box(&sc), black_box(&sc), black_box(&sc), black_box(&sc)));
    let _ = black_box(ksf_perps_cap(&mut ser, black_box(&pc), black_box(&pc), black_box(&pc), black_box(&pc)));
    let fns = black_box(info_api_web_data2_wave3_115::keep_ser_fns());
    black_box(fns);
}
