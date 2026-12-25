// MIT. Synthetic inputs for the independently compiled HyperEvm reader. No captured execution.
use alt_evm_decode::HyperEvm;

/// One block with an empty body, all records as sequences.
fn block(number: u64) -> String {
    let zeros = |n: usize| format!("\"0x{}\"", "00".repeat(n));
    let mut header: Vec<String> = [32, 32, 20, 32, 32, 32, 256].map(zeros).into();
    header.push("\"0x0\"".into());
    header.extend([number, 30, 20, 10].map(|n| format!("\"{n:#x}\"")));
    header.extend(["\"0x\"".into(), zeros(32), zeros(8)]);
    format!(r#"{{"Reth115":[[{},[{}]],[[],[],null]]}}"#, zeros(32), header.join(","))
}
fn rows(number: u64) -> Vec<(&'static str, String)> {
    vec![("state2", r#"[{"NoEvmDb":[]},[]]"#.into()), ("latest_block2", block(number)), ("is_initialized", "true".into())]
}
fn decode(rows: &[(&str, String)]) -> Result<HyperEvm, String> {
    let text: Vec<_> = rows.iter().map(|(k, v)| format!("\"{k}\": {v}")).collect();
    serde_json::from_str(&format!("{{{}}}", text.join(", "))).map_err(|e| e.to_string())
}

#[test]
fn defaults_and_order() {
    let mut fields = rows(5);
    fields.push(("unknown", "[1, null]".into()));
    for _ in 0..fields.len() {
        fields.rotate_left(1);
        let evm = decode(&fields).unwrap();
        assert_eq!((evm.latest_block2.header.header.number, evm.is_initialized), (5, true));
        assert!(evm.mrb.is_none() && !evm.dt && !evm.ul && !evm.l1_transfers_enabled);
        assert!(evm.ft.is_empty() && evm.l1_to_evm_erc20_queue.is_empty() && evm.disabled_core_writer_actions.is_empty());
        for c in [&evm.small_block_context, &evm.big_block_context] { assert!(c.mempool.len == 0 && c.latest_block.is_none()); }
    }
    fields.push(("mrb", "9".into()));
    assert_eq!(decode(&fields).unwrap().mrb, Some(9));
}

#[test]
fn rejected() {
    let fields = rows(5);
    for i in 0..3 {
        let mut less = fields.clone();
        let (name, _) = less.remove(i);
        assert!(decode(&less).err().unwrap().starts_with(&format!("missing field `{name}`")));
        let mut more = fields.clone();
        more.push(fields[i].clone());
        assert!(decode(&more).err().unwrap().starts_with(&format!("duplicate field `{name}`")));
    }
    assert!(serde_json::from_str::<HyperEvm>("[]").err().unwrap().to_string().contains("invalid length 0"));
    assert!(serde_json::from_str::<HyperEvm>("3").is_err());
}
