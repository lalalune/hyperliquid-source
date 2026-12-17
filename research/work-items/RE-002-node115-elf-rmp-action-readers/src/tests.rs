//! Reads synthetic MessagePack into types without stand-ins.
use serde::de::DeserializeOwned;
use types::action::*;

fn read<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    rmp_serde::from_slice(bytes).map_err(|e| e.to_string())
}
fn error<T: DeserializeOwned>(bytes: &[u8]) -> String { read::<T>(bytes).err().unwrap() }
fn text(s: &str) -> Vec<u8> {
    let mut out = vec![0xa0 | s.len() as u8];
    out.extend(s.as_bytes());
    out
}
/// {variant: body}
fn variant(name: &str, body: Vec<u8>) -> Vec<u8> { [vec![0x81], text(name), body].concat() }

#[test]
fn variant_as_map_and_list() {
    let name = "SetCoreWriterActionEnabled";
    let map = [vec![0x83], text("v"), vec![1], text("a"), vec![7], text("e"), vec![0xc3]].concat();
    for body in [map, vec![0x93, 1, 7, 0xc3]] {
        match read(&variant(name, body)).unwrap() {
            VoteGlobalAction::SetCoreWriterActionEnabled { v, a, e } => assert_eq!((v, a.0, e), (1, 7, true)),
            _ => panic!("another variant"),
        }
    }
    assert!(error::<VoteGlobalAction>(&variant(name, vec![0x91, 1]))
        .contains("expected struct variant VoteGlobalAction::SetCoreWriterActionEnabled with 3 elements"));
}

#[test]
fn unknown_fields() {
    // {"t": 1, "c": 2, "x": 3}: `SetBole` rejects other fields, `VoteGlobalAction` skips them.
    let body = [vec![0x83], text("t"), vec![1], text("c"), vec![2], text("x"), vec![3]].concat();
    let message = error::<SetBole>(&variant("BackstopLiquidatorTokenParams", body));
    assert!(message.starts_with("unknown field `x`, expected one of `t`"), "{message}");
    let body = [vec![0x83], text("a"), vec![5], text("i"), vec![0xc2], text("x"), vec![3]].concat();
    assert!(matches!(read(&variant("HaltPerpTrading", body)).unwrap(), VoteGlobalAction::HaltPerpTrading { i: false, .. }));
    let body = [vec![0x83], text("n"), vec![1], text("m"), vec![2], text("x"), vec![3]].concat();
    assert!(error::<at_1934080::EvmEscrowLimits>(&body).starts_with("unknown field `x`"));
}

#[test]
fn missing_fields() {
    // An absent `Option` is no error, another absent field is one.
    let body = [vec![0x81], text("t"), vec![1]].concat();
    match read(&variant("BackstopLiquidatorTokenParams", body)).unwrap() {
        SetBole::BackstopLiquidatorTokenParams { t, p, P, c } => assert!(t == 1 && p.is_none() && P.is_none() && c.is_none()),
        _ => panic!("another variant"),
    }
    let body = [vec![0x81], text("n"), vec![1]].concat();
    assert_eq!(error::<at_1934080::EvmEscrowLimits>(&body), "missing field `m`");
    assert!(error::<at_1934080::EvmEscrowLimits>(&[0x92, 1, 0]).contains("nonzero"));
}
