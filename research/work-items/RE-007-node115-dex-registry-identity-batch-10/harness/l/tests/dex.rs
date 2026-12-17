//! What the matched HIP-3 readers accept, on hand-written MessagePack.
use alt_state_decode::dex::*;

fn read<T: serde::de::DeserializeOwned>(b: &[u8]) -> Result<T, String> { rmp_serde::from_slice(b).map_err(|e| e.to_string()) }
fn key(out: &mut Vec<u8>, s: &str) { out.push(0xa0 | s.len() as u8); out.extend_from_slice(s.as_bytes()); }
fn user(n: u8) -> Vec<u8> {
    let mut out = vec![0xd9, 42];
    out.extend_from_slice(format!("0x{}", format!("{n:02x}").repeat(20)).as_bytes());
    out
}

#[test]
fn star_state_fields_default_to_empty() {
    assert!(read::<Hip3StarState>(&[0x80]).is_ok());
    let mut b = vec![0x81]; key(&mut b, "as"); b.extend([0x91, 0x92]); b.extend(user(1)); b.push(0xc0);
    assert!(read::<Hip3StarState>(&b).is_ok());
}

#[test]
fn star_state_rejects_a_repeated_user_and_a_repeated_field() {
    let mut b = vec![0x81]; key(&mut b, "as"); b.push(0x92);
    for _ in 0..2 { b.push(0x92); b.extend(user(1)); b.push(0xc0); }
    assert!(read::<Hip3StarState>(&b).err().unwrap().contains("duplicate key"));
    let mut b = vec![0x82]; for _ in 0..2 { key(&mut b, "mes"); b.push(0x90); }
    assert!(read::<Hip3StarState>(&b).err().unwrap().contains("duplicate field `mes`"));
}

#[test]
fn approved_user_flags_default_to_false() {
    let mut b = vec![0x81]; key(&mut b, "b"); b.push(0xc3);
    let s: Hip3ApprovedUserState = read(&b).unwrap();
    assert!(!s.r && s.b);
}

#[test]
fn fee_state_needs_its_fee_but_not_its_time() {
    let mut fee = vec![0x82]; key(&mut fee, "fs"); fee.push(0xcb); fee.extend(0.5f64.to_be_bytes()); key(&mut fee, "gm"); key(&mut fee, "blocked");
    let mut b = vec![0x81]; key(&mut b, "df"); b.extend(&fee);
    let s: Hip3DeployerFeeState = read(&b).unwrap();
    assert!(s.df.fs == 0.5 && matches!(s.df.gm, GrowthMode::Blocked) && s.lct.is_none());
    assert!(read::<Hip3DeployerFeeState>(&[0x80]).err().unwrap().contains("missing field `df`"));
}

#[test]
fn limits_reject_a_zero_price_range() {
    let row = |px: u8| [0x96, 1, 2, 3, 4, px, 6];
    assert_eq!(read::<Hip3Limits>(&row(5)).unwrap().daily_px_range.get(), 5);
    assert!(read::<Hip3Limits>(&row(0)).is_err());
}

#[test]
fn json_state_without_a_deploy_time_reads_as_1970() {
    let at = |s: &str| format!(r#"{{"last_settlement_time":"2026-01-02T03:04:05"{s}}}"#);
    let unset: Hip3State = serde_json::from_str(&at("")).unwrap();
    assert!(unset.deploy_time == alt_state_decode::Time::default() && unset.n_reserve_deployments_used == 0 && !unset.m);
    assert!(serde_json::from_str::<Hip3State>(r#"{"n_reserve_deployments_used":1}"#).err().unwrap().to_string().contains("missing field `last_settlement_time`"));
}

#[test]
fn backstop_deposits_are_pairs_without_repeated_users() {
    let row = |n: u8| format!(r#"["0x{}",{n}]"#, format!("{n:02x}").repeat(20));
    let doc = |a: u8, b: u8| format!(r#"{{"user_to_deposit":[{},{}]}}"#, row(a), row(b));
    let s: Hip3BackstopLiquidatorState = serde_json::from_str(&doc(2, 1)).unwrap();
    assert_eq!(s.user_to_deposit.0.values().copied().collect::<Vec<_>>(), [2, 1]);      // order of the list, not of the keys
    assert!(serde_json::from_str::<Hip3BackstopLiquidatorState>(&doc(1, 1)).err().unwrap().to_string().contains("duplicate key"));
}
