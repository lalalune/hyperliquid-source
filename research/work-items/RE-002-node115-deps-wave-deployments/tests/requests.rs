//! Behavior read from the target: grouping limit, byte strings and request variants.
use deps_requests::{info::NodeInfoRequest, Action};

fn read(text: &str) -> Result<Action, String> {
    serde_json::from_str(text).map_err(|e| e.to_string())
}

#[test]
fn priority_rate_limit() {
    let order = |p: u32| read(&format!(r#"{{"type":"order","orders":[],"grouping":{{"p":{p}}}}}"#));
    assert!(order(100_000_000).is_ok());
    assert_eq!(order(100_000_001).err().unwrap(), "182 3");
}

#[test]
fn raw_transaction_bytes() {
    let tx = |data: &str| match read(&format!(r#"{{"type":"evmRawTx","data":{data}}}"#)) {
        #[cfg(not(feature = "shared"))]
        Ok(Action::EvmRawTx(a)) => Ok(a.data.0 .0.to_vec()),
        #[cfg(feature = "shared")]
        Ok(Action::EvmRawTx(a)) => Ok(a.data.0 .0 .0.to_vec()),
        Ok(_) => panic!("variant"),
        Err(e) => Err(e),
    };
    assert_eq!(tx(r#""0x01ff""#).unwrap(), [1, 255]);
    assert_eq!(tx("[1,255]").unwrap(), [1, 255]);
    assert!(tx(r#""0x1""#).unwrap_err().contains("a valid hex string"));
}

#[test]
fn request_fields_are_required() {
    let user = "0x0000000000000000000000000000000000000001";
    let read = |t: String| serde_json::from_str::<NodeInfoRequest>(&t).map_err(|e| e.to_string());
    assert!(read(format!(r#"{{"type":"userFees","user":"{user}"}}"#)).is_ok());
    assert_eq!(read(r#"{"type":"userFees"}"#.into()).err().unwrap(), "missing field `user`");
}

#[test]
fn trailing_options_may_be_absent_and_templates_nest_three_newtypes() {
    use deps_requests::{json, outcome::UnvalidatedNamedOutcomeTemplateInstance as Named};
    let action = |kind: &str, body: &str| json(&format!(r#"{{"type":"{kind}",{body}}}"#));
    let book = r#""registerHyperliquidity":{"spot":1,"startPx":"2","orderSz":"3","nOrders":4}"#;
    assert!(action("spotDeploy", book));
    assert!(action("spotDeploy", r#""registerHyperliquidity":[1,"2","3",4]"#));
    assert!(!action("spotDeploy", r#""registerHyperliquidity":[1,"2","3"]"#));
    assert!(action("spotDeploy", r#""registerToken2":[["A",1,2],7]"#));
    assert!(!action("spotDeploy", r#""registerToken2":[["A",1,2]]"#));
    assert!(action("VoteGlobalAction", r#""jj":3"#) && !action("VoteGlobalAction", r#""jj":0"#));
    assert!(action("VoteGlobalAction", r#""PP":{"G":{"E":{"n":1,"p":{"m":5}}}}"#));
    let row: Named = serde_json::from_str(r#"{"id":"t","keywordToValue":{"k":"v"}}"#).unwrap();
    assert_eq!(row.id.0 .0, "t");
}

#[test]
fn defaults_read_from_the_target_and_token_pairs() {
    use deps_requests::json;
    let action = |kind: &str, body: &str| json(&format!(r#"{{"type":"{kind}",{body}}}"#));
    assert!(action("spotDeploy", r#""registerSpot":{"tokens":[1,2]}"#));
    assert!(!action("spotDeploy", r#""registerSpot":{"tokens":[1,2,3]}"#));
    assert!(action("spotDeploy", r#""userGenesis":{"token":1,"userAndWei":[],"existingTokenAndWei":[[2,"3"]]}"#));
    assert!(!action("spotDeploy", r#""userGenesis":{"token":1,"userAndWei":[]}"#));
    assert!(action("perpDeploy", r#""setPerpAnnotation":{"coin":"x:A","category":"c","description":"d"}"#));
    assert!(!action("perpDeploy", r#""setPerpAnnotation":{"coin":"x:A","category":"c"}"#));
    let signer = "0x0000000000000000000000000000000000000001";
    let profile = format!(r#"{{"node_ip":{{"Ip":"1.2.3.4"}},"name":"n","description":"d","delegations_disabled":false,"commission_bps":1,"signer":"{signer}"}}"#);
    assert!(action("CValidatorAction", &format!(r#""register":{{"profile":{profile},"initial_wei":5}}"#)));
    let change = r#""changeProfile":{"node_ip":null,"name":null,"description":null,"disable_delegations":null,"commission_bps":null,"signer":null}"#;
    assert!(action("CValidatorAction", change));
}

#[test]
fn oracle_config_spot_map_defaults() {
    use deps_requests::json;
    let vote = |body: &str| json(&format!(r#"{{"type":"VoteGlobalAction",{body}}}"#));
    assert!(vote(r#""TT":{"d":{},"o":{}}"#));
    assert!(vote(r#""TT":[{},{}]"#));
    assert!(vote(r#""TT":{"d":{"n":1},"o":{},"s":{}}"#));
    assert!(!vote(r#""TT":{"d":{}}"#));
}

#[test]
fn validator_profiles_are_text_converted_in_another_crate() {
    use deps_requests::types::ValidatorProfile;
    use std::collections::BTreeSet;
    let v = "0x0000000000000000000000000000000000000001";
    let set: BTreeSet<ValidatorProfile> = serde_json::from_str(&format!(r#"["5-{v}-{v}"]"#)).unwrap();
    assert_eq!(set.iter().next().unwrap().power, 5);
    assert!(serde_json::from_str::<BTreeSet<ValidatorProfile>>(&format!(r#"["5-{v}"]"#)).is_err());
    assert!(serde_json::from_str::<BTreeSet<ValidatorProfile>>(&format!(r#"["x-{v}-{v}"]"#)).is_err());
}

#[test]
fn status_address_has_no_newtype_layer() {
    use deps_requests::json;
    let a = "0x0000000000000000000000000000000000000001";
    assert!(json(&format!(r#"{{"type":"validatorL1Status","v":"{a}"}}"#)));
    assert!(json(r#"{"type":"validatorL1Status","v":null}"#));
    assert!(!json(r#"{"type":"validatorL1Status","v":"0x01"}"#), "twenty bytes");
}
