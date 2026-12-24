//! `perpDexs` lists sub-deployers in native map order: plain variants
//! (tags 8..=22) first, then the `hip3Star` variants by inner tag, matching
//! `Hip3DeployAction`'s `Ord` in dex-registry.
use std::collections::{BTreeMap, BTreeSet};

use info_api::response::extended::{
    perp_dexs_json, Hip3StarSubDeployerVariant, PerpDexSnapshot, SubDeployerVariant,
};

#[test]
fn sub_deployer_variants_sort_plain_before_hip3_star() {
    let mut table: BTreeMap<SubDeployerVariant, BTreeSet<[u8; 20]>> = BTreeMap::new();
    for variant in [
        SubDeployerVariant::Hip3Star(Hip3StarSubDeployerVariant::Order),
        SubDeployerVariant::SetFundingClamps,
        SubDeployerVariant::Hip3Star(Hip3StarSubDeployerVariant::ModifyApproval),
        SubDeployerVariant::RegisterAsset,
    ] {
        table.insert(variant, BTreeSet::from([[1u8; 20]]));
    }
    let dex = PerpDexSnapshot {
        name: "xyz".into(),
        sub_deployers: table.into_iter().collect(),
        ..PerpDexSnapshot::default()
    };
    let body = perp_dexs_json(&[None, Some(dex)]);
    let register = body.find(r#""registerAsset""#).unwrap();
    let clamps = body.find(r#""setFundingClamps""#).unwrap();
    let modify = body.find(r#"{"hip3Star":"modifyApproval"}"#).unwrap();
    let order = body.find(r#"{"hip3Star":"order"}"#).unwrap();
    assert!(register < clamps && clamps < modify && modify < order, "{body}");
}
