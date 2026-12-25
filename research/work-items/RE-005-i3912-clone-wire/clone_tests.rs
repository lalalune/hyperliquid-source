// Synthetic checks of the inferred layout witness only. Neither serialization nor execution of node code.
use node115_action_traits::{
    deploy::{
        Hip3DeployAction as Hip, Hip3StarOperation as Star, Hip3StarProxyOperation as Proxy,
        Hip3SubDeployerActionVariant as Variant, SetSubDeployerInput,
    },
    types::{Address, L1Map, H160},
    unvalidated::{
        Unvalidated, UnvalidatedCollection as C, UnvalidatedMap, UnvalidatedString, UnvalidatedVec,
    },
    vote_global::{AssetWire, PerpCoin, User},
    Action,
};

fn user() -> User {
    User(Address(H160([11; 20])))
}
fn dex() -> UnvalidatedString {
    UnvalidatedString(C("test".into()))
}

#[test]
fn split_copy_retains_distinct_rows() {
    assert_eq!(std::mem::size_of::<Hip>(), 160);
    assert_eq!(std::mem::size_of::<SetSubDeployerInput>(), 22);
    let rows = [Some(true), Some(false), None]
        .into_iter()
        .map(|allowed| SetSubDeployerInput {
            variant: Variant::SetFundingClamps,
            user: user(),
            allowed,
        })
        .collect();
    let source = Action::Hip3Deploy(Hip::SetSubDeployers {
        dex: dex(),
        sub_deployers: UnvalidatedVec(C(rows)),
    });
    let mut other = source.clone();
    assert_eq!(other, source);
    if let Action::Hip3Deploy(Hip::SetSubDeployers {
        sub_deployers: UnvalidatedVec(C(x)),
        ..
    }) = &mut other
    {
        x[1].allowed = None;
    } else {
        panic!("different arm");
    }
    assert_ne!(source, other);
}

#[test]
fn cancel_all_distinguishes_absent_empty_and_nonempty() {
    let mut cases = Vec::new();
    for assets in [
        None,
        Some(vec![]),
        Some(vec![AssetWire(0), AssetWire(u32::MAX)]),
    ] {
        let operation = Star::Proxy(
            user(),
            Proxy::CancelAll {
                assets: assets.map(|v| UnvalidatedVec(C(v))),
            },
        );
        let src = Hip::Star {
            dex: dex(),
            operation,
        };
        let copy = src.clone();
        assert_eq!(src, copy);
        assert!(!cases.contains(&copy));
        cases.push(copy);
    }
}

#[test]
fn map_clone_owns_ring_and_preserves_empty_tree() {
    let pairs = || {
        (0..32).map(|i| {
            (
                PerpCoin(format!("c{i}")),
                (i != 0).then_some(Unvalidated(i)),
            )
        })
    };
    for prices in [
        L1Map::Ring(pairs().collect()),
        L1Map::Tree(Default::default()),
    ] {
        let src = Hip::SetOpenInterestCaps(UnvalidatedMap(C(prices)));
        let mut copy = src.clone();
        assert_eq!(src, copy);
        match &mut copy {
            Hip::SetOpenInterestCaps(UnvalidatedMap(C(L1Map::Ring(r)))) => r.clear(),
            Hip::SetOpenInterestCaps(UnvalidatedMap(C(L1Map::Tree(t)))) => {
                assert!(t.is_empty());
                continue;
            }
            _ => panic!("different arm"),
        }
        assert_ne!(src, copy);
    }
}
