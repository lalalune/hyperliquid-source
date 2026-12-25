//! #115 0x1696370 and 0x16967b2 use the Foundation name registry in both directions.
#![cfg(feature = "shared-arguments")]

use node115_base::registration::Registration;
use node115_db::owned_db_home::{OwnedDbDir, acquire_core_directories};
use std::panic::{UnwindSafe, catch_unwind};
use std::sync::Arc;

fn duplicate<T>(name: &str, claim: impl FnOnce() -> T + UnwindSafe) {
    let error = catch_unwind(claim).err().expect("duplicate claim accepted");
    assert_eq!(
        error.downcast_ref::<String>().unwrap(),
        &format!("Singleton already created: {name}")
    );
}

#[test]
fn foundation_claim_excludes_an_owner_until_release() {
    let path = "synthetic/foundation-first";
    let token = Registration::strict("OwnedDbDir", path);
    duplicate(path, || OwnedDbDir::new(path.into()));
    drop(OwnedDbDir::new(format!("{path}/.")));
    duplicate(path, || OwnedDbDir::new(path.into()));
    drop(token);
    assert_eq!(OwnedDbDir::new(path.into()).path(), path);
}

#[test]
fn only_the_last_strong_owner_releases_the_foundation_key() {
    let path = "synthetic/directory-first";
    let owner = OwnedDbDir::new(path.into());
    let weak = Arc::downgrade(&owner);
    let second = Arc::clone(&owner);
    drop(owner);
    duplicate(path, || Registration::strict("OwnedDbDir", path));
    let renamed = Registration::with_fallback("OwnedDbDir", path, || 17);
    assert!(renamed.renamed());
    assert_eq!(renamed.name(), format!("{path}_17"));
    drop(renamed);
    duplicate(path, || Registration::strict("OwnedDbDir", path));
    drop(second);
    assert!(weak.upgrade().is_none());
    drop(Registration::strict("OwnedDbDir", path));
}

#[test]
fn failed_rpc_claim_releases_exchange_during_unwind() {
    let root = "synthetic/partial-acquisition";
    let rpc = format!("{root}/Rpc");
    let exchange = format!("{root}/Exchange");
    let token = Registration::strict("OwnedDbDir", &rpc);
    duplicate(&rpc, || acquire_core_directories(root.into()));
    drop(Registration::strict("OwnedDbDir", &exchange));
    drop(token);
    let owners = acquire_core_directories(root.into());
    duplicate(&exchange, || Registration::strict("OwnedDbDir", &exchange));
    duplicate(&rpc, || Registration::strict("OwnedDbDir", &rpc));
    drop(owners);
    drop(Registration::strict("OwnedDbDir", &rpc));
}

#[test]
fn key_equality_uses_the_joined_group_and_name() {
    let path = "synthetic::joined";
    let token = Registration::strict("OwnedDbDir::synthetic", "joined");
    duplicate(path, || OwnedDbDir::new(path.into()));
    drop(token);
    let owner = OwnedDbDir::new(path.into());
    duplicate("joined", || {
        Registration::strict("OwnedDbDir::synthetic", "joined")
    });
    drop(owner);
}
