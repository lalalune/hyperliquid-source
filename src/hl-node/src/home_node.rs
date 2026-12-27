//! The `node_disabler` service of #115 (`0x5a6cfb0`, `0x5a6d200`): the node
//! ends when validators have disabled its IP, or the validator that it signs
//! for. `global_votes` applies the votes that fill the two sets.
//!
//! The check is `node_runtime::home_node`. It runs at once and then every 10 s.
//! Its panic ends the task, and with it the process: a warning, 20 s in which
//! the rest of the node goes on, and exit status 1.
//!
//! #115 asks the network for its own address (`home_node_public_ip`,
//! `0x2aec443`). This node asks nobody, and takes the address that it serves on.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use action_wire::Address;
use net_utils::rw_lock::ProfiledRwLock;
use node_runtime::home_node::{HomeNodeCheck, HomeNodeState};
use node_runtime::home_validator;

use crate::engine::NodeEngine;
use crate::live_stream::spawn_forever;
use crate::nv_state;

/// The checks of `run-validator` once it has a state (`0x24b7920`): `wallet`
/// signs for a validator, and that has stake. #115 also compares the IP of the
/// validator with its public one. This node asks nobody for that, and goes on
/// with the warning of #115.
///
/// # Panics
/// With the text of #115 if a check fails.
pub fn check_wallet(engine: &NodeEngine, wallet: Address) {
    let validators = engine.validators().validators.iter();
    let ips = validators.map(|(&owner, row)| (owner, row.profile.node_ip.into())).collect();
    let home = nv_state::home(engine);
    let node_ips = nv_state::node_ips(engine, &home, &ips);
    home_validator::check(&home, &ips, wallet, "", &node_ips, |text| eprintln!("WARN {text}"));
}

fn view(engine: &RwLock<NodeEngine>) -> HomeNodeState {
    let engine = engine.read().expect("the engine lock is not poisoned");
    let mut view = nv_state::home(&engine);
    let disabled = engine.disabled_nodes();
    view.disabled_keys.clone_from(&disabled.validators);
    view.disabled_ips.clone_from(&disabled.ips);
    view
}

/// The check with the first view of the engine, and a new one after each
/// `sleep`. `None` if this node is exempt.
fn watch<F: Future<Output = ()> + Send + 'static>(
    engine: &Arc<RwLock<NodeEngine>>,
    signer: Option<Address>,
    home_ip: Option<Ipv4Addr>,
    mut sleep: impl FnMut(Duration) -> F + Send + 'static,
) -> Option<impl Future<Output = ()> + Send + 'static>
{
    // The task lives as long as the process.
    let state: &'static _ = Box::leak(Box::new(ProfiledRwLock::new("home_node", view(engine))));
    let check = HomeNodeCheck::prepare(state, signer, home_ip)?;
    let engine = Arc::clone(engine);
    let task = check.run(move |pause| {
        let (engine, pause) = (Arc::clone(&engine), sleep(pause));
        async move {
            pause.await;
            let next = view(&engine);
            *state.write() = next;
        }
    });
    Some(async move { task.await })
}

/// The home IP of a node that serves on `bind` only. The disabled IPs are IPv4,
/// so a node on an IPv6 address has none of its own. #115 always checks the
/// validator too (`0x4faca70`), and never goes on without an IP (`node.rs:962`):
/// an unspecified or non-mapped bind has no home IP, rather than the
/// unspecified address, which a vote can put in the disabled set.
#[must_use]
pub fn ip_of(bind: IpAddr) -> Option<Ipv4Addr> {
    let ip = match bind {
        IpAddr::V4(ip) => ip,
        IpAddr::V6(ip) => ip.to_ipv4_mapped()?,
    };
    (!ip.is_unspecified()).then_some(ip)
}

/// Start the check, unless `signer` signs for one of the four validators of
/// the chain that #115 exempts (`0x46f3fc0`).
///
/// # Panics
/// With a signer on `Local`, which has no such validators, as #115 does.
/// Requires a Tokio runtime with timers.
pub fn spawn_check(
    engine: &Arc<RwLock<NodeEngine>>,
    signer: Option<Address>,
    home_ip: Option<Ipv4Addr>,
) {
    if let Some(task) = watch(engine, signer, home_ip, tokio::time::sleep) {
        spawn_forever("node_disabler", Box::pin(task));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use global_constants::ChainName;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::pin::pin;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::task::{Context, Waker};

    #[test]
    fn the_check_sees_a_node_that_is_disabled_later() {
        static SLEEPS: AtomicU32 = AtomicU32::new(0);
        let ip = Ipv4Addr::new(192, 0, 2, 7);
        let dir = std::env::temp_dir().join(format!("hl-node-disabled-{}", std::process::id()));
        let engine = Arc::new(RwLock::new(NodeEngine::open_or_restore(ChainName::Testnet, &dir).unwrap()));
        let other = Arc::clone(&engine);
        let task = watch(&engine, None, Some(ip), move |pause| {
            assert_eq!(pause, Duration::from_secs(10));
            // Disabled during the third sleep.
            let third = SLEEPS.fetch_add(1, Ordering::Relaxed) == 2;
            let engine = Arc::clone(&other);
            async move {
                if third {
                    engine.write().unwrap().disabled_nodes_mut().ips.insert(ip);
                }
            }
        });
        let mut task = pin!(task.unwrap());
        let mut context = Context::from_waker(Waker::noop());
        let end = catch_unwind(AssertUnwindSafe(|| task.as_mut().poll(&mut context)));
        let text = end.unwrap_err().downcast::<String>().unwrap();
        assert_eq!(*text, "CONFIGURATION ERROR Home node is disabled: 192.0.2.7");
        assert_eq!(SLEEPS.load(Ordering::Relaxed), 3);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn an_unspecified_or_ipv6_bind_has_no_home_ip() {
        use std::net::Ipv6Addr;
        let ip = Ipv4Addr::new(192, 0, 2, 7);
        assert_eq!(ip_of(IpAddr::V4(ip)), Some(ip));
        assert_eq!(ip_of("::ffff:192.0.2.7".parse().unwrap()), Some(ip));
        assert_eq!(ip_of(IpAddr::V4(Ipv4Addr::UNSPECIFIED)), None);
        assert_eq!(ip_of(IpAddr::V6(Ipv6Addr::UNSPECIFIED)), None);
        assert_eq!(ip_of(IpAddr::V6(Ipv6Addr::LOCALHOST)), None);
    }
}
