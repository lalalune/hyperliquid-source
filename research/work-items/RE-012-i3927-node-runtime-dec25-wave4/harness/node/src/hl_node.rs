//! The reachability check a validator runs before it starts.
use crate::file_mod_time_tracker::{FileModTimeTracker, FirewallIps};
use crate::profiled::ProfiledRwLock;
use crate::shell::{Command, shell};
use base::utc::Time;
use base::warning;
use chrono::NaiveDateTime;
use consensus::{Chain, NodeIps, Staking, computed_ips};
use std::collections::BTreeSet;
use std::future::Future;
use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::task::Context;
use std::time::Duration;

/// The two fields of the state that the check reads.
#[repr(C)]
pub struct State {
    before: [u64; 10],
    pub time: NaiveDateTime,
    between: [u8; 0xd78 - 0x5c],
    pub staking: Staking,
}

/// Checks that every node address accepts connections on the four gossip ports.
async fn check_reachability(chain: Chain, state: &Arc<State>) {
    let time = state.time;
    assert!(
        Time(state.time) + Duration::from_secs(600) >= Time(base::utc::now()),
        "use an abci state within {}< seconds to ensure node_ips are up to date. abci_state_time={}",
        600.0,
        time
    );
    let node_ips: NodeIps = computed_ips(chain, &state.staking, &Default::default());
    let lock = ProfiledRwLock::new(
        FileModTimeTracker::<FirewallIps>::load().expect("failed to load firewall ips"),
        "check_reachability_firewall_ips",
    );
    let _ = node_ips.clone().filtered(chain, &lock, true);
    let ips: BTreeSet<Ipv4Addr> = node_ips.ips.iter().map(|(_, ip)| *ip).collect();
    warning!("checking reachability"; ips);
    let mut unreachable = BTreeSet::<SocketAddr>::new();
    for ip in ips {
        warning!("trying"; ip);
        for port in 4001u16..=4004 {
            if let Err(error) = shell(Command { text: format!("timeout 3 nc -zv {ip} {port}"), mode: 2 }).await {
                warning!("found unreachable address"; ip, node_port: port);
                unreachable.insert(SocketAddr::new(IpAddr::V4(ip), port));
                drop(error);
            }
        }
    }
    if !unreachable.is_empty() {
        panic!(
            "Unreachable peers were found. Do not run validator with current IP until all peers have added it to their firewalls. unreachable addresses: {:?}",
            unreachable
        );
    }
    warning!("all node ips are reachable");
}

#[inline(never)]
fn poll<F: Future>(f: F, cx: &mut Context<'_>) -> bool {
    let mut f = Box::pin(f);
    f.as_mut().poll(cx).is_ready()
}
/// Two callers, as in #115.
async fn first(state: &Arc<State>, chain: Chain) {
    check_reachability(chain, state).await;
    println!("first");
}
async fn second(state: &Arc<State>, chain: Chain) {
    println!("second");
    check_reachability(chain, state).await;
}
/// Other users of the shared callees, so that they stay out of line.
#[inline(never)]
fn others(a: NodeIps, b: ProfiledRwLock<FileModTimeTracker<FirewallIps>>, c: BTreeSet<Ipv4Addr>, d: BTreeSet<SocketAddr>, cx: &mut Context<'_>, k: usize) {
    if k == 1 { drop(black_box(a.ips.clone())); }
    if k == 5 { drop(black_box(a.first.clone())); drop(black_box(ProfiledRwLock::new(FileModTimeTracker::<FirewallIps>::load().unwrap(), "a"))); }
    if k == 6 { drop(black_box(a.second.clone())); drop(black_box(ProfiledRwLock::new(FileModTimeTracker::<FirewallIps>::load().unwrap(), "b"))); }
    if k == 7 { drop(black_box(a.third.clone())); drop(black_box(a.third.clone())); drop(black_box(a.ips.clone())); }
    if k == 2 { drop(black_box(c.clone())); for ip in &c { warning!("seen"; ip); } }
    if k == 3 { println!("{d:?}"); }
    if k == 4 { println!("{}", poll(shell(Command { text: String::new(), mode: k as u8 }), cx)); }
    black_box((&a, &b));
    for ip in c { println!("{ip}"); }
}
pub fn keep() {
    let mut cx = Context::from_waker(std::task::Waker::noop());
    let state = black_box(None::<Arc<State>>).unwrap();
    println!("{}", poll(first(&state, black_box(Chain::A)), &mut cx));
    println!("{}", poll(second(&state, black_box(Chain::B)), &mut cx));
    let (a, b, c, d) = black_box(None).unwrap();
    others(a, b, c, d, &mut cx, black_box(1));
}
