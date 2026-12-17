//! Standalone comparison of the reconstructed worker on synthetic state.
use node_runtime::{
    Chain,
    home_node::{HomeNodeCheck, HomeNodeState},
    net_utils::rw_lock::ProfiledRwLock,
};
use std::{
    cell::{Cell, RefCell},
    future::poll_fn,
    io::{self, BufRead},
    net::Ipv4Addr,
    panic::{self, AssertUnwindSafe},
    pin::pin,
    task::{Context, Poll, Waker},
    time::Duration,
};

fn address(text: &str) -> [u8; 20] {
    assert_eq!(text.len(), 40);
    std::array::from_fn(|i| u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).unwrap())
}

fn rows(s: &str) -> impl Iterator<Item = &str> {
    s.split(',').filter(|x| !x.is_empty())
}

fn main() {
    panic::set_hook(Box::new(|_| {}));
    for raw in io::stdin().lock().lines() {
        let raw = raw.unwrap();
        let f: Vec<_> = raw.split('\t').collect();
        let chain = [Chain::Local, Chain::Sandbox, Chain::Testnet, Chain::Mainnet]
            [f[0].parse::<usize>().unwrap()];
        let signer = (f[1] != "1").then(|| address(f[2]));
        let word = u64::from_str_radix(f[3], 16).unwrap();
        let home = (word & 1 != 0).then(|| Ipv4Addr::from(((word >> 8) as u32).to_le_bytes()));
        let mut snapshot = HomeNodeState::new(chain);
        for row in rows(f[5]) {
            snapshot
                .signers
                .insert(address(&row[..40]), address(&row[40..]));
        }
        snapshot.disabled_keys.extend(rows(f[6]).map(address));
        snapshot
            .disabled_ips
            .extend(rows(f[7]).map(|ip| ip.parse::<Ipv4Addr>().unwrap()));
        let state = ProfiledRwLock::new("synthetic", snapshot);
        let events = RefCell::new(String::new());
        let index = Cell::new(0);
        let result = panic::catch_unwind(AssertUnwindSafe(|| {
            let Some(worker) = HomeNodeCheck::prepare(&state, signer, home) else {
                return "skip";
            };
            let mut run = pin!(worker.run(|d| {
                assert_eq!(d, Duration::from_secs(10));
                events.borrow_mut().push('s');
                poll_fn(|_| {
                    let mut events = events.borrow_mut();
                    let pos = index.get();
                    index.set(pos + 1);
                    match f[8].as_bytes()[pos] {
                        b'p' => {
                            events.push('p');
                            Poll::Pending
                        }
                        b'r' => {
                            events.push('r');
                            Poll::Ready(())
                        }
                        b'u' => {
                            state.write().disabled_ips.insert(home.unwrap());
                            events.push('u');
                            Poll::Ready(())
                        }
                        _ => unreachable!(),
                    }
                })
            }));
            let mut cx = Context::from_waker(Waker::noop());
            while index.get() < f[8].len() {
                assert!(run.as_mut().poll(&mut cx).is_pending());
            }
            "pending"
        }));
        let outcome = result.map(str::to_owned).unwrap_or_else(|msg| {
            if let Some(s) = msg.downcast_ref::<String>() {
                s.clone()
            } else {
                msg.downcast_ref::<&str>().unwrap().to_string()
            }
        });
        println!(
            "{}\t{}\t{}",
            state.read_count(),
            events.into_inner(),
            outcome
        );
    }
}
