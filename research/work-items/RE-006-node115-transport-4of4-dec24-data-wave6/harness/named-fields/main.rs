mod jem_shim;

#[global_allocator]
static ALLOCATOR: jem_shim::JemShim = jem_shim::JemShim;

use save::*;

fn main() {
    let name = std::env::args().next().unwrap();
    let action = || SignedAction { nonce: 1, vault: Some(name.clone()) };
    println!("{:?}", stats(&vec![(name.clone(), ProfiledRwLockStats { n: 1, total: 1.0, max: 1.0 })]));
    let bundled = BroadcasterBundle { signed_actions: vec![action()], broadcaster: Address([1; 20]), broadcaster_nonce: 1 };
    println!("{:?}", bundle(&vec![(1, bundled)]));
    let raw = raw(name.clone());
    println!("{:?}", other(&Other { count: 1, mean: 1.0, label: name.clone(), parts: vec![action()], raw }));
    println!("{:?}", std::hint::black_box(roots()));
    let key = RegistryKey((std::net::Ipv4Addr::LOCALHOST, 1, if name.is_empty() { Direction::In } else { Direction::Out }));
    println!("{:?} {:?}", endpoints(&vec![(key, 1.0)]), std::hint::black_box(endpoint()));
}
