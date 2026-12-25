use std::hint::black_box;

#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

mod gossip_config {
    use serde::Serialize;
    use std::collections::BTreeSet;
    use std::net::Ipv4Addr;
    use up::Chain;

    #[derive(Clone, Copy, Serialize)]
    pub enum RootNodeIp {
        Ip(Ipv4Addr),
    }


    #[derive(Serialize)]
    pub struct GossipConfigInner {
        pub root_node_ips: Vec<RootNodeIp>,
        pub try_new_peers: bool,
        pub chain: Chain,
        pub reserved_peer_ips: BTreeSet<Ipv4Addr>,
        pub n_gossip_peers: Option<usize>,
        #[serde(skip_serializing_if = "up::is_default")]
        pub split_client_blocks: bool,
    }
    #[derive(Serialize)]
    pub struct PeerFlags {
        pub ids: Vec<u32>,
        pub on: bool,
        pub b1: bool,
        pub ip: Option<u32>,
        pub b2: bool,
        pub b3: bool,
        pub names: Vec<String>,
        pub b4: bool,
        pub b5: bool,
        pub set: BTreeSet<Ipv4Addr>,
        #[serde(skip_serializing_if = "up::is_default")]
        pub verbose: bool,
    }
}

mod node {
    use super::gossip_config::*;
    use std::hint::black_box;

    #[inline(never)]
    pub fn save_config(c: &GossipConfigInner, path: &str) -> anyhow::Result<()> {
        st::savep(c, path)
    }

    #[inline(never)]
    pub fn save_flags(f: &PeerFlags, path: &str) -> anyhow::Result<()> {
        st::savep(f, path)
    }

    pub fn run() {
        black_box(save_flags(&black_box(PeerFlags { ids: vec![1], on: true, b1: false, ip: None, b2: true, b3: false, names: vec![], b4: true, b5: false, set: Default::default(), verbose: true }), black_box("f.rmp")).is_ok());
        let c = GossipConfigInner {
            root_node_ips: black_box(vec![RootNodeIp::Ip(std::net::Ipv4Addr::LOCALHOST)]),
            try_new_peers: black_box(true),
            chain: black_box(up::Chain::Mainnet),
            reserved_peer_ips: black_box(Default::default()),
            n_gossip_peers: black_box(None),
            split_client_blocks: black_box(false),
        };
        black_box(save_config(&c, black_box("gossip_config.json")).is_ok());
    }
}


mod company;

fn main() {
    company::run();
    node::run();
    black_box(st::savep(&black_box(7u64), black_box("x")).is_ok());
}
