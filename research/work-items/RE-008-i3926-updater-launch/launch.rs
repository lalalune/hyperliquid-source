    use std::{pin::Pin, sync::Once};
    static INIT: Once = Once::new();
    #[inline(never)]
    fn init() { black_box(0u8); }
    type Task = Pin<Box<dyn Future<Output = ()> + Send>>;
    #[inline(never)]
    fn submit(name: &str, kind: u32, task: Task) {
        black_box((name, kind, task));
    }
    #[repr(C)]
    pub struct Server {
        before: [u64; 2],
        sentries: BTreeSet<Address>,
        config: [u64; 17],
        peers: Arc<Tracked<Peers>>,
        flags: u64,
        nodes: Arc<Tracked<Nodes>>,
        other: [u64; 19],
        home: Address,
    }
    #[inline(always)]
    fn spawn<F: Future<Output=()> + Send + 'static>(name: &str, future: F) {
        let task: Task = Box::pin(future);
        INIT.call_once(|| init());
        submit(name, 1, task);
    }
    #[inline(never)]
    pub fn start_updater(server: &Server) {
        let peers = server.peers.clone();
        let nodes = server.nodes.clone();
        let home = server.home;
        let sentries = server.sentries.clone();
        spawn("node_ip_updater", node_ip_updater(peers, nodes, sentries, home));
    }
    pub fn retain() {
        black_box(start_updater as fn(&Server));
        submit(black_box("extra"), black_box(0), Box::pin(std::future::pending()));
        let task: Task = Box::pin(std::future::pending());
        drop(black_box(task));
        spawn("other", std::future::pending());
    }
