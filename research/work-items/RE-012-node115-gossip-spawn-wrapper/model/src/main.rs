pub mod connections;
fn main() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let _g = rt.enter();
    (std::hint::black_box(connections::spawn_gossip as fn(_,_,_,_)))(connections::Peers { a: vec![], b: vec![], c: vec![], d: vec![], e: vec![], f: vec![], n: 0 }, connections::Conf { a: vec![], b: vec![], c: vec![], d: vec![], e: vec![], f: vec![], n: 0, m: 0 }, 3u32, std::sync::Arc::new(connections::Peer(1)));
}
