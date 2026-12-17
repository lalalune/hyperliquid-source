use hl_node::{engine::{NodeBlock, NodeEngine}, global_constants::ChainName};
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let mut e = NodeEngine::open_or_restore(ChainName::Testnet, a[1].as_ref()).unwrap();
    for h in e.latest_height() + 1..=a[2].parse().unwrap() {
        e.apply_block(NodeBlock { height: h, round: h, proposer_id: 0, tx_payload: vec![1], evm_kvs_writes: vec![(h.to_le_bytes().to_vec(), vec![1])] }).unwrap();
    }
    e.persist_checkpoint().unwrap();
    println!("{} {}", e.latest_height(), e.abci_state_root_hex());
}
