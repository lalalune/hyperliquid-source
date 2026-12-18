
#[derive(Serialize)]
pub enum NodeIp {
    Ip(std::net::Ipv4Addr),
}
clocked!(evm_kvs, Kvs, (Label, NodeIp, f64));
clocked!(abci_state, AbciSent, (Label, NodeIp, bool, f64));
clocked!(no_quorum, Quorum, (Label, NodeIp, u64));
const _: () = {
    assert!(size_of::<NodeIp>() == 4);
    assert!(size_of::<Kvs>() == 32 && align_of::<Kvs>() == 8);
    assert!(size_of::<AbciSent>() == 32 && align_of::<AbciSent>() == 8);
    assert!(size_of::<Quorum>() == 32 && align_of::<Quorum>() == 8);
};
