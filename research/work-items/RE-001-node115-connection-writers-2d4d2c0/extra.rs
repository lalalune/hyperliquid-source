clocked!(reject, Rejection, (String, NodeIp, u64));
clocked!(max_age, Age, (Label, NodeIp, Label));
clocked!(limit_hit, Limit, (Label, std::net::SocketAddr));
clocked!(disconnect, Disconnect, (Label, NodeIp, String, u64, Stamp));
const _: () = {
    assert!(size_of::<Rejection>() == 40 && size_of::<Age>() == 40);
    assert!(size_of::<Limit>() == 48 && size_of::<Disconnect>() == 64);
};
