// Force instantiations only. None of the probe binaries are run.
pub fn run_all() {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    fn formats<T: Serialize>() {
        use std::hint::black_box;
        black_box((|v: &T| serde_json::to_vec_pretty(v)) as fn(&T) -> _);
        black_box((|v: &T| serde_json::to_vec(v)) as fn(&T) -> _);
        black_box((|v: &T| rmp_serde::to_vec_named(v)) as fn(&T) -> _);
    }
    formats::<NodeIp>();
    formats::<CValidatorProfile>();
    formats::<IpAddr>();
    formats::<SocketAddr>();
    formats::<Ipv4Addr>();
    formats::<CStaking>();
    formats::<Vec<u64>>();
}
pub fn all<T: Serialize>() {
    use std::hint::black_box;
    black_box((|x: &T| serde_json::to_vec_pretty(x)) as fn(&T) -> serde_json::Result<Vec<u8>>);
}
