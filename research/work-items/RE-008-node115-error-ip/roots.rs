fn main() {
    retain();
    retain_ip();
}
#[no_mangle]
pub fn retain_hardfork() {
    std::hint::black_box(
        Hardfork::serialize::<&mut serde_json::Serializer<&mut Vec<u8>>> as *const (),
    );
}
#[no_mangle]
pub fn retain_ip() {
    type Json<'a> = &'a mut serde_json::Serializer<&'a mut Vec<u8>>;
    std::hint::black_box(NodeIp::serialize::<Json> as *const ());
    std::hint::black_box(Ipv4Addr::serialize::<Json> as *const ());
    std::hint::black_box(
        Ipv4Addr::serialize::<
            &mut serde_json::Serializer<&mut Vec<u8>, serde_json::ser::PrettyFormatter>,
        > as *const (),
    );
    std::hint::black_box(serde_json::to_vec::<std::net::SocketAddr> as *const ());
    std::hint::black_box(serde_json::to_vec::<std::net::IpAddr> as *const ());
    std::hint::black_box(serde_json::to_vec_pretty::<std::net::SocketAddr> as *const ());
}
