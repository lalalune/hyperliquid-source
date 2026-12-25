//! Two library instances reached directly from the #115 JSON-RPC lookup future.
use http::Extensions;
use jsonrpsee_types::InvalidRequest;
use std::hint::black_box;
use std::net::IpAddr;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn decode<'a>() -> fn(&'a str) -> serde_json::Result<InvalidRequest<'a>> {
    serde_json::from_str::<InvalidRequest<'a>>
}

fn main() {
    black_box(decode());
    black_box(Extensions::insert::<IpAddr> as fn(&mut Extensions, IpAddr) -> Option<IpAddr>);
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonrpsee_types::Id;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn invalid_request_probe() {
        let read = decode();
        assert_eq!(read(r#"{"id":null}"#).unwrap().id, Id::Null);
        assert_eq!(
            read(r#"{"id":"ab","method":false}"#).unwrap().id,
            Id::Str("ab".into())
        );
        assert_eq!(read("{\"id\":7}\t\n\r ").unwrap().id, Id::Number(7));
        for bad in [
            "{}",
            "{\"id\":7}x",
            "{\"id\":7}\x0b",
            "{\"id\":-1}",
            "{\"id\":7,\"id\":8}",
        ] {
            assert!(read(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn request_address_extension() {
        let mut ext = Extensions::new();
        let v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
        assert_eq!(ext.insert(7u16), None);
        assert_eq!(ext.insert(v4), None);
        assert_eq!(ext.insert(v6), Some(v4));
        assert_eq!(ext.get::<IpAddr>(), Some(&v6));
        assert_eq!(ext.get::<u16>(), Some(&7));
    }
}
