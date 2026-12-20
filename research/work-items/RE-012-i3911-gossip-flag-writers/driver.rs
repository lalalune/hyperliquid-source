//! Exercise the existing decoder and clocked connection log from an empty directory.
use bincode_fork::{decode_from_slice, standard, DecodeError};
use node_runtime::{net_utils::gossip::TcpGreeting, ConnectionRegistry};
use std::{fs, io::Write, net::Ipv4Addr, path::PathBuf, time::Duration};

fn main() {
    let home = PathBuf::from(std::env::args_os().nth(1).unwrap());
    assert!(fs::read_dir(&home).unwrap().next().is_none());
    let registry = ConnectionRegistry::new(true, Duration::from_secs(10));
    let start = "2024-02-29T23:59:59.001".parse().unwrap();
    let next = "2024-03-01T00:00:00".parse().unwrap();
    let log = registry.gossip_connection_log(home.to_str().unwrap(), || start, || 115);
    let mut decoded = Vec::new();
    let mut rejected = 0;
    for raw in 0..=u8::MAX {
        for group in 0..=1 {
            let result =
                decode_from_slice::<TcpGreeting>(&[raw, group, 0], standard().with_limit_bytes(9));
            if raw > 1 {
                assert_eq!(result, Err(DecodeError::InvalidBooleanValue(raw)));
                rejected += 1;
            } else {
                let (hello, consumed) = result.unwrap();
                assert_eq!(consumed, 3);
                assert_eq!(hello.send_abci, raw != 0);
                decoded.push(hello);
            }
        }
    }
    assert_eq!((decoded.len(), rejected), (4, 508));
    for octet in 0..=u8::MAX {
        let ip = Ipv4Addr::new(192, 0, 2, octet);
        let now = if octet < 128 { start } else { next };
        for hello in &decoded {
            log.record_greeting(ip, hello, || now);
        }
    }
    drop(log);
    let root = home.join("data/node_logs/gossip_connections/hourly");
    let mut output = std::io::stdout().lock();
    for path in ["20240229/23", "20240301/0"] {
        let bytes = fs::read(root.join(path)).unwrap();
        assert_eq!(bytes.iter().filter(|&&b| b == 10).count(), 512);
        output.write_all(&bytes).unwrap();
    }
}
