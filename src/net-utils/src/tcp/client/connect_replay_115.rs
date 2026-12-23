//! Repeats the #115 `Client::connect` replay (RE-012-i3911-client-connect-replay)
//! on loopback sockets: the error text or errno and which stream the client keeps.
//! Rows that need an injected socket fault or a timer that has already fired when
//! the connector finishes are listed in `UNREACHED`.

use super::{
    Client,
    tests::{listener, refused, run},
};
use std::net::{Ipv4Addr, SocketAddr};
use tokio::net::{TcpListener, TcpSocket, TcpStream};

const VECTORS: &str = include_str!(
    "../../../../../research/work-items/RE-012-i3911-client-connect-replay/vectors.tsv"
);
const UNREACHED: [&str; 7] = [
    "ready_beats_zero_deadline",
    "ready_beats_fired_deadline",
    "refused_beats_fired_deadline",
    "socket_error",
    "register_error",
    "readiness_error",
    "getsockopt_error",
];

/// A listener whose accept queue is full: Linux drops further SYNs, so a dial stays pending.
async fn stalled() -> ((TcpListener, TcpStream), SocketAddr) {
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
    let server = socket.listen(0).unwrap();
    let address = server.local_addr().unwrap();
    let queued = TcpStream::connect(address).await.unwrap();
    ((server, queued), address)
}

#[test]
fn connect_matches_the_115_replay() {
    let mut replayed = 0;
    for row in VECTORS.lines().skip(1) {
        let fields: Vec<_> = row.split('\t').collect();
        let [
            case,
            target,
            seconds,
            desc,
            connected,
            _,
            _,
            expected,
            after,
            ..,
        ] = fields[..]
        else {
            panic!("{row}");
        };
        if UNREACHED.contains(&case) {
            continue;
        }
        replayed += 1;
        // The recorded deadlines are shortened; none of them is part of the result.
        let seconds = seconds.parse::<f64>().unwrap().min(0.05);
        run(async {
            let (first, first_address) = listener().await;
            let mut client = Client::new(first_address, desc.into());
            if connected == "1" {
                client.connect(2.0).await.unwrap();
            }
            let peer = |client: &Client| Some(client.stream.as_ref()?.peer_addr().unwrap());

            let (server, reserved, queue);
            let (mut address, seconds) = if expected.starts_with("message lu::timeout") {
                let (held, address) = stalled().await;
                queue = held;
                let _ = &queue;
                (address, seconds)
            } else if expected == "os 111" {
                let (held, address) = refused();
                reserved = held;
                let _ = &reserved;
                (address, 2.0)
            } else {
                let (held, address) = listener().await;
                server = held;
                let _ = &server;
                (address, 2.0)
            };
            if target.starts_with('[') {
                address = (Ipv4Addr::LOCALHOST.to_ipv6_mapped(), address.port()).into();
            }
            client.address = address;
            let result = match client.connect(seconds).await {
                Ok(()) => "ok".to_owned(),
                Err(error) => match error.downcast_ref::<std::io::Error>() {
                    Some(error) => format!("os {}", error.raw_os_error().unwrap()),
                    None => format!("message {error}"),
                },
            };
            assert_eq!(result, expected, "{case}");
            let kept = match peer(&client) {
                None => "none",
                Some(address) if address == first_address => "old",
                Some(_) => "new",
            };
            assert_eq!(kept, after, "{case}");
            drop(first);
        });
    }
    assert_eq!(replayed, 13);
}
