use net_utils::{FramedTcpStream, TrafficRecorder};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream};
use std::time::Instant;

fn check(inbound: bool, split: bool) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (socket, peer) = listener.accept().unwrap();
    let mut stream = FramedTcpStream::new(socket, 1, 1).unwrap();
    let mut rec = TrafficRecorder::new();
    let (map, total) = if inbound {
        (&mut rec.in_bytes_by_ip, &mut rec.total_in_bytes)
    } else {
        (&mut rec.out_bytes_by_ip, &mut rec.total_out_bytes)
    };
    *total = u64::MAX - 2;
    let seed = if split { 7 } else { *total };
    map.insert(peer.ip(), seed);
    if split {
        map.insert(IpAddr::from([127, 0, 0, 2]), *total - seed);
    }

    if inbound {
        client.write_all(&[0; 5]).unwrap();
        assert!(stream.recv_bytes(None, Some(&mut rec)).unwrap().is_empty());
    } else {
        stream.send_bytes(&[], None, Some(&mut rec)).unwrap();
        let mut frame = [1; 5];
        client.read_exact(&mut frame).unwrap();
        assert_eq!(frame, [0; 5]);
    }
    let (map, total) = if inbound {
        (&rec.in_bytes_by_ip, rec.total_in_bytes)
    } else {
        (&rec.out_bytes_by_ip, rec.total_out_bytes)
    };
    assert_eq!(map[&peer.ip()], if split { 12 } else { 2 });
    assert_eq!(total, 2);
    rec.reset(Instant::now());
    assert!(rec.in_bytes_by_ip.is_empty() && rec.out_bytes_by_ip.is_empty());
    assert_eq!((rec.total_in_bytes, rec.total_out_bytes), (0, 0));
}

#[test]
fn inbound_peer() {
    check(true, false);
}

#[test]
fn inbound_total() {
    check(true, true);
}

#[test]
fn outbound_peer() {
    check(false, false);
}

#[test]
fn outbound_total() {
    check(false, true);
}
