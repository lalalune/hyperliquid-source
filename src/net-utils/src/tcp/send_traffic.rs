//! In-memory checks for the blocking adapter of #115 0x2b7af90.
use super::*;
use std::io::ErrorKind;

const PEER: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1));
const OTHER: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 2));

#[derive(Default)]
struct Script {
    steps: std::collections::VecDeque<io::Result<usize>>,
    requests: Vec<usize>,
    flushed: bool,
    fail_flush: bool,
}

impl Write for Script {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.requests.push(buf.len());
        self.steps.pop_front().unwrap_or(Ok(buf.len()))
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flushed = true;
        if self.fail_flush {
            return Err(ErrorKind::BrokenPipe.into());
        }
        Ok(())
    }
}

fn check(
    mut writer: Script,
    size: usize,
    port: u16,
    requests: &[usize],
    failure: Option<ErrorKind>,
    charge: u64,
) {
    let mut traffic = TrafficRecorder::new();
    traffic.record(Direction::In, PEER, 11);
    traffic.record(Direction::Out, OTHER, 17);
    traffic.record(Direction::Out, PEER, 3);
    let mut stats = Lz4Stats::new();
    let result = write_recorded(
        &mut writer,
        &vec![7; size],
        port,
        PEER,
        &mut traffic,
        Some(&mut stats),
    );
    if port == 4000 {
        // The compressed failure charges the whole frame to traffic,
        // but only the selected body to the codec.
        assert_eq!(stats.outbound.wire_bytes, charge - 5);
        assert_eq!(stats.outbound.raw_bytes, size as u64);
        assert_eq!(stats.outbound.compressed_frames, 1);
    } else {
        assert_eq!(stats.outbound.wire_bytes, 0);
    }
    match result {
        Ok((written, compressed)) => {
            assert_eq!(failure, None);
            assert_eq!(written as u64, charge);
            assert_eq!(compressed, port == 4000);
        }
        Err(TcpError::Write(e)) => assert_eq!(Some(e.kind()), failure),
        Err(e) => panic!("{e}"),
    }
    assert_eq!(writer.requests, requests);
    assert!(writer.steps.is_empty());
    assert_eq!(writer.flushed, failure.is_none() || writer.fail_flush);
    assert_eq!(traffic.total_in_bytes, 11);
    assert_eq!(traffic.in_bytes_by_ip, HashMap::from([(PEER, 11)]));
    assert_eq!(traffic.out_bytes_by_ip[&OTHER], 17);
    assert_eq!(traffic.out_bytes_by_ip[&PEER], 3 + charge);
    assert_eq!(traffic.total_out_bytes, 20 + charge);
}

#[test]
fn short_write_reuses_one_charge() {
    let writer = Script {
        steps: [Ok(2)].into(),
        ..Script::default()
    };
    check(writer, 3, 3999, &[8, 6], None, 8);
}

#[test]
fn interruption_after_short_write_does_not_charge_unstarted_tail() {
    let writer = Script {
        steps: [Ok(2), Err(ErrorKind::Interrupted.into())].into(),
        ..Script::default()
    };
    check(
        writer,
        3_999_996,
        3999,
        &[4_000_000, 3_999_998],
        Some(ErrorKind::Interrupted),
        4_000_000,
    );
}

#[test]
fn second_chunk_is_charged_even_on_zero_progress() {
    let writer = Script {
        steps: [Ok(4_000_000), Ok(0)].into(),
        ..Script::default()
    };
    check(
        writer,
        3_999_996,
        3999,
        &[4_000_000, 1],
        Some(ErrorKind::WriteZero),
        4_000_001,
    );
}

#[test]
fn compressed_failure_charges_selected_wire_length() {
    let writer = Script {
        steps: [Err(ErrorKind::BrokenPipe.into())].into(),
        ..Script::default()
    };
    let wire = encode_frame(&[7; 1025], 4000).unwrap().0;
    assert_eq!(wire[4], 1);
    check(
        writer,
        1025,
        4000,
        &[wire.len()],
        Some(ErrorKind::BrokenPipe),
        wire.len() as u64,
    );
}

#[test]
fn failed_flush_keeps_header_charge() {
    let writer = Script {
        fail_flush: true,
        ..Script::default()
    };
    check(writer, 0, 3999, &[5], Some(ErrorKind::BrokenPipe), 5);
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn socket_write_preserves_errno_after_partial_header() {
    for errno in [4, 11, 32] {
        let mut writer = Script {
            steps: [Ok(2), Err(io::Error::from_raw_os_error(errno))].into(),
            ..Script::default()
        };
        let result = write_frame_with(&mut writer, b"abc", 3999, None);
        assert_eq!(writer.requests, [8, 6], "errno {errno}, result {result:?}");
        let Err(TcpError::Write(error)) = result else {
            panic!("expected a socket error");
        };
        assert_eq!(error.raw_os_error(), Some(errno));
        assert!(!writer.flushed);
    }
}

#[test]
fn mapped_and_plain_ipv4_peer_share_one_traffic_entry() {
    let mut traffic = TrafficRecorder::new();
    let mapped: IpAddr = "::ffff:192.0.2.1".parse().unwrap();
    traffic.record(Direction::In, mapped, 11);
    traffic.record(Direction::In, PEER, 5);
    traffic.record(Direction::Out, mapped, 7);
    assert_eq!(traffic.in_bytes_by_ip, HashMap::from([(PEER, 16)]));
    assert_eq!(traffic.out_bytes_by_ip, HashMap::from([(PEER, 7)]));
}
