use super::*;
use net_utils::tcp::{encode_frame, write_bincode_frame};
use node_runtime::gossip_rpc::{GossipRpc, decode_client_blocks};
use std::io;
use std::net::Ipv4Addr;
use std::process::{Command, Stdio};

// Full #115 Client reader -> writer -> frame writer, interpreted offline.
const VECTORS: &str = include_str!(
    "../../../../../research/work-items/RE-012-i11360-pair23-A-rpc-framing/frames.tsv"
);

fn unhex(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0);
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn body(count: u8) -> Vec<u8> {
    // Synthetic QC, no votes, proofs or attachments. No engine admission.
    let mut bytes = vec![0, 0, count];
    for i in 0..count {
        let mut row = [0; 73];
        row[0] = 9;
        row[9] = 0xab;
        row[35] = 17 + i;
        bytes.extend_from_slice(&row);
    }
    bytes
}

#[test]
fn client_blocks_across_processes() {
    const CHILD: &str = "HL_TEST_CLIENT_RPC_PIPE";
    if std::env::var_os(CHILD).is_some() {
        let mut rpc = GossipRpc::default();
        for row in decode_client_blocks(&body(14), 2788).unwrap().unwrap() {
            rpc.retain_client(row);
        }
        // Keep the test runner's stdout separate from the binary pipe.
        exchange(
            &mut io::stdin().lock(),
            &mut io::stderr().lock(),
            4002,
            |req| {
                rpc.respond(Ipv4Addr::LOCALHOST, &req)
                    .map_err(|e| e.to_string())
            },
        )
        .unwrap();
        return;
    }

    let mut seen = Vec::new();
    for line in VECTORS.lines().skip(1) {
        let cols: Vec<_> = line.split('\t').collect();
        let count: u8 = cols[0].parse().unwrap();
        let port: u16 = cols[1].parse().unwrap();
        let charge: u64 = cols[2].parse().unwrap();
        let expected = unhex(cols[3]);
        let request = GossipRpcRequest::ClientBlocks {
            start_height: 18,
            end_height: 17 + u64::from(count),
        };
        let mut frame = Vec::new();
        write_bincode_frame(&mut frame, request, 4002).unwrap();
        assert_eq!(frame, [0, 0, 0, 3, 0, 0, 18, 17 + count]);
        if port == 3999 {
            // A compression-context control only. No RPC on the ABCI port.
            assert_eq!(encode_frame(&body(count), port).unwrap().0, expected);
            continue;
        }
        assert_eq!(port, 4002);
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "loopback_sync::client_rpc::tests::client_blocks_across_processes",
            ])
            .env(CHILD, "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(&frame).unwrap();
        let result = child.wait_with_output().unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stdout)
        );
        assert_eq!(result.stderr, expected);
        let mut input = result.stderr.as_slice();
        let (bytes, _) = read_frame(&mut input, 4096, 4096).unwrap();
        assert!(input.is_empty());
        assert_eq!(bytes, body(count));
        assert!(decode_client_blocks(&bytes, charge - 1).is_err());
        let rows = decode_client_blocks(&bytes, charge).unwrap().unwrap();
        assert_eq!(rows.len(), count as usize);
        seen.push(count);
    }
    assert_eq!(seen, [2, 13, 14]);
}

#[test]
fn prefixes_and_range_rejections() {
    let rpc = GossipRpc::default();
    for (input, expected) in [
        ("000301", "0001010301"),
        ("000166", "000102"),
        ("000102", "000104"),
        ("fb0000fb010002aabb", "000104"),
        ("01", "0100"),
        ("02", "0200"),
    ] {
        let frame = encode_frame(&unhex(input), 4002).unwrap().0;
        let mut reply = Vec::new();
        exchange(&mut frame.as_slice(), &mut reply, 4002, |req| {
            rpc.respond(Ipv4Addr::LOCALHOST, &req)
                .map_err(|e| e.to_string())
        })
        .unwrap();
        assert_eq!(&reply[5..], unhex(expected));
    }
}

#[test]
fn malformed_or_over_limit_frames_never_dispatch() {
    for frame in [
        vec![0, 0, 0, 1],
        vec![0, 0, 0, 3, 0, 0, 1],
        vec![0, 0, 0, 1, 0, 3],
        vec![0, 0, 0, 2, 0, 0, 1],
        vec![0, 0, 0, 1, 0, 0xff],
        encode_frame(&vec![1; 1001], 4002).unwrap().0,
        encode_frame(&vec![1; 1025], 4002).unwrap().0,
    ] {
        let mut output = Vec::new();
        assert!(
            exchange(&mut frame.as_slice(), &mut output, 4002, |_| {
                panic!("unexpected dispatch")
            })
            .is_err()
        );
        assert!(output.is_empty());
    }
    let frame = encode_frame(&vec![1; 1000], 4002).unwrap().0;
    exchange(&mut frame.as_slice(), &mut Vec::new(), 4002, |req| {
        assert_eq!(req, GossipRpcRequest::Peers);
        Ok(vec![1, 0])
    })
    .unwrap();
}

#[test]
fn interrupted_reply_is_not_retried() {
    #[derive(Default)]
    struct Interrupted(usize);

    impl Write for Interrupted {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            self.0 += 1;
            assert_eq!(self.0, 1);
            Err(io::ErrorKind::Interrupted.into())
        }
        fn flush(&mut self) -> io::Result<()> {
            panic!("failed reply flushed");
        }
    }

    let mut output = Interrupted::default();
    let frame = [0, 0, 0, 1, 0, 1];
    assert!(exchange(&mut frame.as_slice(), &mut output, 4002, |_| Ok(vec![1, 0])).is_err());
    assert_eq!(output.0, 1);
}
