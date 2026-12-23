// RE-012 #11360. Drive the existing Rust codec from typed inputs alone.
use net_utils::{GossipRpcRequest, write_bincode_frame};
use std::io::{self, Write};

#[derive(Default)]
struct Sink {
    cut: usize,
    offered: Vec<usize>,
    bytes: Vec<u8>,
}

impl Write for Sink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.offered.push(buf.len());
        // Interrupted gives the synchronous writer a zero-progress retry.
        let n = match (self.cut, self.offered.len()) {
            (0, _) => buf.len(),
            (cut, 1) => cut,
            (_, 2) => return Err(io::ErrorKind::Interrupted.into()),
            _ => buf.len(),
        };
        self.bytes.extend_from_slice(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn main() {
    let mut counts = [0; 3];
    for line in include_str!("requests.tsv").lines().skip(1) {
        let row: Vec<_> = line.split('\t').collect();
        let tag = row[0].parse::<usize>().unwrap();
        let req = match tag {
            0 => GossipRpcRequest::ClientBlocks {
                start_height: row[1].parse().unwrap(),
                end_height: row[2].parse().unwrap(),
            },
            1 => GossipRpcRequest::Peers,
            2 => GossipRpcRequest::Status,
            _ => panic!("unexpected tag"),
        };
        let mut out = Sink {
            cut: row[3].parse().unwrap(),
            ..Sink::default()
        };
        let limit = req.response_limit();
        let sent = write_bincode_frame(&mut out, req, 4002).unwrap();
        assert_eq!(sent, (out.bytes.len(), false));
        let hex: String = out.bytes.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, row[7], "{line}");
        assert_eq!(&hex[10..], row[6]);
        assert_eq!(limit, row[8].parse::<u64>().unwrap());
        let offers: Vec<usize> = row[10].split(',').map(|x| x.parse().unwrap()).collect();
        assert_eq!(out.offered, offers);
        counts[tag] += 1;
    }
    assert_eq!(counts, [202, 6, 6]);
    println!("Rust frames, offers and limits match #115 in 214/214 cases {counts:?}");
}
