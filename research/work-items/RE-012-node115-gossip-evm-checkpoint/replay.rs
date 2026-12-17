//! Emit event traces from the integrated library. Only loopback sockets and
//! synthetic paths are used, including paths with empty and doubled prefixes.
use node_runtime::{
    EvmCheckpointHome, EvmCheckpointStore, NodeError, bincode_fork::ByteVec,
    net_utils::FramedTcpStream,
};
use std::cell::RefCell;
use std::io::Write;
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::rc::Rc;
use std::time::Duration;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Trace = Rc<RefCell<String>>;
struct Database(Trace);
impl Drop for Database {
    fn drop(&mut self) {
        self.0.borrow_mut().push('X');
    }
}
struct Storage {
    trace: Trace,
    dir: String,
    flags: usize,
    case: usize,
    probes: usize,
    writes: usize,
}
impl EvmCheckpointStore for Storage {
    type Database = Database;
    fn is_dir(&mut self, path: &str) -> bool {
        assert_eq!(path, self.dir);
        let mut trace = self.trace.borrow_mut();
        let bit = if trace.contains('O') {
            8
        } else {
            1 << self.probes
        };
        self.probes += 1;
        trace.push('D');
        self.flags & bit != 0
    }
    fn remove_dir(&mut self, path: &str) -> Result<(), String> {
        assert_eq!(path, self.dir);
        self.trace.borrow_mut().push('R');
        if self.flags & 4 != 0 {
            Err("remove".into())
        } else {
            Ok(())
        }
    }
    fn open_evm(&mut self, path: &str) -> Result<Self::Database, String> {
        assert_eq!(path, format!("{}/EvmState", self.dir));
        self.trace.borrow_mut().push('O');
        if self.case == 4 {
            return Err("open".into());
        }
        Ok(Database(self.trace.clone()))
    }
    fn submit(&mut self, _: &mut Database, batch: Vec<(ByteVec, ByteVec)>) -> Result<(), String> {
        self.trace.borrow_mut().push('S');
        self.writes += 1;
        assert_eq!(
            batch,
            [(ByteVec(vec![0xff]), ByteVec(vec![self.writes as u8]))]
        );
        if self.case == 3 && self.writes == 2 {
            Err("submit".into())
        } else {
            Ok(())
        }
    }
    fn compact_all(&mut self, _: &mut Database) {
        self.trace.borrow_mut().push('C');
    }
    fn is_file(&mut self, path: &str) -> bool {
        assert_eq!(path, format!("{}/CHECKPOINT_COMPLETE_EVMSTATE", self.dir));
        self.trace.borrow_mut().push('F');
        self.flags & 16 != 0
    }
    fn write_empty_marker(&mut self, path: &str) -> Result<(), String> {
        assert_eq!(path, format!("{}/CHECKPOINT_COMPLETE_EVMSTATE", self.dir));
        self.trace.borrow_mut().push('M');
        if self.flags & 32 != 0 {
            Err("marker".into())
        } else {
            Ok(())
        }
    }
}

fn frame(peer: &mut TcpStream, bytes: &[u8]) {
    peer.write_all(&(bytes.len() as u32).to_be_bytes()).unwrap();
    peer.write_all(&[0]).unwrap();
    peer.write_all(bytes).unwrap();
}

fn main() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    for case in 0..6 {
        for flags in 0..64 {
            let mut peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let (incoming, _) = listener.accept().unwrap();
            incoming
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut stream = FramedTcpStream::new(incoming, 4096, 4096).unwrap();
            if case != 0 && case != 4 {
                frame(&mut peer, &[0, 1, 1, 255, 1, 1]);
                if case == 1 || case == 3 {
                    frame(&mut peer, &[0, 1, 1, 255, 1, 2]);
                }
            }
            if case == 2 {
                frame(&mut peer, &[0, 0]);
            }
            if case == 5 {
                frame(&mut peer, &[0, 1, 1, 1, 255]);
            }
            frame(&mut peer, &[1]);
            frame(&mut peer, &[42]);
            let root = ["", "/", "abc/", "xy", "Δ", "a//b"][case];
            let height = [0, 9, 10, 9999, 1 << 63, u64::MAX][flags % 6];
            let home = EvmCheckpointHome(root.to_owned());
            let mut store = Storage {
                trace: Trace::default(),
                dir: format!("{root}/checkpoint/{height}"),
                flags,
                case,
                probes: 0,
                writes: 0,
            };
            let result = home.receive(height, &mut stream, &mut store);
            match (case, result) {
                (0, Ok(0)) | (1, Ok(68)) => {}
                (n, Err(NodeError::EvmKvsRead(e))) => match n {
                    2 => assert_eq!(e, "empty kv batch"),
                    3 => assert_eq!(e, "submit"),
                    4 => assert_eq!(e, "open"),
                    5 => assert!(!e.is_empty() && e != "remove"),
                    _ => panic!("{e}"),
                },
                other => panic!("{other:?}"),
            }
            let next = stream.recv_bytes(None, None).unwrap();
            println!("{case} {flags} {} {}", store.trace.borrow(), next[0]);
        }
    }
}
