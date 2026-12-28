//! Registered gossip streams and the per-stream verification counter.
//! RE-012-node115-gossip-child-verified.
use super::{
    Arc, ChildPeerStatuses, DailyLiner, Duration, GossipRpc, Ipv4Addr, Mutex, NaiveDateTime,
    RootNodeIp, RwLock,
};
use crate::connections::ConnectionRejectReason;
use net_utils::gossip::TcpGreeting;
use node115_base::l1_map::Entry;

type Shared = Arc<RwLock<ChildPeerStatuses>>;

/// The listener owns the claims. Its readers share the table at 0x5a62352.
#[derive(Debug, Default)]
pub(crate) struct ChildConnections(Shared);

impl Clone for ChildConnections {
    // A copy of the offline registry has its own stream lifetimes.
    fn clone(&self) -> Self {
        Self(Arc::new(RwLock::new(self.0.read().unwrap().clone())))
    }
}

impl Drop for ChildConnections {
    fn drop(&mut self) {
        // Closing the listener's remaining streams also retires their rows.
        *self.0.write().unwrap() = ChildPeerStatuses::default();
    }
}

impl ChildConnections {
    pub(crate) fn rpc(&self) -> GossipRpc {
        GossipRpc {
            peers: self.0.clone(),
            ..GossipRpc::default()
        }
    }

    pub(crate) fn log(
        &self,
        home: &str,
        mut clock: impl FnMut() -> NaiveDateTime,
        draw: impl FnOnce() -> u32,
    ) -> GossipConnectionLog {
        // 0x2ad5020 selects the gossip label with byte 1. The RPC
        // status writer at 0x5a623a0 has a separate owner and path.
        let log = DailyLiner::open(home, "node_logs/gossip_connections", &mut clock, draw)
            .into_hourly(&clock());
        GossipConnectionLog {
            source: self.0.clone(),
            output: Arc::new(Mutex::new(log)),
        }
    }

    pub(crate) fn acquire(&self, ip: Ipv4Addr) -> bool {
        let mut rows = self.0.write().unwrap();
        let row = rows.0.entry(RootNodeIp::Ip(ip)).or_default();
        if row.connection_count >= 2 {
            return false;
        }
        row.connection_count += 1;
        true
    }

    pub(crate) fn release(&self, ip: Ipv4Addr) {
        // 0x4fb52e0 looks up an entry, decrements, and removes through
        // the occupied entry. The other stream retains the verified bit.
        let mut rows = self.0.write().unwrap();
        if let Entry::Occupied(mut entry) = rows.0.entry(RootNodeIp::Ip(ip)) {
            let count = &mut entry.get_mut().connection_count;
            *count = count.saturating_sub(1);
            if *count == 0 {
                entry.remove_entry();
            }
        }
    }
}

/// One hourly connection log for the registered listener.
pub struct GossipConnectionLog {
    source: Shared,
    output: Arc<Mutex<DailyLiner>>,
}

impl GossipConnectionLog {
    /// The parent logs the remote IP before handing the stream to a task.
    /// Unlike the decoded greeting, this row has an untagged IPv4 string.
    pub fn record_accept(&self, ip: Ipv4Addr, clock: impl FnOnce() -> NaiveDateTime) {
        let mut log = self.output.lock().unwrap();
        let time = clock();
        let event = ("handle_stream_connection", ip);
        log.write_line(&time, |line| serde_json::to_writer(line, &(time, event)));
    }

    pub(crate) fn record_read_error(&self, ip: Ipv4Addr, error: &net_utils::TcpError) {
        let mut log = self.output.lock().unwrap();
        let event = (
            ConnectionRejectReason::CouldNotReadGreeting.as_str(),
            ip,
            error.to_string(),
        );
        let time = node115_base::time::utc_now();
        log.write_line(&time, |line| serde_json::to_writer(line, &(time, event)));
    }

    pub(crate) fn record_verify_error(&self, ip: Ipv4Addr, error: &str) {
        let mut log = self.output.lock().unwrap();
        let event = (
            ConnectionRejectReason::FailedToVerifyPeer.as_str(),
            RootNodeIp::Ip(ip),
            error,
        );
        let time = node115_base::time::utc_now();
        log.write_line(&time, |line| serde_json::to_writer(line, &(time, event)));
    }

    pub(crate) fn record_rejection(&self, ip: Ipv4Addr, label: &str, peers: Option<usize>) {
        let mut log = self.output.lock().unwrap();
        let time = node115_base::time::utc_now();
        let ip = RootNodeIp::Ip(ip);
        log.write_line(&time, |line| match peers {
            Some(n) => serde_json::to_writer(line, &(time, (label, ip, n))),
            None => serde_json::to_writer(line, &(time, (label, ip))),
        });
    }

    /// Both listeners report a decoded greeting before checking quorum,
    /// verifying the peer or attempting to claim a slot.
    pub fn record_greeting(
        &self,
        ip: Ipv4Addr,
        greeting: &TcpGreeting,
        clock: impl FnOnce() -> NaiveDateTime,
    ) {
        let mut log = self.output.lock().unwrap();
        let time = clock();
        let event = ("got tcp greeting", RootNodeIp::Ip(ip), greeting.send_abci);
        log.write_line(&time, |line| serde_json::to_writer(line, &(time, event)));
    }

    /// Run the established send loop with its first-success callback.
    /// The loop returns the successful-check count and the write or peer
    /// failure text. Release the listener claim after this future returns.
    pub async fn run_stream(
        &self,
        ip: Ipv4Addr,
        mut clock: impl FnMut() -> NaiveDateTime + Send,
        send: impl AsyncFnOnce(&mut (dyn FnMut() + Send)) -> (u64, String),
    ) -> (u64, String) {
        // 0x2acf3d9 and 0x2ad33a6 sample UTC when the send loop starts.
        let started = clock();
        let mut checks = self.checks(ip);
        let (count, reason) = send(&mut || checks.record_success(&mut clock)).await;
        // 0x2ad0683 and 0x2ad4690 acquire the writer before reading the
        // second timestamp. The earlier timestamp is the final tuple member.
        let mut log = self.output.lock().unwrap();
        let time = clock();
        let event = (
            "dropping connection",
            RootNodeIp::Ip(ip),
            &reason,
            count,
            started,
        );
        log.write_line(&time, |line| serde_json::to_writer(line, &(time, event)));
        (count, reason)
    }

    /// Start after the initial greeting, once for each live stream.
    pub fn checks(&self, ip: Ipv4Addr) -> ChildPeerChecks {
        ChildPeerChecks {
            source: self.source.clone(),
            output: self.output.clone(),
            ip,
            successes: 0,
        }
    }
}

/// The counters at 0x2acf3c7 and 0x2ad3394 belong to individual streams.
/// A second stream from the same IP has its own first success.
pub struct ChildPeerChecks {
    source: Shared,
    output: Arc<Mutex<DailyLiner>>,
    ip: Ipv4Addr,
    successes: u64,
}

impl ChildPeerChecks {
    pub fn successes(&self) -> u64 {
        self.successes
    }

    /// The success branches at 0x2ad030c and 0x2ad4334 increment even
    /// when the IP disappears before the writer obtains the peer lock.
    pub fn record_success(&mut self, now: impl FnOnce() -> NaiveDateTime) {
        if self.successes == 0 {
            self.mark_verified(now);
        }
        self.successes = self.successes.saturating_add(1);
    }

    fn mark_verified(&self, now: impl FnOnce() -> NaiveDateTime) {
        let key = RootNodeIp::Ip(self.ip);
        {
            let mut log = self.output.lock().unwrap();
            let time = now();
            log.write_line(&time, |line| {
                serde_json::to_writer(line, &(time, ("marking node_ip as verified", key)))
            });
        }
        // 0x4fac4c9 releases the writer before 0x4fac4e1 locks the table.
        if let Some(row) = self.source.write().unwrap().0.get_mut(&key) {
            row.verified = true;
        }
    }

    /// Drive the verification arm of the stream loop. The caller supplies
    /// the verify_peer future, including its deadline, and owns stream teardown.
    pub async fn run<S, V, E>(
        &mut self,
        mut sleep: impl FnMut(Duration) -> S,
        mut verify_peer: impl FnMut(Ipv4Addr) -> V,
        mut clock: impl FnMut() -> NaiveDateTime,
    ) -> E
    where
        S: Future<Output = ()>,
        V: Future<Output = Result<(), E>>,
    {
        loop {
            sleep(Duration::from_secs(10)).await;
            if let Err(error) = verify_peer(self.ip).await {
                return error;
            }
            self.record_success(&mut clock);
        }
    }
}
