//! Run a local node without live peers: restore state, serve the local APIs,
//! follow the gossip override file and any loopback peers until the process is
//! stopped.
//!
//! Like node #115, this installs no SIGTERM or SIGINT handler
//! (`RE-012-node115-process-signal-census`), so a signal is always a kill, and
//! `checkpoint_dir` keeps the stored state valid across one. The local
//! `POST /shutdown` stores the state and ends the process.

use std::fs::{self, File, TryLockError};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process;
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use action_wire::Address;
use chrono::DateTime;
use global_constants::ChainName;
use node_runtime::gossip_config::GossipStartup;
use node_runtime::{GossipConfigInner, GossipConfigReloader};

use crate::cli::VERSION;
use crate::engine::NodeEngine;
use crate::hardfork;
use crate::home_node;
use crate::http_server::{HttpServerConfig, LocalHttpServer};
use crate::loopback_sync::{self, Follower};
#[cfg(target_os = "linux")]
use crate::time_lock;
use crate::state_start;
use crate::visor_state;

const LOCK_FILE: &str = "hl-node.lock";
/// The #115 thread that applies blocks, `0x5a6e1e0`. Here it also asks the peers.
pub const FOLLOWER_THREAD: &str = "node handle client blocks";

pub struct OfflineNode {
    pub chain: ChainName,
    pub subcommand: &'static str,
    /// The address of the wallet of `run-validator`.
    pub signer: Option<Address>,
    pub data_dir: PathBuf,
    /// The #115 state file to start from.
    pub abci_state: Option<PathBuf>,
    pub bind_addr: SocketAddr,
    pub serve_info: bool,
    pub serve_evm_rpc: bool,
    pub gossip_override: Option<GossipConfigReloader>,
    /// Address on which other local nodes may fetch this node's blocks.
    pub loopback_listen: Option<Ipv4Addr>,
    pub loopback_peers: Vec<Ipv4Addr>,
}

/// Two writers would replace each other's checkpoints.
// INFERRED #115 RE-012-peer-ingress. Share the writer lock with checkpoint sync.
pub(crate) fn lock(data_dir: &Path) -> Result<File, String> {
    fs::create_dir_all(data_dir).map_err(|e| format!("{}: {e}", data_dir.display()))?;
    let path = data_dir.join(LOCK_FILE);
    let file = File::create(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => {
            Err(format!("{} is in use by another hl-node", data_dir.display()))
        }
        Err(TryLockError::Error(e)) => Err(format!("{}: {e}", path.display())),
    }
}

impl OfflineNode {
    /// Returns after `POST /shutdown`, or when startup fails.
    pub fn run(self) -> Result<(), String> {
        // The kernel releases the lock when the process ends, however it ends.
        let _lock = lock(&self.data_dir)?;
        // For the tasks and threads whose end is the end of the node.
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_time()
            .build()
            .map_err(|e| format!("cannot start the task runtime: {e}"))?;
        let _runtime = runtime.enter();
        // #115 starts these two threads before it loads its state (0x2aebe8a, 0x2cb74aa).
        #[cfg(target_os = "linux")]
        time_lock::spawn(&self.data_dir, self.chain, self.subcommand != "run-non-validator")?;
        let mut engine = match &self.abci_state {
            Some(file) => state_start::open_from_state_file(self.chain, &self.data_dir, file),
            None => NodeEngine::open_or_restore(self.chain, &self.data_dir).map_err(|e| e.to_string()),
        }
        .map_err(|e| format!("checkpoint restore failed: {e}"))?;
        if engine.is_from_state_file() && (self.serve_info || self.serve_evm_rpc) {
            return Err("the replies about a state from a state file would lack what hl-node does not use of it".into());
        }
        hardfork::begin_after_freeze(&mut engine);
        let (chain, height, root) =
            (engine.chain_display(), engine.latest_height(), engine.abci_state_root_hex());
        if let Some(wallet) = self.signer {
            home_node::check_wallet(&engine, wallet);
        }
        hardfork::check_version(&engine, hardfork::binary_version(self.chain, &self.data_dir));
        let engine = Arc::new(RwLock::new(engine));
        // #115 launches this before its listeners and its block thread
        // (0x2aecd56, 0x2cb8376), in both modes.
        let home_ip = self
            .loopback_listen
            .filter(|ip| !ip.is_unspecified())
            .or_else(|| home_node::ip_of(self.bind_addr.ip()));
        home_node::spawn_check(&engine, self.signer, home_ip);
        let mut follower = Follower::new(Arc::clone(&engine), self.loopback_peers.clone());
        if let Some(ip) = self.loopback_listen {
            let listener_gossip = self
                .gossip_override
                .as_ref()
                .cloned()
                .map(GossipStartup::Override);
            let relay = loopback_sync::serve_with_gossip(ip, &engine, listener_gossip)?;
            // Peers dial the address of a stream back, so only a node that
            // listens can open one. An override file names the peers to dial.
            if !self.loopback_peers.is_empty() {
                let config = match &self.gossip_override {
                    Some(reloader) => GossipStartup::Override(reloader.clone()),
                    None => GossipConfigInner::default_for_chain(
                        self.chain.into(),
                        self.loopback_peers.clone(),
                    )
                    .map(GossipStartup::Fixed)
                    .map_err(|e| e.to_string())?,
                };
                follower.follow_live(ip, relay, config, self.subcommand == "run-non-validator");
            }
        }
        // #115 starts it after its listeners and before its block thread.
        visor_state::spawn_save_thread(&engine);
        let server = LocalHttpServer::start(
            Arc::clone(&engine),
            HttpServerConfig {
                bind_addr: self.bind_addr,
                serve_info: self.serve_info,
                serve_evm_rpc: self.serve_evm_rpc,
            },
        )
        .map_err(|e| format!("cannot listen on {}: {e}", self.bind_addr))?;
        println!(
            "hl-node {VERSION} serving: bind={} chain={chain} subcommand={} height={height} abci_root={root} serve_info={} serve_evm_rpc={} live_peers=disabled loopback_peers={}",
            server.local_addr(),
            self.subcommand,
            self.serve_info,
            self.serve_evm_rpc,
            self.loopback_peers.len()
        );
        if let Some(mut reloader) = self.gossip_override {
            thread::spawn(move || {
                loop {
                    thread::sleep(Duration::from_secs(1));
                    poll_gossip_override(&mut reloader);
                }
            });
        }
        // A long-lived thread that ends is handled as #115 thread_spawn_forever
        // (RE-012-worker-completion-115): a warning, 20 s, then exit status 1.
        node115_base::supervision::spawn_thread(
            FOLLOWER_THREAD,
            Box::new(move || {
                loop {
                    let done = follower.poll().and_then(|()| follower.wait(Duration::from_secs(1)));
                    if let Err(error) = done {
                        // The stored checkpoint is valid, and a restart resumes from it.
                        eprintln!("error: {error}");
                        return;
                    }
                }
            }),
            |message| eprintln!("WARN {message}"),
            |code| process::exit(code),
        );
        server.wait_until_shutdown();
        let engine = engine.read().unwrap();
        engine
            .persist_checkpoint()
            .map_err(|e| format!("checkpoint on shutdown failed: {e}"))?;
        println!(
            "hl-node {VERSION} shutdown complete: height={} abci_root={}",
            engine.latest_height(),
            engine.abci_state_root_hex()
        );
        Ok(())
    }
}

/// The reloader applies the #115 five-second gate itself.
fn poll_gossip_override(reloader: &mut GossipConfigReloader) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|age| DateTime::from_timestamp(age.as_secs().try_into().ok()?, age.subsec_nanos()));
    let Some(now) = now else {
        return;
    };
    let failed_before = reloader.last_load_error().is_some();
    if reloader.poll_override_at(now.naive_utc()) {
        let config = reloader.current();
        println!(
            "gossip override reloaded: chain={} roots={} reserved={}",
            config.chain.as_str(),
            config.root_node_ips.len(),
            config.reserved_peer_ips.len()
        );
    } else if let (false, Some(error)) = (failed_before, reloader.last_load_error()) {
        eprintln!("gossip override rejected, previous configuration kept: {error}");
    }
}
