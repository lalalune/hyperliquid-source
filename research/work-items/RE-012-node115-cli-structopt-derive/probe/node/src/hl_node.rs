//! Command line of node #115, `node/src/hl_node.rs`.
//!
//! The line and column of each field that can panic are observations. They are
//! the spans named by the panic Locations of the target. Blank lines only keep
//! that layout. The original may have other text there.

use crate::cli_types::{Chain, ReplicaCmdsStyle, User};
use base::{Address, NodeIp};
use structopt::StructOpt;

/// The 84 bytes at 0x92a8d9.
const BUILD: &str =
    "28076c144c66d3f34ca321ac85ca19f461ade137|2026-10-25 16:48:13 +0800|uncommitted=false";



#[derive(Debug, StructOpt)]
#[structopt(version = BUILD)]
#[structopt(about = "Reference implementation of Hyperliquid protocol")]
pub struct Args {
    #[structopt(long)]
    chain: Chain,
    #[structopt(long)]
    key: Option<String>,
    #[structopt(subcommand)]
    command: Command,
}

#[derive(Debug, StructOpt)]
pub struct RunOpts {
    #[structopt(long)]
    write_trades: bool,
    #[structopt(long)]
    write_fills: bool,
    #[structopt(long)]
    write_raw_book_diffs: bool,
    #[structopt(long)]
    write_order_statuses: bool,
    #[structopt(long)]
    write_misc_events: bool,
    #[structopt(long)]
    write_hip3_oracle_updates: bool,
    #[structopt(long)]
    write_user_clearinghouse_states: Option<String>,
    #[structopt(long)]
    write_system_and_core_writer_actions: bool,
    #[structopt(long)]
    disable_output_file_buffering: bool,
    #[structopt(long)]
    batch_by_block: bool,
    #[structopt(long)]
    stream_with_block_info: bool,
    #[structopt(long, alias = "serve-eth-rpc")]
    serve_evm_rpc: bool,
    #[structopt(long)]
    serve_info: bool,
    #[structopt(long, default_value = "actions")]
    replica_cmds_style: ReplicaCmdsStyle,
}















#[derive(Debug, StructOpt)]
pub enum Command {
    RunNonValidator(RunOpts),

    RunValidator(RunOpts),

    TranslateAbciState {
        in_fln: String,
        out_fln: String,
    },

    SendSignedAction {
        action: String,
    },

    Delegate {
        validator: User,
        wei: u64,
        #[structopt(long)]
        undelegate: bool,
    },

    StakingDeposit {
        wei: u64,
    },

    StakingWithdrawal {
        wei: u64,
    },

    PrintAddress,

    SendSlackAlert {
        msg: String,
    },

    CheckReachability {
        abci_state_fln: String,
    },

    ComputeReferrerStates {
        abci_state_fln: String,
        out_fln: String,
    },

    ComputeL4Snapshots {
        abci_state_fln: String,
        out_fln: String,
        #[structopt(long)]
        include_users: bool,
        #[structopt(long)]
        include_trigger_orders: bool,
    },

    ChangeValidatorProfile {
        abci_state_fln: String,
        #[structopt(long)]
        node_ip: Option<NodeIp>,
        #[structopt(long)]
        name: Option<String>,
        #[structopt(long)]
        description: Option<String>,
        #[structopt(long)]
        unjailed: bool,
        #[structopt(long)]
        disable_delegations: Option<bool>,
        #[structopt(long)]
        commission_bps: Option<u64>,
        #[structopt(long)]
        signer: Option<Address>,
    },

    ApproveNonExpiringAgent,
}
