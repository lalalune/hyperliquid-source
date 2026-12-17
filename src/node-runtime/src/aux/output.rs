//! Node #115 auxiliary setter (0x51cf360), including both EVM writer paths.

use super::{AUX_BATCH_VS_STREAM_CONFLICT_MSG, AuxStreamConfig, StepSamplers};
use chrono::NaiveDateTime;
use global_constants::{AwsName, ChainName};
use node115_base::daily_liner::{DailyLiner, enable_extra_flush};
use node115_startup_output::OutputSettings;

const EVM: &str = "evm_block_and_receipts";
const CLEARING: &str = "dex_user_clearinghouse_states";

impl From<&OutputSettings> for AuxStreamConfig {
    /// Base names in construction order. The seven CLI writer switches
    /// control eight streams. Both EVM variants also have an hourly file.
    fn from(settings: &OutputSettings) -> Self {
        let mut enabled_streams = Vec::new();
        for name in settings.enabled_writer_names() {
            enabled_streams.push(name);
            if name == "node_fills" {
                // The successful fills arm falls through at 0x51cf960.
                enabled_streams.push("node_twap_statuses");
            }
        }
        enabled_streams.push(EVM);
        if settings.user_clearinghouse_states.is_some() {
            enabled_streams.push(CLEARING);
        }
        Self {
            batch_by_block: settings.batch_by_block,
            stream_with_block_info: settings.stream_with_block_info,
            enabled_streams,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriterMode {
    Plain,
    BatchByBlock,
    StreamWithBlockInfo,
}

impl WriterMode {
    fn suffix(self) -> &'static str {
        match self {
            Self::Plain => "",
            Self::BatchByBlock => "_by_block",
            Self::StreamWithBlockInfo => "_streaming",
        }
    }
}

impl AuxStreamConfig {
    /// Directory requests before registration and possible collision suffixes.
    /// The setter checks the two mode flags before preparing any stream.
    pub fn writers(&self) -> impl Iterator<Item = (&'static str, WriterMode, String)> + '_ {
        assert!(
            !(self.batch_by_block && self.stream_with_block_info),
            "{AUX_BATCH_VS_STREAM_CONFLICT_MSG}"
        );
        self.enabled_streams.iter().map(|&name| {
            let mode = if matches!(name, EVM | CLEARING) {
                WriterMode::Plain
            } else if self.batch_by_block {
                WriterMode::BatchByBlock
            } else if self.stream_with_block_info {
                WriterMode::StreamWithBlockInfo
            } else {
                WriterMode::Plain
            };
            (name, mode, format!("{name}{}", mode.suffix()))
        })
    }
}

pub struct AuxWriter {
    pub name: &'static str,
    pub mode: WriterMode,
    pub stream: DailyLiner,
}

/// The local writer state and the caller's optional RPC store. The
/// clearinghouse selector is preserved verbatim, including an empty value.
pub struct AuxOutput<R> {
    pub writers: Vec<AuxWriter>,
    pub rpc: Option<R>,
    pub user_clearinghouse_states: Option<Vec<u8>>,
    pub steps: StepSamplers,
    pub has_replica_bucket: bool,
}

impl<R> AuxOutput<R> {
    /// Prepare registered hourly writers under a resolved home. The RPC
    /// callback receives the column tags in open order. Its return value
    /// owns the store. The bucket callback tests a resolved map for a key.
    /// The independent sampler byte is zero on the traced run-command path.
    ///
    /// # Panics
    /// Conflicting modes or a failure preparing a local stream.
    pub fn open(
        settings: OutputSettings,
        home: &str,
        aws: AwsName,
        sample_steps: bool,
        mut clock: impl FnMut() -> NaiveDateTime,
        mut draw: impl FnMut() -> u32,
        open_rpc: impl FnOnce([u8; 3]) -> R,
        contains_bucket: impl FnOnce(ChainName) -> bool,
    ) -> Self {
        // 0x51cf3da..0x51cf3ea precedes even the conflict branch.
        if settings.disable_output_file_buffering {
            enable_extra_flush();
        }
        let config = AuxStreamConfig::from(&settings);
        let mut writers = Vec::with_capacity(config.enabled_streams.len());
        let mut rpc = None;
        let mut opener = settings.serve_evm_rpc.then_some(open_rpc);
        for (name, mode, directory) in config.writers() {
            if name == EVM {
                // 0x51d04e1, 0x5b57a26, 0x5b57a3b precede 0x5b57a6a.
                rpc = opener.take().map(|open| open([23, 21, 22]));
            }
            let daily = DailyLiner::open(home, &directory, &mut clock, &mut draw);
            let mut stream = daily.into_hourly(&clock());
            // 0x51d092b moves the returned writer without setting +0xaa.
            if name != CLEARING {
                stream.request_extra_flush();
            }
            writers.push(AuxWriter { name, mode, stream });
        }
        let steps = StepSamplers::new(sample_steps, aws);
        // 0x154aa00 returns the missing sentinel for all other names.
        let has_replica_bucket = match aws {
            AwsName::NodeTestnet => contains_bucket(ChainName::Testnet),
            AwsName::Ee => contains_bucket(ChainName::Mainnet),
            _ => false,
        };
        Self {
            writers,
            rpc,
            user_clearinghouse_states: settings.user_clearinghouse_states,
            steps,
            has_replica_bucket,
        }
    }
}
