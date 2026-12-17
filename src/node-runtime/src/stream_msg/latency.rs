//! ABCI timing sites in #115 at 0x5a6e868 and 0x51c9a70.
//! A sample submitted to any of the three observers has count one.
use super::AbciLatencySampler;
use chrono::NaiveDateTime;
use node115_base::record_writer::RecordWriter;
use serde::Serialize;

/// Observer slots at offsets 0, 0x260 and 0x4c0 in the native sampler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbciLatencyMetric {
    BeginInterval,
    BlockDelay,
    ApplyDuration,
}

/// The three words and timestamp consumed from the block descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AbciTimingInput {
    pub hardfork_version: u64,
    pub height: u64,
    pub evm_block_num: u64,
    pub block_time: NaiveDateTime,
}

/// The field order of the JSON object at 0x51c9fd0. The duration in the
/// record keeps its full value even when the observer receives 60 seconds.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct BlockTimingAux {
    pub hardfork_version: u64,
    pub height: u64,
    pub evm_block_num: u64,
    pub block_time: NaiveDateTime,
    pub begin_block_wall_time: NaiveDateTime,
    pub apply_duration: f64,
}

fn elapsed(end: NaiveDateTime, start: NaiveDateTime) -> f64 {
    let delta = end.signed_duration_since(start);
    let seconds = delta.num_seconds() as f64 + f64::from(delta.subsec_nanos()) / 1_000_000_000.0;
    if seconds.is_finite() {
        seconds.max(0.0)
    } else {
        0.0
    }
}

impl AbciLatencySampler {
    /// Update the start timestamp after recording any previous interval.
    /// The callback receives the metric and its value in seconds.
    pub fn begin_block_at(
        &mut self,
        now: NaiveDateTime,
        mut observe: impl FnMut(AbciLatencyMetric, f64),
    ) {
        if let Some(previous) = self.begin {
            observe(
                AbciLatencyMetric::BeginInterval,
                elapsed(now, previous).min(60.0),
            );
        }
        self.begin = Some(now);
    }

    /// Finish against the last start, which remains available for the next
    /// interval. The caller supplies the clock reading and any active writer
    /// selected for that time. Observer calls precede log output.
    pub fn finish_block_at(
        &self,
        input: AbciTimingInput,
        now: NaiveDateTime,
        record_block_delay: bool,
        mut observe: impl FnMut(AbciLatencyMetric, f64),
        writer: Option<&mut RecordWriter>,
    ) -> Option<BlockTimingAux> {
        let begin = self.begin?;
        if record_block_delay {
            let delay = if input.block_time > begin {
                0.0
            } else {
                elapsed(begin, input.block_time)
            };
            observe(AbciLatencyMetric::BlockDelay, delay);
        }
        let duration = elapsed(now, begin);
        observe(AbciLatencyMetric::ApplyDuration, duration.min(60.0));
        let timing = BlockTimingAux {
            hardfork_version: input.hardfork_version,
            height: input.height,
            evm_block_num: input.evm_block_num,
            block_time: input.block_time,
            begin_block_wall_time: begin,
            apply_duration: duration,
        };
        if let Some(writer) = writer {
            let mut line = Vec::with_capacity(128);
            if serde_json::to_writer(&mut line, &timing).is_ok() {
                line.push(b'\n');
                writer.write_record(&now, &line);
            }
            writer.flush();
        }
        Some(timing)
    }
}
