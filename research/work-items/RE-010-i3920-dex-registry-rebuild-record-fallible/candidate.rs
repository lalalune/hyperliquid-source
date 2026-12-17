//! Fallible call sequencing of #115 FDE 0x2bc06a0..0x2bc08f9.
//! The sink owns native writer behavior; this module owns ordering and results.
use crate::DisabledState;

pub const SUCCESS: u64 = 0x8000_0000_0000_0004;
const ERROR: u64 = 0x8000_0000_0000_0000;

/// Native field projection. Timestamp bytes remain opaque to this operation.
#[derive(Clone, Copy)]
pub struct Fields {
    pub reserve: u64,
    pub settlement: [u8; 12],
    pub deployment: [u8; 12],
    pub disabled: DisabledState,
    pub m: u8,
}

/// External callees. Primitive success is word 2; aggregate success is SUCCESS.
/// Error words are opaque, and callbacks may change the serializer flag.
pub trait Sink {
    fn flag(&self) -> u8;
    fn header(&mut self, map: bool, fields: u64) -> [u64; 2];
    fn text(&mut self, value: &'static str) -> [u64; 2];
    fn timestamp(&mut self, value: &[u8; 12]) -> [u64; 3];
    fn unsigned(&mut self, value: u64) -> [u64; 2];
    fn byte(&mut self, value: u8) -> [u64; 3];
}

fn primitive(words: [u64; 2]) -> Result<(), [u64; 3]> {
    if words[0] == 2 {
        Ok(())
    } else {
        Err([ERROR, words[0], words[1]])
    }
}
fn aggregate(words: [u64; 3]) -> Result<(), [u64; 3]> {
    if words[0] == SUCCESS {
        Ok(())
    } else {
        Err(words)
    }
}

/// Complete normal-return sequencing, including every callee failure exit.
/// No rollback is performed. Successful output's unused native words are not
/// exposed. Valid enum tags and stable record fields are caller premises.
pub fn serialize(fields: &Fields, sink: &mut impl Sink) -> Result<(), [u64; 3]> {
    let map = sink.flag() != 0;
    primitive(sink.header(map, 5))?;
    if sink.flag() == 1 {
        primitive(sink.text("last_settlement_time"))?;
    }
    aggregate(sink.timestamp(&fields.settlement))?;
    if sink.flag() == 1 {
        primitive(sink.text("deploy_time"))?;
    }
    aggregate(sink.timestamp(&fields.deployment))?;
    if sink.flag() == 1 {
        primitive(sink.text("n_reserve_deployments_used"))?;
    }
    primitive(sink.unsigned(fields.reserve))?;
    if sink.flag() != 0 {
        primitive(sink.text("disabled_state"))?;
    }
    primitive(sink.text(match fields.disabled {
        DisabledState::Na => "Na",
        DisabledState::UserDisabled => "UserDisabled",
        DisabledState::ValidatorDisabled => "ValidatorDisabled",
        DisabledState::M => "m",
    }))?;
    if sink.flag() == 1 {
        primitive(sink.text("m"))?;
    }
    aggregate(sink.byte(fields.m))
}
