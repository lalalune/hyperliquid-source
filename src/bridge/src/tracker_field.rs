//! Outlined Bridge2 MessagePack fields common to the three #115 serializers.
//! The caller supplies the name and map writers, including their error payloads.

use crate::state::BRIDGE2_ALL_15_FIELD_NAMES;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TrackerField {
    WithdrawalSignatures,
    WithdrawalFinalizedVotes,
    FinishedWithdrawalToTime,
    ValidatorSetSignatures,
    ValidatorSetFinalizedVotes,
}

impl TrackerField {
    #[inline(always)]
    pub fn name(self) -> &'static str {
        BRIDGE2_ALL_15_FIELD_NAMES[match self {
            Self::WithdrawalSignatures => 6,
            Self::WithdrawalFinalizedVotes => 7,
            Self::FinishedWithdrawalToTime => 8,
            Self::ValidatorSetSignatures => 9,
            Self::ValidatorSetFinalizedVotes => 10,
        }]
    }

    /// The outlined helpers test the mode byte for nonzero. A name failure
    /// wraps both returned words and skips the map. Otherwise the map writer
    /// receives the original three-word result slot, even in unnamed mode.
    #[inline(always)]
    pub fn write<W: TrackerWriter>(self, result: &mut [u64; 3], writer: &mut W, map: &W::Map) {
        if writer.mode() != 0 {
            let (tag, detail) = writer.write_key(self.name());
            if tag != 2 {
                *result = [1 << 63, tag, detail];
                return;
            }
        }
        writer.write_map(result, map);
    }
}

pub trait TrackerWriter {
    type Map;
    fn mode(&self) -> u8;
    fn write_key(&mut self, name: &'static str) -> (u64, u64);
    fn write_map(&mut self, result: &mut [u64; 3], map: &Self::Map);
}
