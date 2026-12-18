#[derive(Serialize)]
pub struct Change {
    prev_round: Round,
    round: Round,
    reason: Reason,
}
#[derive(Serialize)]
pub struct Stamp(NaiveDateTime);
#[derive(Serialize)]
pub struct Evidence([u64; 9]);

pub enum Reason {
    Qc,
    Tc {
        suspect: bool,
        last_vote_round: Round,
        proposer: Evidence,
        next_proposer: Evidence,
    },
}
impl Serialize for Reason {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStructVariant;
        match self {
            Reason::Qc => s.serialize_unit_variant("Reason", 0, "Qc"),
            Reason::Tc {
                suspect,
                last_vote_round,
                proposer,
                next_proposer,
            } => {
                let mut fields = s.serialize_struct_variant("Reason", 1, "Tc", 4)?;
                fields.serialize_field("proposer", proposer)?;
                fields.serialize_field("next_proposer", next_proposer)?;
                fields.serialize_field("suspect", suspect)?;
                fields.serialize_field("last_vote_round", last_vote_round)?;
                fields.end()
            }
        }
    }
}
#[inline(never)]
pub fn change(m: &Change) -> serde_json::Result<serde_json::Value> {
    serde_json::to_value(m)
}
#[inline(never)]
pub fn client(m: &ClientBlock) -> serde_json::Result<serde_json::Value> {
    serde_json::to_value(m)
}
const _: () = {
    use std::mem::offset_of;
    assert!(size_of::<Reason>() == 160);
    assert!(offset_of!(Change, reason) == 0);
    assert!(offset_of!(Change, prev_round) == 160);
    assert!(offset_of!(Change, round) == 168);
    assert!(offset_of!(ClientBlock, time) == 48);
    assert!(offset_of!(LogBlock, time) == 216);
};
