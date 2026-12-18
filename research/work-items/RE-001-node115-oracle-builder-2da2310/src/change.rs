use alt_state_decode::votes::UnvalidatedReferenceOracleConfigChange as Change;
const _: () = assert!(size_of::<(String, Change)>() == 72);
pub fn changes(v: Vec<(String, Change)>) -> Option<small_map::SmallMap<String, Change>> {
    small_map::build(v)
}
