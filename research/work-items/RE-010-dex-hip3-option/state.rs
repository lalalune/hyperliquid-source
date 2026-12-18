pub type User = [u8;20];
pub struct Hip3ApprovedUserState { pub r: bool, pub b: bool }
pub struct Hip3StarState {
    pub a: L1Map<User, Option<Hip3ApprovedUserState>>,
    pub mes: L1Map<u64, u64>,
}

pub fn run() {
    keep::<Option<Hip3StarState>>();
    keep::<BTreeMap<User, Option<Hip3ApprovedUserState>>>();
    keep::<BTreeMap<u64, u64>>();
    keep::<L1Map<u64, u64>>();
}
