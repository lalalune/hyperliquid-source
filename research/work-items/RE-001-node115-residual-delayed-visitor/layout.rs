// Six-field layout model following RE-002-node115-serde-family-b.
#[derive(De)]
pub struct DelayedAction {
    user: User,
    action: ActionLayout,
    id: small::DelayedActionId,
    is_frontend: bool,
    expires_after: Option<u64>,
    broadcaster: BroadcasterLayout,
}
#[derive(De)]
pub enum BroadcasterLayout { Evm([u8; 32]), Broadcaster(User) }
#[derive(De)]
pub enum ActionLayout {
    Text(String),
    Pair(String, String),
    List(Vec<String>),
    Table(L1Map<u64, String>),
    Clients(Vec<(User, String)>),
    Batches(Vec<Vec<String>>),
    Values(BTreeMap<u64, Vec<String>>),
    Data([u64; 29]),
}
const _: () = {
    assert!(std::mem::size_of::<DelayedAction>() == 0x148);
    assert!(std::mem::offset_of!(DelayedAction, action) == 16);
    assert!(std::mem::offset_of!(DelayedAction, expires_after) == 0);
    assert!(std::mem::offset_of!(DelayedAction, broadcaster) == 0x125);
};
