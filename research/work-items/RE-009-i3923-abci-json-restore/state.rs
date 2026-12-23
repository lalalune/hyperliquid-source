#[derive(De)]
struct AbciStateDe { exchange: Box<StateExchange> }
#[repr(u32)]
#[derive(De)]
enum StateMode { A, B }
#[repr(C)]
#[derive(De)]
struct StateExchange {
    mode: StateMode,
    pad: u32,
    field0: BTreeMap<u64, String>,
    field1: BTreeMap<u64, String>,
    field2: BTreeMap<u64, String>,
    field3: BTreeMap<u64, String>,
    field4: BTreeMap<u64, String>,
    field5: BTreeMap<u64, String>,
    field6: BTreeMap<u64, String>,
    field7: BTreeMap<u64, String>,
    field8: BTreeMap<u64, String>,
    field9: BTreeMap<u64, String>,
    field10: BTreeMap<u64, String>,
    field11: BTreeMap<u64, String>,
    field12: BTreeMap<u64, String>,
    field13: BTreeMap<u64, String>,
    field14: BTreeMap<u64, String>,
    field15: BTreeMap<u64, String>,
    #[serde(skip, default="empty_fields")]
    fields: [u64; 1218],
    tail: [u64; 2],
}
fn empty_fields() -> [u64; 1218] { [0;1218] }
const _: () = assert!(std::mem::size_of::<StateExchange>() == 10152);
