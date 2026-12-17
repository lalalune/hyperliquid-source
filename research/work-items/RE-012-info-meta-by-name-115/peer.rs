//! Static #115 meta probe. See census.py for the selected functions.
//! The resolver models the row scan and assumes a main row exists.
//! Its panic and error destruction are outside the handler comparison.
use model::InfoError;
use std::collections::{BTreeMap, VecDeque};
#[repr(C)]
#[derive(Clone)]
pub struct Market {
    name: String,
    id: u32,
    a: u8,
    b: u8,
}
pub type Table = (u32, [u64; 8]);
pub type Tables = Result<VecDeque<Table>, BTreeMap<u32, [u64; 8]>>;
#[repr(C)]
pub struct Row {
    markets: Vec<Market>,
    p: [u8; 24],
    tables: Tables,
    dex: u64,
    token: u64,
    r: [u8; 0x378 - 0x60],
    kind: i64,
    s: [u8; 0x4a0 - 0x380],
    schema: Box<String>,
    t: [u8; 0x510 - 0x4a8],
}
#[repr(C)]
pub struct Contexts {
    pad: [u8; 72],
    classes: u64,
}
#[repr(C)]
pub struct InfoState {
    p: [u8; 0x90],
    pub contexts: Contexts,
    q: [u8; 0x1330 - 0x90 - 80],
    pub names: Vec<Row>,
}
#[inline(never)]
pub fn resolve<'a>(registry: &'a Vec<Row>, name: &str) -> Result<&'a Row, InfoError> {
    if name.is_empty() {
        return Ok(registry.first().expect("main"));
    }
    for r in registry {
        if r.kind != i64::MIN && **r.schema == *name {
            return Ok(r);
        }
    }
    Err(InfoError::K156)
}
#[allow(dead_code)] // Read by the external collector.
enum Pairs<'a> {
    Tree(std::collections::btree_map::Iter<'a, u32, [u64; 8]>),
    Deque(std::collections::vec_deque::Iter<'a, Table>),
}

#[repr(C)]
pub struct Item([u64; 2], String, [u64; 3]);
type Universe = Vec<Item>;
type Value = (String, Vec<[u64; 2]>);
type Margins = Result<VecDeque<(u32, Value)>, BTreeMap<u32, Value>>;
#[repr(C)]
pub struct Response(Universe, Margins, u64);
#[cfg(not(collectors))]
type Markets<'a> = (
    std::iter::Enumerate<std::slice::Iter<'a, Market>>,
    &'a Row,
    &'a Row,
);
#[cfg(not(collectors))]
extern "Rust" {
    fn collect_markets(iter: &mut Markets) -> Universe;
    fn collect_margins(iter: &mut Pairs) -> Margins;
    fn classify(classes: &u64, token: u64) -> u8;
}
#[cfg(not(collectors))]
#[inline(never)]
unsafe fn universe(iter: &mut Markets) -> Universe {
    collect_markets(iter)
}
#[cfg(not(collectors))]
#[inline(never)]
unsafe fn margins(iter: Pairs) -> Margins {
    let mut iter = iter;
    collect_margins(&mut iter)
}
#[cfg(collectors)]
include!("collectors.rs");
#[inline(never)]
/// # Safety
/// All external operations must respect the Rust ABI and return
/// owned values of the modeled layouts. The classifier must accept
/// the state prefix at +72. None of these operations are linked here.
pub unsafe fn project(row: &Row, context: &Contexts) -> Response {
    #[cfg(not(collectors))]
    let mut it = (row.markets.iter().enumerate(), row, row);
    #[cfg(not(collectors))]
    let u = universe(&mut it);
    #[cfg(collectors)]
    let meta = row;
    #[cfg(collectors)]
    let u = universe(
        row.markets
            .iter()
            .enumerate()
            .map(|(i, market)| item(row.dex * 10000 + i as u64, market.clone(), meta)),
    );
    // Stage the iterator in an Option across the join. Its discriminator
    // is eliminated by rustc. This is a code generation hypothesis.
    let m = margins(
        Some(match &row.tables {
            Ok(q) => Pairs::Deque(q.iter()),
            Err(t) => Pairs::Tree(t.iter()),
        })
        .unwrap(),
    );
    let token = row.token;
    classify(&context.classes, token);
    Response(u, m, token)
}

const _: () = {
    use std::mem::{align_of, offset_of, size_of};
    assert!(size_of::<Row>() == 0x510);
    assert!(offset_of!(Row, tables) == 0x30 && offset_of!(Row, token) == 0x58);
    assert!(offset_of!(Row, kind) == 0x378 && offset_of!(Row, schema) == 0x4a0);
    assert!(offset_of!(InfoState, contexts) == 0x90 && offset_of!(InfoState, names) == 0x1330);
    assert!(offset_of!(Contexts, classes) == 72);
    assert!(size_of::<Market>() == 32 && offset_of!(Market, id) == 24);
    assert!(size_of::<Pairs>() == 72 && offset_of!(Row, dex) == 0x50);
    assert!(size_of::<Table>() == 72 && size_of::<(u32, Value)>() == 56);

    assert!(size_of::<Item>() == 64 && offset_of!(Item, 1) == 16);
    assert!(size_of::<Response>() == 64 && offset_of!(Response, 2) == 56);
    assert!(
        size_of::<Result<Response, InfoError>>() == 112
            && align_of::<Result<Response, InfoError>>() == 16
    );
};
