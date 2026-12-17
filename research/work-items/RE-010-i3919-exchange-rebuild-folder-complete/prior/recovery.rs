//! Independent MIT reconstruction of the complete serial folder at 0x3914040.
//! The settlement call remains an external Rust-ABI contract. No captured code
//! is linked or executed. Account state is opaque except for cross word +0x48.
//! Target-shaped objects must be valid owned Rust values, not arbitrary bytes.
use std::collections::BTreeSet;
pub type Address = [u8; 20];
#[repr(C)]
pub struct Account {
    pub state: [u64; 16],
    pub user: Address,
}
#[repr(C)]
pub struct Record {
    pub fields: [u64; 5],
    pub user: Address,
    pub time: [u32; 3],
}
#[repr(C)]
pub struct Largest {
    pub asset: u64,
    pub notional: u64,
    pub user: Address,
}
#[repr(u64)]
pub enum Summary {
    Absent,
    Present(Largest),
}
#[repr(C)]
pub struct Settlement {
    pub records: Vec<Record>,
    pub total: i64,
    pub largest: Summary,
}
#[repr(C)]
pub struct Row {
    pub user: Address,
    pub result: Settlement,
}
#[repr(C)]
pub struct Context<'a> {
    pub selected: &'a BTreeSet<Address>,
    pub all: &'a bool,
    pub time: &'a [u32; 3],
    pub rates: *const u8,
    pub prices: *const u8,
}
#[repr(C)]
pub struct Operation<'a> {
    pub context: &'a Context<'a>,
}
#[repr(C)]
pub struct Folder<'a> {
    pub rows: Vec<Row>,
    pub operation: &'a Operation<'a>,
    pub carried: usize,
}
extern "Rust" {
    fn funding_settle(
        account: *mut Account,
        time: &[u32; 3],
        user: &Address,
        rates: *const u8,
        cross: *mut u64,
        prices: *const u8,
    ) -> Option<Settlement>;
}
/// # Safety
/// `rates` and `prices` must satisfy the external settlement helper's contract.
/// The helper must preserve account object validity and return valid owned values.
/// It may unwind; Rust ownership releases pending and previously collected rows.
#[no_mangle]
pub unsafe fn funding_collect<'a>(accounts: &mut [Account], folder: Folder<'a>) -> Folder<'a> {
    let Folder {
        rows,
        operation,
        carried,
    } = folder;
    let rows = accounts
        .iter_mut()
        .filter_map(|account| {
            let context = operation.context;
            let user = account.user;
            if !*context.all && !context.selected.contains(&user) {
                return None;
            }
            let time = *context.time;
            let result = unsafe {
                funding_settle(
                    account,
                    &time,
                    &user,
                    context.rates,
                    &mut account.state[9],
                    context.prices,
                )
            };
            result.map(|result| Row {
                user: account.user,
                result,
            })
        })
        .fold(rows, |mut rows, row| {
            rows.push(row);
            rows
        });
    Folder {
        rows,
        operation,
        carried,
    }
}
