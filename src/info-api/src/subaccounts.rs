//! Owned subAccounts response construction, node #115 reader 0x297acc0,
//! collector 0x234e4a0 and row constructor 0x2cfa630.
//!
//! This safe API assumes a stable snapshot and valid Rust strings. The backend
//! supplies the unresolved context/index and two state-producing helpers.
//! It does not reproduce native pointer layouts, allocator failure or wire errors.

pub type Address = [u8; 20];

/// Borrowed source records are 64 bytes in the target, with name at +0,
/// sub-account address at +24, and master address at +44.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceRow {
    pub name: String,
    pub sub_account_user: Address,
    pub master: Address,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Row<C, S> {
    pub name: String,
    pub sub_account_user: Address,
    pub master: Address,
    pub clearinghouse_state: C,
    pub spot_state: S,
}

pub struct Request {
    pub context_name: String,
    pub user: Address,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ReadError<E> {
    /// Corresponds to the reader's 0x158 branch; not a native error ABI.
    ContextNameTooLong,
    /// The context selector's non-success result is propagated unchanged.
    Context(E),
}

/// Calls borrow one snapshot. Implementations must preserve its consistency.
/// No default values are supplied for unresolved helper results.
pub trait Snapshot {
    type Context;
    type Error;
    type Clearinghouse;
    type Spot;

    /// 0x446af70, selected before the address lookup, including for empty rows.
    fn select_context(&self, name: &str) -> Result<Self::Context, Self::Error>;
    /// 0x4716880 on state +0x47c8. None is distinct from Some(&[]).
    fn rows(&self, user: &Address) -> Option<&[SourceRow]>;
    /// 0x2b91f90, with no preselected account (R8 = 0).
    fn clearinghouse(&self, context: &Self::Context, user: &Address) -> Self::Clearinghouse;
    /// 0x296a390; the subAccounts constructor always passes mode = true.
    fn spot(&self, user: &Address, mode: bool) -> Self::Spot;
}

/// Copy an owned response row, keeping the helper order seen at 0x2cfa6c8
/// and 0x2cfa6ef. Rust drops the copied name and any completed helper result
/// if a later helper unwinds; no partial row is published.
pub fn construct<B: Snapshot>(
    snapshot: &B,
    context: &B::Context,
    source: &SourceRow,
) -> Row<B::Clearinghouse, B::Spot> {
    let name = source.name.clone();
    let clearinghouse_state = snapshot.clearinghouse(context, &source.sub_account_user);
    let spot_state = snapshot.spot(&source.sub_account_user, true);
    Row {
        name,
        sub_account_user: source.sub_account_user,
        master: source.master,
        clearinghouse_state,
        spot_state,
    }
}

/// Consume the request and construct ordered, independent response rows.
/// The 100-byte bound applies to the context selector, not individual names.
/// Only successful helper returns are modeled; helpers may unwind normally.
pub fn read<B: Snapshot>(
    snapshot: &B,
    request: Request,
) -> Result<Option<Vec<Row<B::Clearinghouse, B::Spot>>>, ReadError<B::Error>> {
    if request.context_name.len() > 100 {
        return Err(ReadError::ContextNameTooLong);
    }
    let context = snapshot
        .select_context(&request.context_name)
        .map_err(ReadError::Context)?;
    Ok(snapshot.rows(&request.user).map(|rows| {
        let mut result = Vec::with_capacity(rows.len());
        for row in rows {
            result.push(construct(snapshot, &context, row));
        }
        result
    }))
}
