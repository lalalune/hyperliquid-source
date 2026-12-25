//! Signer checks of a signed upload, read from node #115 0x14c2d90, 0x1506e40 and 0x1507680. MIT.
//! Compiled only. `has_quorum` equals 0x14c2d90, `first_quorum` 0x1506e40 and `second_quorum` 0x1507680.
use anyhow::anyhow;
use base::{Address, Chain, Hash, Limited, Signature, Signer, is_listed, listed, program, warn_to_stderr};
use chrono::format::{DelayedFormat, StrftimeItems};
use std::{collections::BTreeSet, hint::black_box};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn now() -> DelayedFormat<StrftimeItems<'static>> {
    chrono::Utc::now().naive_utc().format("%Y-%m-%dT%H:%M:%S%.3fZ")
}

macro_rules! line {
    ($print:ident, [$($n:ident),*], $($t:tt)*) => {
        $print!(
            "{} WARN >>> {} @@ {} @@ [n_failed_signatures: {:?}] @ [signature: {:?}]\n",
            now(), program(), Limited(format_args!($($t)*)), $(Limited(&$n)),*
        )
    };
}
macro_rules! warn {
    ($($t:tt)*) => {
        line!(println, $($t)*);
        if warn_to_stderr() {
            line!(eprintln, $($t)*);
        }
    };
}

/// Recovers one signer and rejects it when it is not listed.
fn voter(signature: &Signature, hash: Hash, listed: &impl Fn(Address) -> bool) -> anyhow::Result<Address> {
    let voter = base::recover(signature, hash)?;
    if !listed(voter) { return Err(anyhow!("invalid voter: {voter}")); }
    Ok(voter)
}

/// Collects the listed signers, logs the number of failures with the first one, and passes the signers on.
fn check(
    signatures: &[Signature],
    hash: Hash,
    listed: impl Fn(Address) -> bool,
    enough: &impl Fn(BTreeSet<Address>) -> bool,
) -> bool {
    let mut voters = BTreeSet::new();
    let mut n_failed_signatures = 0usize;
    let mut first_error = None;
    for signature in signatures {
        match voter(signature, hash, &listed) {
            Ok(voter) => { voters.insert(voter); }
            Err(error) => {
                let is_first = first_error.is_none();
                n_failed_signatures = n_failed_signatures.saturating_add(1);
                if is_first {
                    first_error = Some((error, signature));
                } else {
                    drop(error);
                }
            }
        }
    }
    if let Some((error, signature)) = first_error {
        warn!([n_failed_signatures, signature], "failed to recover voters, first error: {}", error);
    }
    enough(voters)
}

/// 0x1506e40: more than two thirds of the first list.
#[inline(never)]
fn first_quorum(chain: Chain, signatures: &[Signature], hash: Hash) -> bool {
    let listed = base::first_list(chain);
    check(
        signatures,
        hash,
        |voter| listed.contains(&voter),
        &|voters| voters.len() as u128 * 3 > listed.len() as u128 * 2,
    )
}

/// 0x14c2d90: at least the configured number of voters is in the second list.
#[inline(never)]
fn has_quorum(chain: Chain, voters: &BTreeSet<Signer>) -> bool {
    let listed = &**listed(chain);
    let contains = |voter: Signer| listed.signers.contains(&voter);
    let n = voters.iter().filter(|voter| contains(**voter)).count();
    n >= listed.needed
}

/// 0x1507680: the second list has to contain enough of them.
#[inline(never)]
fn second_quorum(chain: Chain, signatures: &[Signature], hash: Hash) -> bool {
    check(
        signatures,
        hash,
        |voter| is_listed(chain, Signer(voter)),
        &|voters| has_quorum(chain, &voters.into_iter().map(Signer).collect()),
    )
}

fn main() {
    black_box((first_quorum as *const (), second_quorum as *const (), has_quorum as *const ()));
    // The node has other users of this function in the same unit, so it stays a function.
    black_box(anyhow::__private::format_err as fn(std::fmt::Arguments<'_>) -> _);
}
