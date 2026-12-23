//! Signer checks of a signed upload, read from node #115 0x14c2d90, 0x1506e40 and 0x1507680. MIT.
//! Compiled only. `has_quorum` equals 0x14c2d90. The two callers are close but not equal, see the README.
use anyhow::anyhow;
use base::{Address, Chain, Hash, LISTED, Limited, Listed, MAINNET_LISTED, Signature, Signer};
use chrono::format::{DelayedFormat, StrftimeItems};
use std::{collections::BTreeSet, hint::black_box, sync::LazyLock};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Stands for 0x15689d0.
static PROGRAM: LazyLock<String> = LazyLock::new(|| black_box(String::new as fn() -> String)());

fn program() -> &'static str { PROGRAM.as_str() }

fn now() -> DelayedFormat<StrftimeItems<'static>> {
    chrono::Utc::now().naive_utc().format("%Y-%m-%dT%H:%M:%S%.3fZ")
}

macro_rules! warn {
    ([$($n:ident),*], $($t:tt)*) => {
        println!(
            "{} WARN >>> {} @@ {} @@ [n_failed_signatures: {:?}] @ [signature: {:?}]\n",
            now(), program(), Limited(format_args!($($t)*)), $(Limited(&$n)),*
        )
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
    enough: impl FnOnce(BTreeSet<Address>) -> bool,
) -> bool {
    let mut voters = BTreeSet::new();
    let mut n_failed_signatures = 0usize;
    let mut first_error = None;
    for signature in signatures {
        match voter(signature, hash, &listed) {
            Ok(voter) => { voters.insert(voter); }
            Err(error) => {
                n_failed_signatures = n_failed_signatures.saturating_add(1);
                first_error = match first_error.take() {
                    None => Some((error, signature)),
                    first => {
                        drop(error);
                        first
                    }
                };
            }
        }
    }
    if let Some((error, signature)) = first_error {
        warn!([n_failed_signatures, signature], "failed to recover voters, first error: {}", error);
    }
    enough(voters)
}

/// Stands for 0x1506e40: more than two thirds of the first list.
#[inline(never)]
fn first_quorum(chain: Chain, signatures: &[Signature], hash: Hash) -> bool {
    let listed = base::first_list(chain);
    check(
        signatures,
        hash,
        |voter| listed.contains(&voter),
        |voters| voters.len() as u128 * 3 > listed.len() as u128 * 2,
    )
}

fn listed(chain: Chain) -> &'static LazyLock<Listed> {
    match chain {
        Chain::Mainnet => &MAINNET_LISTED,
        _ => &LISTED,
    }
}

/// 0x14c2d90: at least the configured number of voters is in the second list.
#[inline(never)]
fn has_quorum(chain: Chain, voters: &BTreeSet<Signer>) -> bool {
    let listed = &**listed(chain);
    let contains = |voter: Signer| listed.signers.contains(&voter);
    let n = voters.iter().filter(|voter| contains(**voter)).count();
    n >= listed.needed
}

/// Stands for 0x1507680.
#[inline(never)]
fn second_quorum(chain: Chain, signatures: &[Signature], hash: Hash) -> bool {
    let contains = |voter: Signer| listed(chain).signers.contains(&voter);
    check(
        signatures,
        hash,
        |voter| contains(Signer(voter)),
        |voters| has_quorum(chain, &voters.into_iter().map(Signer).collect()),
    )
}

fn main() {
    black_box((first_quorum as *const (), second_quorum as *const (), has_quorum as *const ()));
    // The node has other users of this function in the same unit, so it stays a function.
    black_box(anyhow::__private::format_err as fn(std::fmt::Arguments<'_>) -> _);
}
