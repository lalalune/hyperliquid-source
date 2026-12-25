//! INFERRED #115 RE-012-peer-ingress. Reassemble the original state
//! greeting from the private startup directory. Neither its name nor
//! receipt.json establishes the height, signatures or state digest.
use super::{MAX_STATE_BYTES, policy, quorum};
use bincode_fork::{ByteVec, decode_from_slice, standard};
use global_constants::ChainName;
use hl_node::loopback_sync::ingress::NamedVerifier;
use net_utils::{AbciStreamGreeting, GreetingHash};
use node_runtime::EvmCheckpointHome;
use node115_abci::state::state_file::read_state_file;
use std::{
    fs::File,
    io::{self, Read},
    path::Path,
};

fn read_input(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let file = File::open(path)?;
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(io::Error::other("oversize saved state greeting"));
    }
    Ok(bytes)
}

pub(super) fn greeting(dir: &Path, limit: u64) -> io::Result<AbciStreamGreeting> {
    let limit = limit.min(MAX_STATE_BYTES);
    let proof = read_input(&dir.join("greeting_hash.bin"), limit)?;
    let (hash, used) =
        decode_from_slice::<GreetingHash>(&proof, standard().with_limit_bytes(limit))
            .map_err(io::Error::other)?;
    if used != proof.len() {
        return Err(io::Error::other("trailing bytes in greeting_hash.bin"));
    }
    drop(proof);
    let bytes = read_input(&dir.join("state.rmp"), limit - used as u64)?;
    // Extract only the vote height here. After admission the full named
    // decoder, paired root and release checks all see the same byte buffer.
    let height = read_state_file(&bytes)
        .map_err(io::Error::other)?
        .exchange_status_clocks()
        .ok_or_else(|| io::Error::other("missing startup state height"))?
        .height;
    Ok(AbciStreamGreeting::Kind0 {
        blob: ByteVec(bytes),
        height,
        hash: Box::new(hash),
    })
}

pub(in crate::observe) fn resume(
    chain: ChainName,
    dir: &Path,
    parent: Option<[u8; 32]>,
    pin: Option<[u8; 32]>,
    remote: bool,
    release: u64,
    state_limit: u64,
    replay: Option<[u8; 32]>,
) -> io::Result<NamedVerifier> {
    if !matches!(chain, ChainName::Testnet | ChainName::Mainnet) {
        return Err(io::Error::other(
            "signed startup requires Testnet or Mainnet",
        ));
    }
    let reply = greeting(dir, state_limit)?;
    let selector = chain.into();
    let policy = match &reply {
        AbciStreamGreeting::Kind0 { hash, .. }
            if matches!(hash.as_ref(), GreetingHash::Maps { .. }) =>
        {
            policy::load(selector, remote).map_err(io::Error::other)?
        }
        _ => None,
    };
    let curve = &node115_consensus::verification_primitives().curve;
    let admitted =
        EvmCheckpointHome::admit_state_reply(reply, quorum(selector, curve, policy.as_ref()))
            .map_err(io::Error::other)?;
    from_admitted(chain, dir, admitted, parent, pin, release, replay)
}

// INFERRED #115 RE-012-peer-ingress. The fresh path already checked the
// linked hash and both quorums on the wire. Reuse those bytes, including
// the authorized root. Restart must independently re-admit its saved proof.
pub(super) fn from_admitted(
    chain: ChainName,
    dir: &Path,
    admitted: node_runtime::connections::AdmittedState,
    parent: Option<[u8; 32]>,
    pin: Option<[u8; 32]>,
    release: u64,
    replay: Option<[u8; 32]>,
) -> io::Result<NamedVerifier> {
    let height = admitted.height;
    let verifier =
        NamedVerifier::from_admitted_with_replay(chain, dir, admitted, parent, pin, release, replay)?;
    let expected = verifier
        .matched_evm_hashes()
        .ok_or_else(|| io::Error::other("missing EVM records from paired root"))?;
    check_database(dir, height, expected)?;
    Ok(verifier)
}

pub(super) fn check_database(
    dir: &Path,
    height: u64,
    expected: &node115_abci::lt_hash::LtHashes,
) -> io::Result<()> {
    let actual = super::persisted_hashes(dir, height)
        .map_err(|e| io::Error::other(format!("cannot read EVM checkpoint at {height}: {e}")))?;
    if &actual != expected {
        return Err(io::Error::other(
            "persisted EVM rows disagree with the paired checkpoint",
        ));
    }
    Ok(())
}
