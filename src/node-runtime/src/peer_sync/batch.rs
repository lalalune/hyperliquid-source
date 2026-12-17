//! Client batches from #115 gossip. 0x5a818ca supplies the last round
//! published to execution. 0x4facd10 returns all accepted owners together.

use crate::gossip_rpc::wire::{
    self, Client, replay_parent_projection, replay_retained_parent_link,
};
use node115_certificate_caller::{
    Block, Decision, Parent, TimeoutRow, Timestamp, block_digest, decide,
};
use node115_nested_certificate_decision::{
    Certificate, Context, StakeSetProvider,
    keccak::keccak256,
    sigmap::{SigMap, SigRow, Signature},
    signer::SignaturePrimitives,
};
use std::collections::BTreeMap;

/// Validation failures, in the order tested by 0x4fadcc0. Errors from the
/// front end and the nested commit proof retain their original data.
#[derive(Debug, PartialEq, Eq)]
pub enum ClientBatchError<E> {
    Empty,
    UnexpectedCommitProof,
    ParentRound { found: u64, expected: u64 },
    ParentHash { found: [u8; 32], expected: [u8; 32] },
    SignedBlock(E),
    InvalidAttachment([u8; 32]),
    AttachmentHashes,
    MissingCommitProof,
    CommitProof(Decision<E>),
}

fn signature(value: &wire::Signature) -> Signature {
    let mut bytes = [0; 65];
    for (chunk, word) in bytes[..64].chunks_exact_mut(8).zip(value.limbs) {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    bytes[64] = value.recovery;
    bytes
}

/// The structural reader retains the wire rows. The native QC/TC
/// constructors keep the last row per signer, in address order.
fn quorum(value: &wire::QuorumCertificate) -> Certificate {
    let [version, round, f30, f38, f40] = value.fields;
    let votes: BTreeMap<_, _> = value
        .votes
        .iter()
        .map(|vote| (vote.signer, signature(&vote.signature)))
        .collect();
    let len = votes.len();
    let sigs = if len <= 64 {
        SigMap::Ring {
            rows: votes
                .into_iter()
                .map(|(key, sig)| SigRow { key, sig })
                .collect(),
            head: 0,
            len,
        }
    } else {
        SigMap::Tree(votes)
    };
    Certificate {
        sigs,
        pair: [version, round],
        f30,
        f38,
        f40,
        hash: value.hash,
    }
}

fn signing_block(header: &wire::Header) -> Block {
    let time = header.timestamp;
    let packed = u64::from(time.packed_date) | (u64::from(time.second_of_day) << 32);
    let parent = match &header.parent {
        wire::Parent::QuorumCertificate(qc) => Parent::Simple(quorum(qc)),
        wire::Parent::Timeout {
            certificate,
            quorum_certificate,
        } => {
            let votes: BTreeMap<_, _> = certificate
                .votes
                .iter()
                .map(|vote| (vote.signer, vote))
                .collect();
            Parent::Composite {
                primary: quorum(&certificate.quorum_certificate),
                round: certificate.field,
                timeout_rows: votes
                    .into_iter()
                    .map(|(key, vote)| TimeoutRow {
                        key,
                        value: vote.field,
                        signature: signature(&vote.signature),
                    })
                    .collect(),
                optional: quorum_certificate.as_ref().map(quorum),
            }
        }
    };
    Block {
        address: header.address,
        hashes: header.hashes.clone(),
        timestamp: Timestamp::from_packed_calendar(packed, time.nanoseconds),
        parent,
    }
}

/// Verify a complete batch of structurally decoded Clients. The supplied
/// signed-block front end must check the proposer, signature and block rules
/// against the same execution snapshot as the certificate verifier.
/// No predecessor digest is supplied for the first row.
pub fn verify_client_batch<E>(
    clients: &[Client],
    last_send_round: u64,
    context: &Context,
    stakes: &impl StakeSetProvider,
    primitives: &impl SignaturePrimitives,
    mut verify_block: impl FnMut(&Block, &Signature, &Context) -> Result<(), E>,
) -> Result<(), ClientBatchError<E>> {
    use ClientBatchError::*;
    if clients.is_empty() {
        return Err(Empty);
    }
    let mut expected_round = last_send_round;
    let mut predecessor = None;
    for (i, client) in clients.iter().enumerate() {
        let last = i + 1 == clients.len();
        let block = &client.block;
        if !last && block.commit_proof.is_some() {
            return Err(UnexpectedCommitProof);
        }
        let parent = &block.header.parent;
        let link = replay_retained_parent_link(parent);
        if link.identity != expected_round {
            return Err(ParentRound {
                found: link.identity,
                expected: expected_round,
            });
        }
        if let Some(expected) = predecessor
            && link.predecessor != expected
        {
            return Err(ParentHash {
                found: link.predecessor,
                expected,
            });
        }

        let signed = signing_block(&block.header);
        verify_block(&signed, &signature(&block.signature), context).map_err(SignedBlock)?;

        // 0x4fade30 hashes the raw payloads before 0x4fadfc2 checks
        // length and ordered equality with the signed header vector.
        for attachment in &client.attachments {
            if keccak256(&attachment.bytes) != attachment.hash {
                return Err(InvalidAttachment(attachment.hash));
            }
        }
        if !client
            .attachments
            .iter()
            .map(|row| &row.hash)
            .eq(signed.hashes.iter())
        {
            return Err(AttachmentHashes);
        }

        expected_round = replay_parent_projection(parent).successor;
        if last {
            let proof = block.commit_proof.as_ref().ok_or(MissingCommitProof)?;
            // 0x4fae0f1 passes the already incremented block round.
            let verdict = decide(
                &signing_block(&proof.header),
                &quorum(&proof.quorum_certificate),
                context,
                block_digest(&signed),
                expected_round,
                |child, _, ctx| verify_block(child, &signature(&proof.signature), ctx),
                stakes,
                primitives,
            );
            if !matches!(verdict, Decision::Continue) {
                return Err(CommitProof(verdict));
            }
        } else {
            predecessor = Some(block_digest(&signed));
        }
    }
    Ok(())
}
