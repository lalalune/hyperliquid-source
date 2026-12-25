//! Validators with real secp256k1 test keys, and chains of blocks that they sign.

use std::collections::{BTreeMap, BTreeSet};

use hl_node::client_block_sync::{client_block_digest, consensus_sig_to_wire};
use node_runtime::peer_sync::{NvExecution, NvProposers};
use node115_client_block_success::{
    AdmittedTimestamp, Attachment, Block, Client, CommitProof, Header, Parent, QuorumCertificate,
    QuorumVote, Signature as WireSignature, TimeoutVote, admit_timestamp,
};
use node115_consensus::nested_certificate::{
    digest::digest as vote_digest,
    history::{Rounds, StakeHistory},
    keccak::keccak256,
    signer::VoteFrame,
    stake::{StakeMap, StakeSet},
};
use node115_consensus::{BlockProposerProvider, Context, TimeoutSigningPayload};
use secp256k1::{Message, PublicKey, Secp256k1, SecretKey};

pub const BASE_UNIX_SECS: i64 = 1_735_689_600; // 2025-01-01T00:00:00Z

/// Deterministic test validator identity with real secp256k1 signing capability.
#[derive(Clone)]
pub struct TestValidator {
    secret: SecretKey,
    pub address: [u8; 20],
    pub stake: u64,
}

impl TestValidator {
    pub fn from_seed(seed_byte: u8, stake: u64) -> Self {
        let secp = Secp256k1::new();
        let secret = SecretKey::from_slice(&[seed_byte; 32]).expect("valid test secp256k1 key");
        let pubkey = PublicKey::from_secret_key(&secp, &secret);
        let uncompressed = pubkey.serialize_uncompressed();
        let digest = keccak256(&uncompressed[1..]);
        let mut address = [0u8; 20];
        address.copy_from_slice(&digest[12..32]);
        Self {
            secret,
            address,
            stake,
        }
    }

    /// Sign `digest` producing the exact `#115` 65-byte little-endian `(r_le, s_le, v)` layout
    /// recovered by `0x1536a90` (`node115-nested-certificate-decision::recover`).
    pub fn sign_digest_wire(&self, digest: &[u8; 32]) -> WireSignature {
        let secp = Secp256k1::signing_only();
        let (rec_id, compact) = secp
            .sign_ecdsa_recoverable(&Message::from_digest(*digest), &self.secret)
            .serialize_compact();
        let mut sig = [0u8; 65];
        for i in 0..32 {
            sig[i] = compact[31 - i];
            sig[32 + i] = compact[63 - i];
        }
        sig[64] = 27 + (rec_id.to_i32() as u8);
        consensus_sig_to_wire(&sig)
    }

    pub fn sign_block(&self, header: &Header) -> WireSignature {
        let digest = client_block_digest(header);
        self.sign_digest_wire(&digest)
    }

    pub fn sign_vote(
        &self,
        pair: [u64; 2],
        f30: u64,
        f38: u64,
        f40: u64,
        hash: [u8; 32],
    ) -> QuorumVote {
        let frame = VoteFrame {
            hash,
            pair,
            f30,
            f38,
            f40,
            signer: self.address,
        };
        let digest = vote_digest(&frame);
        QuorumVote {
            signer: self.address,
            signature: self.sign_digest_wire(&digest),
        }
    }

    #[allow(dead_code)] // Not every test binary has a timeout.
    pub fn sign_timeout(
        &self,
        pair: [u64; 2],
        timeout_round: u64,
        high_qc_round: u64,
    ) -> TimeoutVote {
        let payload = TimeoutSigningPayload {
            signer: self.address,
            hardfork_version: pair[0],
            hardfork_round: pair[1],
            timeout_round,
            high_qc_round,
        };
        let encoded = payload
            .encode_signing_bytes()
            .expect("timeout signing bytes");
        let mut preimage = Vec::with_capacity(29 + encoded.len());
        preimage.extend_from_slice(b"Hyperliquid Consensus Payload");
        preimage.extend_from_slice(&encoded);
        let digest = keccak256(&preimage);
        TimeoutVote {
            signer: self.address,
            field: high_qc_round,
            signature: self.sign_digest_wire(&digest),
        }
    }
}

pub struct TestCluster {
    pub pair: [u64; 2],
    pub quorum_fraction: f64,
    pub validators: Vec<TestValidator>,
    /// Proposers besides the staked ones.
    pub extra_members: BTreeSet<[u8; 20]>,
}

impl TestCluster {
    pub fn four_equal() -> Self {
        Self::with_stakes(
            &[(0x11, 25), (0x22, 25), (0x33, 25), (0x44, 25)],
            [1, 0],
            0.6,
        )
    }

    pub fn with_stakes(specs: &[(u8, u64)], pair: [u64; 2], quorum_fraction: f64) -> Self {
        let mut validators: Vec<TestValidator> = specs
            .iter()
            .map(|&(seed, stake)| TestValidator::from_seed(seed, stake))
            .collect();
        validators.sort_by_key(|v| v.address);
        Self {
            pair,
            quorum_fraction,
            validators,
            extra_members: BTreeSet::new(),
        }
    }

    pub fn execution(&self) -> NvExecution<NvProposers> {
        let stake_set = StakeSet {
            stakes: StakeMap::tree(self.validators.iter().map(|v| (v.address, v.stake))),
            validators: self.validators.iter().map(|v| v.address).collect(),
            validator_count: self.validators.len() as u64,
        };
        let mut jailed = BTreeMap::new();
        jailed.insert(self.pair[1], BTreeSet::new());
        NvExecution {
            context: Context {
                pair: self.pair,
                quorum_fraction_bits: self.quorum_fraction.to_bits(),
            },
            history: StakeHistory::new(
                Rounds::tree([(self.pair[1], stake_set)]),
                self.pair[1],
                self.pair[1],
                0,
            ),
            proposers: NvProposers {
                jailed,
                base: self.pair[1],
                extra_members: self.extra_members.clone(),
            },
        }
    }

    pub fn scheduled_proposer(&self, block_round: u64, stake_round: u64) -> &TestValidator {
        let state = self.execution();
        let addr = hl_node::gossip::ExecutionProposers(&state)
            .proposer_for_block(block_round, stake_round)
            .expect("scheduled proposer");
        self.validators
            .iter()
            .find(|v| v.address == addr)
            .expect("proposer in cluster")
    }

    pub fn genesis_qc(&self) -> QuorumCertificate {
        QuorumCertificate {
            fields: [
                self.pair[0],
                self.pair[1],
                self.pair[1],
                self.pair[1],
                self.pair[1],
            ],
            hash: [0u8; 32],
            votes: Vec::new(),
        }
    }

    pub fn make_qc(
        &self,
        f30: u64,
        f38: u64,
        f40: u64,
        hash: [u8; 32],
        voter_indices: &[usize],
    ) -> QuorumCertificate {
        let votes = voter_indices
            .iter()
            .map(|&idx| self.validators[idx].sign_vote(self.pair, f30, f38, f40, hash))
            .collect();
        QuorumCertificate {
            fields: [self.pair[0], self.pair[1], f30, f38, f40],
            hash,
            votes,
        }
    }

    pub fn timestamp(&self, round: u64) -> AdmittedTimestamp {
        admit_timestamp(BASE_UNIX_SECS + (round as i64), 0).expect("valid timestamp")
    }

    pub fn build_block(
        &self,
        parent: Parent,
        block_round: u64,
        stake_round: u64,
        attachments: Vec<Vec<u8>>,
    ) -> Client {
        let proposer = self.scheduled_proposer(block_round, stake_round);
        let attachment_rows: Vec<Attachment> = attachments
            .into_iter()
            .map(|bytes| Attachment {
                hash: keccak256(&bytes),
                bytes,
            })
            .collect();
        let header = Header {
            address: proposer.address,
            hashes: attachment_rows.iter().map(|a| a.hash).collect(),
            timestamp: self.timestamp(block_round),
            parent,
        };
        let signature = proposer.sign_block(&header);
        Client {
            block: Block {
                signature,
                header,
                commit_proof: None,
            },
            attachments: attachment_rows,
        }
    }

    pub fn attach_commit_proof(
        &self,
        client: &mut Client,
        block_round: u64,
        parent_round: u64,
        stake_round: u64,
        voter_indices: &[usize],
    ) -> QuorumCertificate {
        let block_hash = client_block_digest(&client.block.header);
        let qc_for_block = self.make_qc(
            block_round,
            parent_round,
            stake_round,
            block_hash,
            voter_indices,
        );
        let child_round = block_round + 1;
        let child_proposer = self.scheduled_proposer(child_round, stake_round);
        let child_header = Header {
            address: child_proposer.address,
            hashes: Vec::new(),
            timestamp: self.timestamp(child_round),
            parent: Parent::QuorumCertificate(qc_for_block.clone()),
        };
        let child_sig = child_proposer.sign_block(&child_header);
        let child_hash = client_block_digest(&child_header);
        let commit_qc = self.make_qc(
            child_round,
            block_round,
            stake_round,
            child_hash,
            voter_indices,
        );
        client.block.commit_proof = Some(CommitProof {
            signature: child_sig,
            header: child_header,
            quorum_certificate: commit_qc,
        });
        qc_for_block
    }

    /// Build a valid chain of `count` consecutive QC blocks starting after `(start_qc, start_round)`.
    /// Returns `(clients, final_block_qc)` where `final_block_qc` certifies the last block in `clients`.
    pub fn build_qc_chain(
        &self,
        start_qc: QuorumCertificate,
        payloads: Vec<Vec<Vec<u8>>>,
        voter_indices: &[usize],
    ) -> (Vec<Client>, QuorumCertificate) {
        assert!(!payloads.is_empty());
        let stake_round = self.pair[1];
        let mut parent_qc = start_qc;
        let mut clients = Vec::with_capacity(payloads.len());
        let total = payloads.len();
        let mut last_qc = None;
        for (i, attachments) in payloads.into_iter().enumerate() {
            let parent_round = parent_qc.fields[2];
            let block_round = parent_round + 1;
            let mut client = self.build_block(
                Parent::QuorumCertificate(parent_qc),
                block_round,
                stake_round,
                attachments,
            );
            if i + 1 == total {
                let final_qc = self.attach_commit_proof(
                    &mut client,
                    block_round,
                    parent_round,
                    stake_round,
                    voter_indices,
                );
                parent_qc = final_qc.clone();
                last_qc = Some(final_qc);
            } else {
                let hash = client_block_digest(&client.block.header);
                parent_qc =
                    self.make_qc(block_round, parent_round, stake_round, hash, voter_indices);
            }
            clients.push(client);
        }
        (clients, last_qc.expect("final qc"))
    }
}
