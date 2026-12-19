//! The user checks node #115 applies to a decoded CoreWriter action before pushing it
//! (`0x38c01c4..0x38c0245` in the parser `0x38bf120`). Evidence and interpreted cases:
//! `research/work-items/RE-011-i3918-corewriter-user-gate`.
//!
//! The parser context fields are copies of `Exchange` fields (`0x2c712c0..0x2c71310`, copied by the block
//! builder `0x29a6b90` at `0x29a6cfb..0x29a6d3a`): `ctx+0x40` = `+0x4018` `multi_sig_tracker`, `ctx+0x38` =
//! `+0x968` `locus.ust`, `ctx+0x28` = `+0xa18` `locus.vlt` (state-encoder names from
//! `RE-009-state-encoder-layout-115`).

/// Why a decoded action is dropped. The checks run in this order and stop at the first refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoreWriterUserRefusal {
    /// `0x3bf1e20(multi_sig_tracker, user)` returned a row (`0x38c01f0`: `test rax, rax; jne`).
    MultiSigUser,
    /// `0x46dc450(locus.ust, user)` found no user state (`0x38c020a`: `test al, al; je`).
    UnknownUser,
    /// `0x3cb1c20(locus.vlt, user)` found a vault (`0x38c0243`: `test al, al; jne`).
    VaultUser,
}

/// Lookups of the CoreWriter caller (the emitting EVM sender, topic 1) in the three `Exchange` maps.
pub trait CoreWriterUserState {
    fn is_multi_sig(&self, user: &[u8; 20]) -> bool;
    fn has_user_state(&self, user: &[u8; 20]) -> bool;
    fn is_vault(&self, user: &[u8; 20]) -> bool;
}

/// `Ok(())` when #115 pushes the action, otherwise the first failing check. A refused action is dropped
/// (`0x38f74f0`) and nothing is pushed; the log is not reported anywhere else by the parser.
pub fn core_writer_user_gate(
    state: &(impl CoreWriterUserState + ?Sized),
    user: &[u8; 20],
) -> Result<(), CoreWriterUserRefusal> {
    if state.is_multi_sig(user) {
        return Err(CoreWriterUserRefusal::MultiSigUser);
    }
    if !state.has_user_state(user) {
        return Err(CoreWriterUserRefusal::UnknownUser);
    }
    if state.is_vault(user) {
        return Err(CoreWriterUserRefusal::VaultUser);
    }
    Ok(())
}

/// SipHash-1-3 (one compression round per 8-byte word, three finalisation rounds) keyed by `k0`, `k1`: the hasher
/// `0x4717440` runs over a user (`exchange.locus.ust` keys `+0x38`/`+0x40`; one 20-byte write through `0x45927a0`,
/// no length prefix). Written from the SipHash paper; with keys `(0, 0)` it equals Rust std's `DefaultHasher::new()`.
pub fn sip13(k0: u64, k1: u64, data: &[u8]) -> u64 {
    let mut v = [
        k0 ^ 0x736f_6d65_7073_6575,
        k1 ^ 0x646f_7261_6e64_6f6d,
        k0 ^ 0x6c79_6765_6e65_7261,
        k1 ^ 0x7465_6462_7974_6573,
    ];
    fn round(v: &mut [u64; 4]) {
        v[0] = v[0].wrapping_add(v[1]);
        v[1] = v[1].rotate_left(13) ^ v[0];
        v[0] = v[0].rotate_left(32);
        v[2] = v[2].wrapping_add(v[3]);
        v[3] = v[3].rotate_left(16) ^ v[2];
        v[0] = v[0].wrapping_add(v[3]);
        v[3] = v[3].rotate_left(21) ^ v[0];
        v[2] = v[2].wrapping_add(v[1]);
        v[1] = v[1].rotate_left(17) ^ v[2];
        v[2] = v[2].rotate_left(32);
    }
    let mut words = data.chunks_exact(8);
    for word in &mut words {
        let m = u64::from_le_bytes(word.try_into().unwrap());
        v[3] ^= m;
        round(&mut v);
        v[0] ^= m;
    }
    let mut tail = [0u8; 8];
    tail[..words.remainder().len()].copy_from_slice(words.remainder());
    let b = (data.len() as u64) << 56 | u64::from_le_bytes(tail);
    v[3] ^= b;
    round(&mut v);
    v[0] ^= b;
    v[2] ^= 0xff;
    for _ in 0..3 {
        round(&mut v);
    }
    v[0] ^ v[1] ^ v[2] ^ v[3]
}

/// `exchange.locus.ust` as `0x46dc450` reads it: an index map whose entries (0x60 bytes, key at `+0x48`) are
/// reached through a table of entry indices. `ctrl` holds `slots.len() + 16` control bytes (`0xff` empty, `0x80`
/// removed, else the top 7 bits of the hash); `slots[i]` is the entry index stored for bucket `i`.
#[derive(Clone, Debug, Default)]
pub struct UserStateIndex {
    pub k0: u64,
    pub k1: u64,
    pub ctrl: Vec<u8>,
    pub slots: Vec<usize>,
    pub keys: Vec<[u8; 20]>,
}

impl UserStateIndex {
    /// The entry index of `user`, as `0x46dc450` decides it: no entries, none (`0x46dc457`); one entry, a compare
    /// with that key (`0x46dc45f..0x46dc48b`); otherwise the hash `0x4717440` and the probe `0x3ed26e0`: start at
    /// `hash & mask`, read 16 control bytes, try the buckets whose byte equals `hash >> 57` in ascending order
    /// (a full 20-byte key compare, `0x3ed2769..0x3ed2793`), stop at a group holding an empty byte
    /// (`0x3ed27a0..0x3ed27aa`; removed bytes do not stop it), else advance by 16, 32, 48, ... buckets.
    pub fn find(&self, user: &[u8; 20]) -> Option<usize> {
        match self.keys.len() {
            0 => return None,
            1 => return (self.keys[0] == *user).then_some(0),
            _ => {}
        }
        let hash = sip13(self.k0, self.k1, user);
        let tag = (hash >> 57) as u8;
        let mask = self.slots.len() - 1;
        let (mut pos, mut stride) = (hash as usize & mask, 0);
        loop {
            let group = &self.ctrl[pos..pos + 16];
            for (j, &byte) in group.iter().enumerate() {
                if byte == tag {
                    // An index past the entries panics in #115 (`0x3ed2756`); indexing panics here too.
                    let index = self.slots[(pos + j) & mask];
                    if self.keys[index] == *user {
                        return Some(index);
                    }
                }
            }
            if group.contains(&0xff) {
                return None;
            }
            stride += 16;
            pos = (pos + stride) & mask;
        }
    }

    /// `0x46dc450`: whether `user` has a user state (the second CoreWriter user check).
    pub fn contains(&self, user: &[u8; 20]) -> bool {
        self.find(user).is_some()
    }
}
