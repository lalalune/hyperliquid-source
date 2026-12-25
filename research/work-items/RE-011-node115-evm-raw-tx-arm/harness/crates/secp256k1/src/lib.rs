//! MIT. Stand-in with the part of the `secp256k1` 0.30 interface that alloy-consensus uses. It exists so that the
//! callers compile without the C library. Every operation is an undefined external symbol; nothing here is compared.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Error(pub u32);

pub struct Message([u8; 32]);
pub struct PublicKey([u8; 64]);
pub struct SecretKey([u8; 32]);
pub struct Context(());

pub static SECP256K1: &Context = &Context(());

extern "C" {
    fn standin_secp256k1(op: u32, out: *mut u8, a: *const u8, b: *const u8, c: *const u8) -> u32;
}

fn call(op: u32, out: &mut [u8], a: &[u8], b: &[u8], c: &[u8]) -> Result<(), Error> {
    match unsafe { standin_secp256k1(op, out.as_mut_ptr(), a.as_ptr(), b.as_ptr(), c.as_ptr()) } {
        1 => Ok(()),
        code => Err(Error(code)),
    }
}

impl Message {
    pub fn from_digest(digest: [u8; 32]) -> Self {
        Self(digest)
    }
}

impl PublicKey {
    pub fn from_slice(data: &[u8]) -> Result<Self, Error> {
        let mut key = [0; 64];
        call(0, &mut key, data, &[], &[]).map(|()| Self(key))
    }
    pub fn serialize_uncompressed(&self) -> [u8; 65] {
        let mut out = [4; 65];
        out[1..].copy_from_slice(&self.0);
        out
    }
}

impl SecretKey {
    pub fn from_slice(data: &[u8]) -> Result<Self, Error> {
        let mut key = [0; 32];
        call(1, &mut key, data, &[], &[]).map(|()| Self(key))
    }
}

impl Context {
    pub fn recover_ecdsa(&self, msg: &Message, sig: &ecdsa::RecoverableSignature) -> Result<PublicKey, Error> {
        let mut key = [0; 64];
        call(2, &mut key, &msg.0, &sig.0, &[]).map(|()| PublicKey(key))
    }
    pub fn verify_ecdsa(&self, msg: &Message, sig: &ecdsa::Signature, key: &PublicKey) -> Result<(), Error> {
        call(3, &mut [], &msg.0, &sig.0, &key.0)
    }
    pub fn sign_ecdsa_recoverable(&self, msg: &Message, key: &SecretKey) -> ecdsa::RecoverableSignature {
        let mut sig = [0; 65];
        let _ = call(4, &mut sig, &msg.0, &key.0, &[]);
        ecdsa::RecoverableSignature(sig)
    }
}

pub mod ecdsa {
    use super::{call, Error};

    pub struct Signature(pub(crate) [u8; 64]);
    pub struct RecoverableSignature(pub(crate) [u8; 65]);
    #[derive(Clone, Copy)]
    pub struct RecoveryId(i32);

    impl TryFrom<i32> for RecoveryId {
        type Error = Error;
        fn try_from(id: i32) -> Result<Self, Error> {
            if (0..4).contains(&id) { Ok(Self(id)) } else { Err(Error(0)) }
        }
    }
    impl From<RecoveryId> for i32 {
        fn from(id: RecoveryId) -> i32 {
            id.0
        }
    }
    impl Signature {
        pub fn from_compact(data: &[u8]) -> Result<Self, Error> {
            let mut sig = [0; 64];
            call(5, &mut sig, data, &[], &[]).map(|()| Self(sig))
        }
    }
    impl RecoverableSignature {
        pub fn from_compact(data: &[u8], id: RecoveryId) -> Result<Self, Error> {
            let mut sig = [0; 65];
            call(6, &mut sig, data, &[id.0 as u8], &[]).map(|()| Self(sig))
        }
        pub fn serialize_compact(&self) -> (RecoveryId, [u8; 64]) {
            let mut data = [0; 64];
            data.copy_from_slice(&self.0[..64]);
            (RecoveryId(self.0[64] as i32), data)
        }
    }
}
