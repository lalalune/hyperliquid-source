#![forbid(unsafe_code)]
use error::{ArcInner, NodeError};
use std::hint::black_box;
use std::sync::Arc;
use wallet_dep::{parse_h256, vk_to_address, EcdsaErr, LocalWallet, SigningKey};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// The key parser gets a module, and so a codegen unit, of its own: load_wallet (0x564a410) then calls it
// without seeing that this stub cannot unwind, and its #115 exception table gives the call at +0x68 the
// landing pad of the call at +0x30 (#11364).
mod m_sk {
    use super::*;
    #[inline(never)]
    pub fn sk_from_slice(b: &[u8; 32]) -> Result<SigningKey, EcdsaErr> {
        black_box(b);
        black_box(Err(EcdsaErr(None)))
    }
}
pub use m_sk::sk_from_slice;

#[inline(never)]
pub fn ecdsa_err_into_anyhow(e: EcdsaErr) -> anyhow::Error {
    black_box(e);
    black_box(anyhow::anyhow!("e"))
}

#[inline]
fn wallet_from_bytes(bytes: &[u8; 32]) -> Result<LocalWallet, anyhow::Error> {
    let signer = sk_from_slice(bytes).map_err(ecdsa_err_into_anyhow)?;
    let address = vk_to_address(&signer.verifying);
    Ok(LocalWallet {
        signer,
        address,
        chain_id: 1,
    })
}

#[inline(never)]
pub fn load_wallet(key: Option<String>) -> LocalWallet {
    let key = key.expect("no wallet key provided");
    let bytes = parse_h256(&key).expect("could not parse wallet key");
    wallet_from_bytes(&bytes).expect("invalid wallet key")
}

pub struct InnerDrop([u64; 2]);
impl Drop for InnerDrop {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(self.0);
    }
}

#[inline(never)]
fn drop_ptr_val(v: u64) {
    if black_box(false) {
        panic!("{v}");
    }
    black_box(v);
}

pub struct PtrDrop(pub u64);
impl Drop for PtrDrop {
    #[inline(always)]
    fn drop(&mut self) {
        drop_ptr_val(self.0);
    }
}

#[repr(C)]
pub struct StrPad {
    pub s: String,
    pub pad: u64,
}

pub struct InnerPair {
    pub a: Arc<ArcInner>,
    pub sp: StrPad,
}

#[repr(C)]
pub struct OkC {
    pub p: PtrDrop,
    pub pair: InnerPair,
}

mod m_ne {
    use error::NodeError;
    #[inline(never)]
    pub fn box_ne(x: NodeError) -> Box<dyn std::any::Any> {
        Box::new(x)
    }
}
mod m_r1 {
    use super::InnerDrop;
    use error::NodeError;
    #[inline(never)]
    pub fn box_r1(x: Result<InnerDrop, NodeError>) -> Box<dyn std::any::Any> {
        Box::new(x)
    }
}
mod m_rc {
    use super::OkC;
    use error::NodeError;
    #[inline(never)]
    pub fn box_rc(x: Result<OkC, NodeError>) -> Box<dyn std::any::Any> {
        Box::new(x)
    }
}
mod m_keep {
    use super::InnerPair;
    #[inline(never)]
    pub fn box_pair(x: InnerPair) -> Box<dyn std::any::Any> {
        Box::new(x)
    }
}

fn main() {
    black_box(load_wallet as *const () as usize);
    black_box(m_ne::box_ne(black_box(NodeError::Chain)));
    black_box(m_r1::box_r1(black_box(Err(NodeError::Chain))));
    black_box(m_rc::box_rc(black_box(Err(NodeError::Chain))));
    black_box(m_keep::box_pair as *const () as usize);
    black_box(node_err_lib::keep_arc as *const () as usize);
    black_box(String::from("hello"));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[should_panic(expected = "no wallet key provided")]
    fn load_wallet_none_panics_with_target_message() {
        let _ = load_wallet(None);
    }

    #[test]
    #[should_panic(expected = "could not parse wallet key")]
    fn load_wallet_bad_hex_panics_with_target_message() {
        let _ = load_wallet(Some(String::from("not-hex")));
    }

    #[test]
    fn node_error_display_and_drop_paths_work() {
        assert_eq!(
            NodeError::MissingConfigFln(String::from("a.json")).to_string(),
            "Missing config file: a.json"
        );
        assert_eq!(
            NodeError::InvalidConfigFln {
                fln: String::from("b.json"),
                err: String::from("eof"),
            }
            .to_string(),
            "Invalid config file (b.json): eof"
        );
        drop(m_ne::box_ne(NodeError::Gossip(String::from("g"))));
        drop(m_r1::box_r1(Ok(InnerDrop([1, 2]))));
        drop(m_r1::box_r1(Err(NodeError::MissingConfigFln(String::from("c")))));
        let ok = OkC {
            p: PtrDrop(7),
            pair: InnerPair {
                a: Arc::new(ArcInner([1, 2, 3, 4])),
                sp: StrPad {
                    s: String::from("pair"),
                    pad: 9,
                },
            },
        };
        drop(m_rc::box_rc(Ok(ok)));
        drop(m_rc::box_rc(Err(NodeError::InvalidConfigFln {
            fln: String::from("x"),
            err: String::from("y"),
        })));
    }
}
