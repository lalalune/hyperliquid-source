//! Independent #115 multisig recovery projection. Only recover is measured.
use curve::{curve, Signature};
use ethers_core::types::{transaction::eip712::Eip712Error, H256};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
mod typed {
    use super::*;
    // Keep the destructor addressable so ThinLTO preserves its pointer ABI.
    // This function is never called.
    #[no_mangle]
    pub fn error_destructor() -> unsafe fn(*mut Eip712Error) {
        std::ptr::drop_in_place::<Eip712Error>
    }
    pub struct Payload<const N: u8> {
        pub mode: u8,
        pub data: [u8; 32],
    }
    use ethers_core::types::transaction::eip712::{EIP712Domain, Eip712};
    pub trait Typed: Eip712 {
        fn generate(&self) -> Result<H256, Eip712Error> {
            let d = self
                .encode_eip712()
                .map_err(|e| Eip712Error::Message(e.to_string()))?;
            Ok(d.into())
        }
    }
    impl<const N: u8> Typed for Payload<N> {}
    impl<const N: u8> Eip712 for Payload<N> {
        type Error = Eip712Error;
        fn domain(&self) -> Result<EIP712Domain, Self::Error> {
            Err(Eip712Error::FailedToEncodeStruct)
        }
        fn struct_hash(&self) -> Result<[u8; 32], Self::Error> {
            Err(Eip712Error::FailedToEncodeStruct)
        }
        fn type_hash() -> Result<[u8; 32], Self::Error> {
            Err(Eip712Error::FailedToEncodeStruct)
        }

        #[inline(never)]
        fn encode_eip712(&self) -> Result<[u8; 32], Eip712Error> {
            let p = std::hint::black_box(self);
            assert_eq!(p.data, [N; 32]);
            curve::reply(N, p.mode)
        }
    }
    #[inline(never)]
    pub fn recover<P: Typed>(s: &Signature, p: &P) -> anyhow::Result<[u8; 20]> {
        let d = p.generate()?;
        curve(s, d.0)
    }
}
use typed::{recover, Payload};
fn run<const N: u8>(mode: u8) {
    let sig = Signature { index: N, mode };
    curve::show(
        N,
        mode,
        recover(
            &sig,
            &Payload::<N> {
                mode,
                data: [N; 32],
            },
        ),
    );
}
fn main() {
    for mode in 0..=12 {
        // CASES
    }
}
