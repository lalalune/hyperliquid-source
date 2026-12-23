use revm::{context::TxEnv, database::EmptyDB, Context, ExecuteEvm, MainBuilder, MainContext};
use std::hint::black_box;

pub fn execute(tx: TxEnv, db: &mut EmptyDB) {
    let mut evm = Context::mainnet().with_db(db).build_mainnet();
    let _ = black_box(evm.transact_one(tx));
}
pub fn owned(tx: TxEnv) {
    let mut evm = Context::mainnet().build_mainnet();
    let _ = black_box(evm.transact_one(tx));
}

use revm::primitives::Address;
use revm::state::{Account, EvmState};
#[inline(never)]
pub fn one(a: (Address, Account)) -> EvmState {
    EvmState::from_iter([a])
}

macro_rules! database {
    ($name:ident, $error:ident, $size:expr) => {
        #[derive(Debug)]
        pub struct $error(pub [u64; $size]);
        impl std::fmt::Display for $error {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "{}", self.0[0])
            }
        }
        impl std::error::Error for $error {}
        impl revm::database_interface::DBErrorMarker for $error {}
        pub struct $name(pub u64);
        impl revm::Database for $name {
            type Error = $error;
            fn basic(&mut self, _: Address) -> Result<Option<revm::state::AccountInfo>, $error> {
                black_box(Ok(None))
            }
            fn code_by_hash(
                &mut self,
                _: revm::primitives::B256,
            ) -> Result<revm::state::Bytecode, $error> {
                black_box(Err($error([self.0; $size])))
            }
            fn storage(
                &mut self,
                _: Address,
                _: revm::primitives::StorageKey,
            ) -> Result<revm::primitives::StorageValue, $error> {
                black_box(Err($error([self.0; $size])))
            }
            fn block_hash(&mut self, _: u64) -> Result<revm::primitives::B256, $error> {
                black_box(Err($error([self.0; $size])))
            }
        }
    };
}
database!(Db1, Error1, 1);
database!(Db3, Error3, 3);
database!(Db4, Error4, 4);
database!(Db5, Error5, 5);
database!(Db7, Error7, 7);
pub fn run<D: revm::Database>(tx: TxEnv, db: &mut D) {
    let mut evm = Context::mainnet().with_db(db).build_mainnet();
    let _ = black_box(evm.transact_one(tx).is_ok());
}
