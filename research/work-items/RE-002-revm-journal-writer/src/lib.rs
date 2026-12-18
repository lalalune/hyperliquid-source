use revm::{Context, ExecuteEvm, MainBuilder, MainContext, context::TxEnv, database::EmptyDB};
use std::hint::black_box;

pub fn execute(tx: TxEnv, db: &mut EmptyDB) {
    let mut evm = Context::mainnet().with_db(db).build_mainnet();
    let _ = black_box(evm.transact_one(tx));
}
pub fn owned(tx: TxEnv) {
    let mut evm = Context::mainnet().build_mainnet();
    let _ = black_box(evm.transact_one(tx));
}
