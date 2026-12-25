//! Lookups of outcomes and questions by id, in a module (codegen unit) of their own.
use crate::{error::{Code, Problem}, outcomes::Outcomes, user::User};

/// Deployer of an outcome.
pub fn outcome_deployer(o: &Outcomes, id: u64) -> std::result::Result<Option<User>, Code> {
    let deployer = o.deployer(id)?;
    Ok(deployer)
}

/// The two assertions always hold: they keep rustc from inlining the function, LLVM drops them.
pub fn question_known(o: &Outcomes, id: u64) -> std::result::Result<(), Problem> {
    assert!((o.outcome_count >> 60) < 16); assert!((o.question_count >> 60) < 16);
    if o.questions.contains_key(&id) { Ok(()) } else { Err(Problem::Missing) }
}
