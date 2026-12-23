//! Diagnostic output that is off in this build. The module is a codegen unit of its own: the callers see an unknown function until
//! ThinLTO imports the body, and only then LLVM removes the call.

fn verbosity() -> usize {
    const FLAGS: [&str; 0] = [];
    FLAGS.iter().filter(|flag| **flag == "v").count()
}
pub fn trace(what: &str) {
    if verbosity() > 3 {
        eprintln!("twap: {what}");
        eprintln!("twap: {what}");
    }
}
