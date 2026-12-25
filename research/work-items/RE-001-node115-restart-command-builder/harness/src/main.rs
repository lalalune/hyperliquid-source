//! Command line of the child that replaces a restarting node (node #115 0x1534ff0). Compiled for static comparison only. MIT.
use std::hint::black_box;
mod ballast;
#[cfg(not(test))]
mod jem;

#[cfg(not(test))]
#[global_allocator]
static GLOBAL: jem::JemShim = jem::JemShim;

/// The command of the parent loop with the restart style of the child and without `--backup-logs`.
#[inline(never)]
pub fn loop_child_command(cmd: &str) -> String {
    assert!(cmd.contains("--restart-style LoopParent"));
    cmd.replace("LoopParent", "LoopChild")
        .split_whitespace()
        .filter(|word| *word != "--backup-logs")
        .collect::<Vec<_>>()
        .join(" ")
}

/// Second users of generic `str` and slice functions, so that these stay out of line as in the node. A build device.
pub mod users {
    #[inline(never)]
    pub fn contains(a: &str, b: &str) -> bool { a.contains(b) }
    #[inline(never)]
    pub fn count(a: &str, b: &str) -> usize { a.match_indices(b).count() }
    #[inline(never)]
    pub fn longest(a: &str, b: &str) -> Option<usize> { a.split(b).map(|x| x.len()).max() }
    #[inline(never)]
    pub fn spaced(a: &[&str]) -> String { a.join(" ") }
    #[inline(never)]
    pub fn listed(a: &[&str]) -> String { a.join(", ") }
}

fn main() {
    ballast::keep();
    black_box((loop_child_command as *const (), users::contains as *const (), users::count as *const ()));
    black_box((users::longest as *const (), users::spaced as *const (), users::listed as *const ()));
}

#[cfg(test)]
mod tests {
    use super::loop_child_command;

    #[test]
    fn style_changes_and_backup_flag_goes() {
        let cmd = "hl-node  run\t--backup-logs --restart-style LoopParent --backup-logs=x --backup-logs";
        assert_eq!(loop_child_command(cmd), "hl-node run --restart-style LoopChild --backup-logs=x");
        assert_eq!(loop_child_command("--restart-style LoopParent"), "--restart-style LoopChild");
    }

    #[test]
    fn every_occurrence_is_replaced() {
        assert_eq!(loop_child_command("LoopParentLoopParent --restart-style LoopParentX"), "LoopChildLoopChild --restart-style LoopChildX");
    }

    #[test]
    #[should_panic(expected = "assertion failed")]
    fn other_styles_are_refused() {
        loop_child_command("hl-node --restart-style LoopChild");
    }
}
