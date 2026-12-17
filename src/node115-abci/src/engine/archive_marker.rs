//! RE-009. The loop at 0x38c4d80 walks borrowed directory strings in order.
/// Archive-completion sentinel at #115 0x648b938, pointing to 0x7d2298.
pub const TAR_COMPLETE_MARKER: &str = "TAR_COMPLETE";

/// Model the post-archive marker pass with an injected operation. Each error
/// is dropped before the formatted path. Duplicate entries are retained.
pub fn mark_daily_evm_checkpoints<E>(
    directories: &[&String],
    mut touch: impl FnMut(&str) -> Result<(), E>,
) {
    for directory in directories {
        mark_directory(directory, &mut touch);
    }
}

// The native Display argument at 0x4468b7c is a String, including its capacity.
#[allow(clippy::ptr_arg)]
#[inline(always)]
pub(super) fn mark_directory<E>(directory: &String, touch: impl FnOnce(&str) -> Result<(), E>) {
    let _ = touch(&format!("{}/{}", *directory, TAR_COMPLETE_MARKER));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marker_errors_do_not_skip_later_members_or_normalize_the_path() {
        let first = String::from("test/42");
        let second = String::from("test/43/");
        let mut seen = Vec::new();
        mark_daily_evm_checkpoints(&[&first, &second, &first], |path| {
            seen.push(path.to_owned());
            if seen.len() == 1 { Err(()) } else { Ok(()) }
        });
        assert_eq!(
            seen,
            [
                "test/42/TAR_COMPLETE",
                "test/43//TAR_COMPLETE",
                "test/42/TAR_COMPLETE"
            ]
        );
        mark_daily_evm_checkpoints::<()>(&[], |_| panic!("unexpected marker"));
    }
}
