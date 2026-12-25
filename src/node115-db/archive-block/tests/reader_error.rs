//! The five branch targets and templates come from the #115 switch at
//! 0x47b390. The Join branch uses Debug even inside ReaderError::fmt.
#![cfg(feature = "async-reader")]

use node115_archive_block::async_reader::ReaderError;

#[test]
fn join_preserves_the_cause_chain_in_the_internal_diagnostic() {
    let error = anyhow::anyhow!("stopped on row 23").context("archive worker failed");
    let message = ReaderError::Join(error).to_string();
    // Debug may additionally include a captured backtrace.
    assert!(
        message.starts_with(
            "Tokio spawn_blocking join: archive worker failed\n\nCaused by:\n    stopped on row 23"
        ),
        "{message:?}"
    );
}

#[test]
fn neighboring_reader_tags_preserve_their_display_conversions() {
    for (error, expected) in [
        (
            ReaderError::InvalidHeight(u64::MAX),
            "invalid block height: 18446744073709551615",
        ),
        (
            ReaderError::DailyLimit(0),
            "More than 0 archived blocks queried in one day",
        ),
        (
            ReaderError::RocksDb("field \"x\"\nsecond".into()),
            "rocks db error: field \"x\"\nsecond",
        ),
        (
            ReaderError::Decode("map\n[1]".into()),
            "could not deserialize db value: map\n[1]",
        ),
    ] {
        assert_eq!(error.to_string(), expected);
    }
}
