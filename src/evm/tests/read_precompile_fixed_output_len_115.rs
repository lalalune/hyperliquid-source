use evm::read_precompile_fixed_output_len;

#[test]
fn lending_and_reserve_reads_have_fixed_output_lengths() {
    // 0x0811 encodes four words (see execute_lending_position_precompile);
    // 0x0812 encodes eight words (see src/evm/README.md).
    assert_eq!(read_precompile_fixed_output_len(0x0811), Some(128));
    assert_eq!(read_precompile_fixed_output_len(0x0812), Some(256));
    // Dynamic-length reads still report no fixed length.
    assert_eq!(read_precompile_fixed_output_len(0x080b), None);
}
