use node115_command_construction::Command;
// RE-012-command-construction-115, 0x5c94cb0 and 0x5c94bb0.
#[test]
fn classification_precedes_substitution_and_argv_tracks_growth() {
    let mut command = Command::new(b"bad\0/path");
    assert_eq!(command.program_kind_raw(), 1);
    assert_eq!(command.program_with_nul(), b"<string-with-nul>\0");
    assert_ne!(command.program_with_nul().as_ptr(), command.argv()[0]);
    for _ in 0..32 {
        command.push_argument(b"\xff");
    }
    assert!(command.saw_nul());
    let (end, pointers) = command.argv().split_last().unwrap();
    assert!(end.is_null());
    assert_eq!(pointers.len(), 33);
    for (ptr, bytes) in pointers.iter().zip(command.arguments_with_nul()) {
        assert_eq!(*ptr, bytes.as_ptr());
    }
    assert_eq!(command.arguments_with_nul()[32], b"\xff\0");
}
