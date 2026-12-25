use node115_startup_path_join::join_path_bytes;

#[test]
fn absolute_child_reuses_base_storage_until_it_overflows() {
    let base = b"abcdefghij";
    for (child, capacity) in [
        (&b"/"[..], 10),
        (b"/123456789", 10),
        (b"/1234567890", 20),
        (b"/12345678901234567890", 21),
    ] {
        let out = join_path_bytes(base, child);
        assert_eq!(out, child);
        assert_eq!(out.capacity(), capacity, "child length {}", child.len());
        println!("absolute len={} cap={capacity}", out.len());
    }
}

#[test]
fn separator_and_child_can_trigger_distinct_growth_steps() {
    for (base, child, expected, capacity) in [
        (&b""[..], &b""[..], &b""[..], 0),
        (b"", b"x", b"x", 8),
        (b"a/", b"", b"a/", 2),
        (b"a", b"", b"a/", 8),
        (b"abcde", b"1234", b"abcde/1234", 10),
        (b"abcde", b"12345", b"abcde/12345", 20),
        (b"abcd/", b"12345", b"abcd/12345", 10),
    ] {
        let out = join_path_bytes(base, child);
        assert_eq!(out, expected);
        assert_eq!(out.capacity(), capacity, "{out:?}");
        println!("relative len={} cap={capacity}", out.len());
    }
}
