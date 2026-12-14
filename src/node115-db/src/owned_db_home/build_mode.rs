#[inline(never)]
pub fn build_mode(args: impl Iterator<Item = String>) -> String {
    let mut mode = String::new();
    for arg in args {
        if arg.starts_with("--") {
            continue;
        }
        let piece = if arg.contains("/cham/") {
            assert!(!arg.ends_with('/'));
            let file = arg.rsplit('/').next().unwrap();
            file.rsplit_once('-').map_or(file, |(prefix, _)| prefix)
        } else {
            &arg
        };
        mode.push(' ');
        mode.push_str(piece.trim());
    }
    mode.trim().to_owned()
}

#[cfg(test)]
mod tests {
    use super::build_mode;

    #[test]
    fn build_mode_includes_program_name_and_skips_long_flags() {
        let args = ["/a/cham/x-Y-z", "--chain", "Test", "rel-ease", "/cham/-x"];
        assert_eq!(
            build_mode(args.into_iter().map(String::from)),
            "x-Y Test rel-ease"
        );
    }
}
