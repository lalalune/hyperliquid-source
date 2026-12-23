use std::sync::LazyLock;

static ARGUMENTS: LazyLock<String> = LazyLock::new(argument_summary);

fn argument_summary() -> String {
    let mut text = String::new();
    for mut arg in std::env::args() {
        if arg.starts_with("--") {
            continue;
        }
        if arg.contains("/cham/") {
            assert!(!arg.ends_with('/'));
            if let Some(slash) = arg.rfind('/') {
                arg = String::from(&arg[slash + 1..arg.len()]);
                if let Some(dash) = arg.rfind('-') {
                    arg = String::from(&arg[..dash]);
                }
            }
        }
        text = format!("{} {}", text, arg.trim());
    }
    text.trim().to_owned()
}

pub fn cached_arguments() -> &'static str {
    &ARGUMENTS
}
