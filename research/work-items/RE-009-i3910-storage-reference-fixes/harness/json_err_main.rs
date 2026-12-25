#![forbid(unsafe_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::hint::black_box;

#[inline(never)]
#[track_caller]
fn load_json<T: serde::de::DeserializeOwned>(path: String) -> anyhow::Result<T> {
    let text = std::fs::read_to_string(&path)
        .map_err(|e| anyhow::anyhow!("read_to_string: {path}: {e}"))?;
    #[cfg(not(feature = "neg_savep_msg"))]
    return serde_json::from_str(&text)
        .map_err(|e| anyhow::anyhow!("serde_json::from_str: {path}: {e}"));
    #[cfg(feature = "neg_savep_msg")]
    return serde_json::from_str(&text)
        .map_err(|e| anyhow::anyhow!("savep {path}: {e}"));
}

fn main() {
    let error = black_box(anyhow::__private::format_err as fn(std::fmt::Arguments<'_>) -> anyhow::Error);
    let _ = black_box(error(format_args!("serde_json")));
    let value = black_box(123u64);
    let _ = black_box(error(format_args!("serde_json {value}")));

    if let Err(e) = black_box(std::fs::read("x")) {
        let _b: &dyn std::error::Error = black_box(&e);
    }
    if let Err(e) = black_box(serde_json::from_str::<u64>("x")) {
        let _b: &dyn std::error::Error = black_box(&e);
    }

    let f1 = black_box(load_json::<u64> as fn(String) -> anyhow::Result<u64>);
    let f2 = black_box(load_json::<String> as fn(String) -> anyhow::Result<String>);
    let _ = black_box(f1(black_box(String::from("lt_hashes.json"))));
    let _ = black_box(f2(black_box(String::from("lt_hashes.json"))));
}

#[cfg(test)]
mod tests {
    use super::load_json;

    #[test]
    fn load_json_parses_and_formats_node115_error() {
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("hl115_json_err_test_{pid}"));
        std::fs::create_dir_all(&dir).unwrap();
        let good = dir.join("ok.json");
        std::fs::write(&good, b"42").unwrap();
        let val: u64 = load_json(good.to_string_lossy().into_owned()).unwrap();
        assert_eq!(val, 42);

        let bad = dir.join("bad.json");
        std::fs::write(&bad, b"{not json").unwrap();
        let bad_path = bad.to_string_lossy().into_owned();
        let err = load_json::<u64>(bad_path.clone()).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.starts_with(&format!("serde_json::from_str: {bad_path}: ")),
            "unexpected error: {msg}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
