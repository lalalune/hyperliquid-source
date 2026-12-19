#[track_caller]
pub fn read_file_to_string(path: &str) -> Result<String, Error> {
    let text = fs::read_to_string(path)
        .map_err(|err| anyhow::anyhow!("read_file_to_string {path}: {err}"))?;
    Ok(text.trim().to_owned())
}

#[inline(never)]
pub fn retain() {
    std::hint::black_box(non_directories as *const ());
    std::hint::black_box(as_error as *const ());
    std::hint::black_box(anyhow::__private::format_err as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<std::io::Error> as *const ());
    std::hint::black_box(anyhow::Error::msg::<String> as *const ());
    std::hint::black_box(anyhow::Error::msg::<&'static str> as *const ());
    std::hint::black_box(<anyhow::Error as From<std::io::Error>>::from as *const ());
    std::hint::black_box(read_file_to_string as *const ());
}

pub fn as_error(e: &std::io::Error) -> &dyn std::error::Error { e }

fn rows(dir: &str) -> Result<std::collections::BTreeSet<(String,bool)>, Error> {
    let entries = fs::read_dir(dir)?;
    Ok(entries.filter_map(|item| {
        let _directory = &dir;
        let path = item.ok()?.path();
        let directory = path.is_dir();
        Some((path.to_str()?.to_string(), directory))
    }).collect())
}

pub fn non_directories(dir: &str) -> Result<std::collections::BTreeSet<String>, Error> {
    Ok(rows(dir)?.into_iter().filter(|row| !row.1).map(|row| row.0).collect())
}
