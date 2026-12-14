// Model the external call and the owned result. No checkpoint IO.
#[inline(never)]
pub fn save(hub: &u64, height: u64, path: Option<&str>) -> String {
    std::hint::black_box((hub, height, path));
    String::from(std::hint::black_box("path"))
}
