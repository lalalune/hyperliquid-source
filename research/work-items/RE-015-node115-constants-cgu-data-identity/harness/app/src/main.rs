#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    let cfg = &*global_constants::STATIC_CONFIG;
    println!("{} {} {} {}", cfg.home_dir, cfg.cham_dir, cfg.code_dir, cfg.aws_name);
    let _ = std::hint::black_box(global_constants::aws_name_path());
    let _ = std::hint::black_box(global_constants::read_aws_name_fallback());
    let _ = std::hint::black_box(global_constants::home_dir());
    let _ = std::hint::black_box(global_constants::cham_dir("/tmp"));
    let _ = std::hint::black_box(global_constants::read_aws_name("/tmp"));
    let s = std::hint::black_box(String::from("{}"));
    let _ = std::hint::black_box(serde_json::from_str::<serde_json::Value>(&s));
    let _ = std::hint::black_box(std::env::var_os("HOME"));
    let c = std::hint::black_box(serde_json::from_str::<global_constants::Chain>(&s));
    let v = std::hint::black_box(serde_json::Value::Bool(true));
    let _ = std::hint::black_box(serde_json::from_value::<global_constants::Chain>(v));
    let u = serde::de::value::BoolDeserializer::<serde::de::value::Error>::new(std::hint::black_box(true));
    let _ = std::hint::black_box(<global_constants::Chain as serde::Deserialize>::deserialize(u));
    if let Ok(c) = c {
        println!("{}", c);
        let _ = std::hint::black_box(global_constants::AwsName::for_chain(std::hint::black_box(c)));
    }
}
