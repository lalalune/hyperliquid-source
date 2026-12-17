// A second one-argument anyhow format site keeps ThinLTO from specialising
// anyhow::__private::format_err on the helper's constant message, as the
// node's many callers of 0x150d950 do.
fn other(x: u32) -> anyhow::Result<u32> {
    anyhow::ensure!(x < 5, "value out of range: {x}");
    Ok(x)
}

fn main() {
    let t = std::hint::black_box(node115_base::time::NaiveDateTime::default());
    println!("{}", node115_base::calendar_hour::calendar_hour(std::hint::black_box(&t)));
    println!("{:?}", other(std::hint::black_box(3)).is_ok());
}
