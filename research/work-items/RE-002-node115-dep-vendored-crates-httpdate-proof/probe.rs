// Link only. The proof consumes the dependency's post-ThinLTO object.
fn main() {
    println!("{}", httpdate::fmt_http_date(std::time::SystemTime::now()));
}
