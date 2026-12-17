fn main() {
    println!("cargo:rustc-link-arg=-Wl,--emit-relocs,--no-relax");
}
