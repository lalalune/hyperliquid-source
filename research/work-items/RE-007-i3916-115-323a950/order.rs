// RE-007 #3916. Host-only model for the shared cleanup after both flags are set.
struct Field(&'static str);

impl Drop for Field {
    fn drop(&mut self) {
        print!(" {}", self.0);
    }
}

fn main() {
    for mask in 0u8..16 {
        print!("{mask}");
        {
            let slot = |bit: u8, name| (mask & bit != 0).then(|| Field(name));
            let _ktm = slot(1, "ktm");
            let _utl = slot(2, "utl");
            let _roc = slot(4, "roc");
            let _pxdg = slot(8, "pxdg");
        }
        println!();
    }
}
