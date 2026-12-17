use global_constants::AwsName;

// Express the post-inlining string and slice adapters explicitly.
#[repr(transparent)]
struct Root(String);
#[repr(transparent)]
struct Stamp<'a>(&'a str);

impl std::fmt::Display for Root {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.pad(&self.0)
    }
}

impl std::fmt::Display for Stamp<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.pad(self.0)
    }
}

#[inline(never)]
fn checkpoint(root: &Root, name: AwsName, stamp: Stamp) -> String {
    format!("{}/hyperliquid/abci_checkpoints/{name}/{stamp}.lz4", *root)
}

fn main() {
    for name in AwsName::ALL {
        for (root, stamp) in [("", ""), ("/test/α", "20261217"), ("a/", "x.y")] {
            println!("{}\t{}", name as u8, checkpoint(&Root(root.to_owned()), name, Stamp(stamp)));
        }
    }
}
