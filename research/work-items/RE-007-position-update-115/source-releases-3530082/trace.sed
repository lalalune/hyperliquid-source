/self.next_with_release(|_, _| {})/c\        self.next_with_release(|node,size| { for x in [0usize,node,size] { std::io::Write::write_all(\&mut std::io::stderr(), \&x.to_le_bytes()).unwrap(); } })
