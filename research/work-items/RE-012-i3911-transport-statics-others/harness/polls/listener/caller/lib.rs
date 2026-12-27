//! Callers of the frame reader in RE-006-i3911-transport-dec24-frame-poll, placed as in the node's listener code.
use std::{future::Future, hint::black_box, net::SocketAddr};
use wire::{ChunkTimeout, Stream, TcpRead};

type Roots = (*const (), *const ());
fn roots<F: Future>(_: &F) -> Roots { (F::poll as *const (), std::ptr::drop_in_place::<F> as *const ()) }

// Ordinary async callers await the reader.
async fn message(stream: &mut Stream, limit: u64) -> Option<usize> { TcpRead(stream, true).read_bytes(limit, "message").await.ok().map(|b| b.len()) }
async fn untimed(stream: &mut Stream, desc: &str) -> bool { TcpRead(stream, false).read_bytes(100, desc).await.is_ok() }
fn frame(stream: &mut Stream, limit: u64) -> Roots { roots(&message(stream, limit)) }
fn frame2(stream: &mut Stream, desc: &str) -> Roots { roots(&untimed(stream, desc)) }

// Other users of the stream functions and of anyhow's messages: with them those stay calls, as in #115.
async fn peer(address: SocketAddr) -> Option<Stream> { Stream::connect(address).await.ok() }
async fn send(stream: &mut Stream, bytes: &[u8]) -> bool { stream.write_timed(bytes, ChunkTimeout::of(3.0)).await.is_ok() }
fn dial(address: SocketAddr) -> Roots { roots(&peer(address)) }
fn chunk(stream: &mut Stream, bytes: &[u8]) -> Roots { roots(&send(stream, bytes)) }
#[inline(never)]
pub fn other(n: u64, m: u64) -> anyhow::Error { anyhow::anyhow!("other {n}: {m}") }

// A second user of the header reader and of the timed body read (0x2cad9b0 in #115). With it both
// stay separate functions.
async fn second(stream: &mut Stream, bytes: &mut [u8]) -> Option<usize> {
    let (len, flag) = stream.read_header().await.ok()?;
    tokio::time::timeout(std::time::Duration::from_secs(9), stream.read_exact(bytes)).await.ok()?.ok()?;
    Some(len as usize + flag as usize)
}
#[inline(never)]
pub fn second_root(stream: &mut Stream, bytes: &mut [u8]) -> Roots { roots(&second(stream, bytes)) }

#[inline(never)]
pub fn keep() {
    table::keep();
    readers::keep();
    black_box([second_root as *const ()]);
    black_box([frame as *const (), frame2 as *const (), dial as *const (), chunk as *const (), other as *const ()]);
}

/// Filler. It gives alloc's vec and raw_vec modules codegen units away from the reader, as in the node.
mod table {
    macro_rules! each { ($f:ident $($n:literal)*) => { std::hint::black_box([$($f::<$n> as *const ()),*]) } }
    #[inline(never)]
    pub fn put<const N: usize>(rows: &mut Vec<[u32; N]>, row: [u32; N]) { rows.push(row); }
    #[inline(never)]
    pub fn edit<const N: usize>(rows: &mut Vec<[u32; N]>, row: [u32; N], at: usize) {
        rows.extend((0..at).filter(|i| i % 3 == 1).map(|_| row));
        rows.dedup_by(|a, b| a == b);
        rows.retain(|r| r[0] != 7);
        rows.resize(at, row);
    }
    pub fn keep() {
        each!(edit 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20);
        each!(put
            1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32
            33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61
            62 63 64 65 66 67 68 69 70 71 72 73 74 75 76 77 78 79 80 81 82 83 84 85 86 87 88 89 90
            91 92 93 94 95 96 97 98 99 100 101 102 103 104 105 106 107 108 109 110 111 112 113 114
            115 116 117 118 119 120 121 122 123 124 125 126 127 128 129 130 131 132 133 134 135 136
            137 138 139 140 141 142 143 144 145 146 147 148 149 150 151 152 153 154 155 156 157 158
            159 160 161 162 163 164 165 166 167 168 169 170 171 172 173 174 175 176 177 178 179 180
            181 182 183 184 185 186 187 188 189 190 191 192 193 194 195 196 197 198 199 200 201 202
            203 204 205 206 207 208 209 210 211 212 213 214 215 216 217 218 219 220 221 222 223 224
            225 226 227 228 229 230 231 232 233 234 235 236 237 238 239 240 241 242 243 244 245 246
            247 248 249 250);
    }
}

/// Filler. It gives tokio's read_exact module a codegen unit of its own.
mod readers {
    use std::{io, pin::Pin, task::{Context, Poll}};
    use tokio::io::{AsyncRead, AsyncReadExt, ReadBuf};
    pub struct Source<const N: usize>([u8; N]);
    impl<const N: usize> AsyncRead for Source<N> {
        fn poll_read(self: Pin<&mut Self>, _: &mut Context<'_>, out: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
            out.put_slice(&self.0);
            Poll::Ready(Ok(()))
        }
    }
    #[inline(never)]
    pub fn read<const N: usize>(source: &mut Source<N>, bytes: &mut [u8]) -> super::Roots { super::roots(&source.read_exact(bytes)) }
    macro_rules! each { ($f:ident $($n:literal)*) => { std::hint::black_box([$($f::<$n> as *const ()),*]) } }
    pub fn keep() {
        each!(read
            1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32
            33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61
            62 63 64 65 66 67 68 69 70 71 72 73 74 75 76 77 78 79 80 81 82 83 84 85 86 87 88 89 90
            91 92 93 94 95 96 97 98 99 100 101 102 103 104 105 106 107 108 109 110 111 112 113 114
            115 116 117 118 119 120);
    }
}
