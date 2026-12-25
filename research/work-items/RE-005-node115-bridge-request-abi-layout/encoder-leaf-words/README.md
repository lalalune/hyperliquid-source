# RE-005 #3917 Bridge leaf word emission

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on 222005b74705fb0168d685e548a49d5494a5edfb. Independent MIT Rust in
src/node115-bridge-request-abi/src/words.rs exported by lib.rs.
Previously normalization returned sizes alone. Leaf::append now writes
all seven payload variants into an existing vector.

## Reproduce

Repository root, Python 3.12 assertions enabled, default linker. Only
rebuilt Rust executes natively. Detached synthetic memory in the existing
RE-011 interpreter, including its memcpy model.

~~~sh
p=research/work-items/RE-005-node115-bridge-request-abi-layout
d=$p/encoder-leaf-words
bash "$d/run.sh" >work/leaf25
cmp work/leaf25 "$d/offline.log"
sha256sum -c "$d/MANIFEST.sha256"
for opt in '' --release; do
  cargo +1.95.0 test --offline --locked --manifest-path src/node115-bridge-request-abi/Cargo.toml $opt
done
bash "$p/encoder-token-normalization/run.sh" >work/mb25tokenafter
~~~

## Evidence

Change types: non-ui
Test results: Two identical replays, 67/67 per opt 0 and 3, 21 crate tests each profile. [Regression results](regression.txt) include base prefix replay and base make doctor, verify and catalogue-check statuses. The latter two failed on unrelated packet and catalogue drift.
Proof of change: Compare all output words including a nonzero prefix and check untouched suffix. Four changed target operands gave different bytes.
Runtime logs: [Compiler, inputs, FDE bytes, signed table, tag and hex payload to complete word sequence, mutations](offline.log).

ELF VA 0x169e60e jumps from static head emission and 0x169e2b3
calls from dynamic tails into 0x169df80. Table 0x47b754 sends tag
0 to copy +1..+21 at word offset 12, 3/4 to reverse four swapped
limbs at +8, 5 to copy +1 unchanged to offset 31. Tag 1 copies
padded chunks, 2/6 jump to 0x169de60 to prepend the low 32 bits
of length big endian. Empty fixed data writes nothing. The address
source displacement, first swapped register, flag position and
length position controls each change an observed word.

Names are inferred. Arbitrary flag and text bytes exercise storage
only. No masks, allocator growth, panic, nested offsets, compiled
identity, registry or gate claim. Next follow 0x169e445 into the
recursive sequence writer.
