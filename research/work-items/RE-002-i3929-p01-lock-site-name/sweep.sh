P=research/work-items/RE-002-i3929-p01-crit-msg-rmp-encoders
S=research/work-items/ZZ-p01-survey
for cfg in "2 y" "2 n" "16 n" "4 n" "1 n"; do set -- $cfg; cgu=$1; pad=$2
 W=$TMPDIR/ln; rm -rf $W $TMPDIR/ln-t; cp -r $P/harness $W
 sed -i 's|\.\./\.\./\.\./\.\./src/|'$PWD'/src/|' $W/Cargo.toml
 sed -i "s/^codegen-units = .*/codegen-units = $cgu/" $W/Cargo.toml
 if [ $pad = n ]; then sed -i '/^pub mod pad/,$d' $W/src/lib.rs; fi
 cat $TMPDIR/locname.rs >> $W/src/lib.rs
 python3 -c "import sys;p=sys.argv[1];s=open(p).read();a=open(sys.argv[2]).read();s=s.replace('alloc_dep::touch();','alloc_dep::touch();'+chr(10)+a,1);open(p,'w').write(s)" $W/src/main.rs $TMPDIR/main_add.txt
 CARGO_TARGET_DIR=$TMPDIR/ln-t RUSTFLAGS='-C save-temps' CARGO_INCREMENTAL=0 cargo +1.95.0 build --release --offline --locked --manifest-path $W/Cargo.toml 2>&1 | grep -E "^error|Finished" | head -3
 echo "cgu $cgu pad $pad: $(cd $S && python3 match.py --generate $TMPDIR/ln-t/release/deps --packet . 2>&1 | tail -1)"
 python3 $P/near.py $TMPDIR/ln-t/release/deps 0x1508b00:767 | grep ^0x | cut -c1-200
done
