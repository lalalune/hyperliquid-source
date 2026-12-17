set -euo pipefail
b=artifacts/node/115/hl-node
echo 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node' | sha256sum -c -
objdump -V | head -1
readelf -SW "$b" | grep -E ' (\.text|\.rodata) '
while read -r start ranges; do
  end=$(awk -v a="0x$start" '$1==a{print $2}' work/index/node-115-fde.tsv)
  echo "FDE 0x$start $end"
  objdump -dw -Mintel --start-address="0x$start" --stop-address="$end" "$b" |
    awk -v ranges="$ranges" 'BEGIN{n=split(ranges,r," ")}
      /^ [0-9a-f]+:/ {a=substr($1,1,7); for(i=1;i<=n;i++) {
        split(r[i],p,"-"); if(a==p[1] || (a>p[1] && a<=p[2])) {print;break}
      }}' | sed -E 's/ <.*//;s/[[:space:]]+$//'
done <<'RANGES'
2c168e0 2c168f1-2c168f7 2c169f3 2c16c22 2c16c8f-2c16c95
2e41890 2e418a1 2e418b3 2e418e2 2e4193d 2e41987 2e419d3-2e419d8 2e41a0f 2e41a43-2e41a4b
2c28f20 2c28f31 2c28f47-2c28f50 2c28f70-2c28f74 2c28fd6-2c28ffc 2c29069-2c2907e 2c2964d-2c29681 2c296d0-2c296d5 2c296fa-2c29702 2c29722-2c29727
2d417c0 2d417d9 2d4181f-2d41841 2d41855-2d4186a 2d41b69-2d41b93 2d41bb3-2d41beb 2d41c32-2d41c42 2d42172-2d42189 2d421ae-2d421ba 2d42417-2d4241a 2d42432 2d42490-2d424a4
3bf0630 3bf0635-3bf063c 3bf0689-3bf06a7 3bf06f7-3bf0712 3bf0721-3bf0728
2c2ebc0 2c2ebff 2c2ee35-2c2ee3e 2c2ee80
231b210 231b21e 231b2ac-231b2b9 231b2f0-231b2f5
2703230 2703264 2703281-2703285 27032a7 27032de 27033d6 2703415-2703425 2703457 27034b8 2703517-270351f 270353f-270354a
2c6a640 2c6a651-2c6a654 2c6a6e8 2c6a711 2c6a744-2c6a747 2c6a78a-2c6a78e 2c6a7c9 2c6a7e1-2c6a7e9 2c6a801 2c6a839 2c6a890 2c6a8af 2c6a8e4 2c6a8fd-2c6a905
2c3a010 2c3a010-2c3a01a 2c3a02f 2c3a127-2c3a132 2c3a17d-2c3a188 2c3a33e-2c3a349
2c3cb80 2c3cb91-2c3cb94 2c3cc68 2c3cc87 2c3ccb3-2c3ccbb 2c3ccd0 2c3ccf3 2c3cd09-2c3cd21
23ea310 23ea321-23ea324 23ea34e-23ea356 23ea4a8-23ea4cc 23ea663 23ea69a 23ea71d 23ea7ec 23ea8c9-23ea90b
23ebea0 23ebeb1-23ebec5 23ebef7 23ec166-23ec16d 23ec5b4-23ec5d7 23ec5ec-23ec5ef 23ec643-23ec67d 23ec792-23ec7b9 23ecc95-23ecc99 23ecd32 23ecd7a 23ece0e-23ece12 23ed9ae 23edad3-23edae8 23edbc9-23edbde 23ede29-23ede31 23ee127-23ee13c 23ee1cf-23ee1e1 23ee239-23ee246 23ee8ec-23ee918 23eea57-23eea6a 23eeaa1-23eeaa5
RANGES
