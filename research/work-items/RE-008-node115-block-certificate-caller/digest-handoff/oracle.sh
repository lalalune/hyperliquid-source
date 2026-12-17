set -eu
d=$(dirname "$0")
export GO111MODULE=off GOPROXY=off GOPATH="$PWD/work/i3926-oracle"
mkdir -p "$GOPATH/src/golang.org/x/"{sys,crypto}
for pkg in sys/cpu crypto/sha3; do
    cp -R "$(go env GOROOT)/src/vendor/golang.org/x/$pkg" "$GOPATH/src/golang.org/x/${pkg%/*}/"
done
go run "$d/oracle.go"
