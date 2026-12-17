// Independent offline Keccak implementation supplied by Go's vendored x/crypto.
package main

import (
	"fmt"
	"golang.org/x/crypto/sha3"
)

func main() {
	for _, n := range []int{0, 1, 106, 107, 108, 242, 243, 244, 4096} {
		h := sha3.NewLegacyKeccak256()
		h.Write([]byte("Hyperliquid Consensus Payload"))
		for i := 0; i < n; i++ {
			h.Write([]byte{byte(i)})
		}
		fmt.Printf("%d %x\n", n, h.Sum(nil))
	}
}
