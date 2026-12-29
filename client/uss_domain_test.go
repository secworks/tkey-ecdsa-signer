package main

import (
	"bytes"
	"testing"
)

func TestUSSDomain(t *testing.T) {
	userUSS := []byte{0, 'u', 's', 'e', 'r', '\n', 0xff}
	t.Parallel()
	for i, curve := range []string{"p256", "p384", "p521"} {
		prefix := "tkey-ecdsa-signer:v1:" + curve + "\x00"
		for _, user := range [][]byte{nil, userUSS} {
			got := signerUSS(curves[i], user)
			want := append([]byte(prefix), user...)
			if !bytes.Equal(got, want) {
				t.Fatalf("%s USS encoding = %x, want %x", curve, got, want)
			}

		}
	}
}
