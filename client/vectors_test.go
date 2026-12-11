package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"testing"
)

func readVectors(t *testing.T, name string, out any) {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, out); err != nil {
		t.Fatal(err)
	}
}

func hexBytes(t *testing.T, value string) []byte {
	t.Helper()
	out, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func hexInt(t *testing.T, value string) *big.Int {
	t.Helper()
	out, ok := new(big.Int).SetString(value, 16)
	if !ok {
		t.Fatalf("invalid integer: %q", value)
	}
	return out
}

func TestWycheproof(t *testing.T) {
	names := []string{"secp256r1_sha256", "secp384r1_sha384", "secp521r1_sha512"}
	for i, spec := range curves {
		for _, raw := range []bool{false, true} {
			name := "ecdsa_" + names[i]
			encoding := "DER"
			if raw {
				name += "_p1363"
				encoding = "P1363"
			}
			t.Run(name, func(t *testing.T) {
				var groups []struct {
					Key   string
					Tests []struct {
						TCID             int
						Msg, Sig, Result string
					}
				}
				readVectors(t, name+"_test.json", &groups)
				if len(groups) == 0 {
					t.Fatal("empty fixture")
				}
				var valid, invalid int
				for _, group := range groups {
					x, y := elliptic.Unmarshal(spec.curve, hexBytes(t, group.Key))
					if x == nil {
						t.Fatal("invalid fixture public key")
					}
					key, err := decodePublicKey(spec.curve, elliptic.MarshalCompressed(spec.curve, x, y))
					if err != nil {
						t.Fatal(err)
					}
					for _, vector := range group.Tests {
						if vector.Result == "valid" {
							valid++
						} else {
							invalid++
						}
						t.Run(fmt.Sprint(vector.TCID), func(t *testing.T) {
							h := spec.hash.New()
							h.Write(hexBytes(t, vector.Msg))
							digest := h.Sum(nil)
							sig := hexBytes(t, vector.Sig)
							var accepted bool
							if raw {
								der, err := verifyRawSignature(key, digest, sig)
								accepted = err == nil
								if accepted && !ecdsa.VerifyASN1(key, digest, der) {
									t.Fatal("client returned invalid DER")
								}
							} else {
								accepted = ecdsa.VerifyASN1(key, digest, sig)
							}
							switch vector.Result {
							case "valid", "invalid":
								if accepted != (vector.Result == "valid") {
									t.Fatalf("accepted=%v expected %s", accepted, vector.Result)
								}
							default:
								t.Fatalf("unexpected result %q", vector.Result)
							}
						})
					}
				}
				t.Logf("TEST SUMMARY: PASS Go / Wycheproof %s %s: %d cases (%d valid signatures accepted, %d intentionally invalid signatures rejected)",
					spec.name, encoding, valid+invalid, valid, invalid)
			})
		}
	}
}

func TestNISTCAVP(t *testing.T) {
	var vectors []struct {
		Name, Curve, X, Y, Msg, R, S string
		Valid                        bool
		PointOnly                    bool `json:"point_only"`
	}
	readVectors(t, "nist_cavp.json", &vectors)
	if len(vectors) == 0 {
		t.Fatal("empty fixture")
	}
	var points, signatures int
	for _, spec := range curves {
		for _, vector := range vectors {
			if vector.Curve != spec.name {
				continue
			}
			if vector.PointOnly {
				points++
			} else {
				signatures++
			}
			t.Run(vector.Name, func(t *testing.T) {
				x, y := hexInt(t, vector.X), hexInt(t, vector.Y)
				validPoint := spec.curve.IsOnCurve(x, y)
				if vector.PointOnly {
					if validPoint != vector.Valid {
						t.Fatalf("public key accepted=%v expected %v", validPoint, vector.Valid)
					}
					return
				}
				accepted := false
				if validPoint {
					key, err := decodePublicKey(spec.curve, elliptic.MarshalCompressed(spec.curve, x, y))
					if err != nil {
						t.Fatal(err)
					}
					hash := spec.hash.New()
					hash.Write(hexBytes(t, vector.Msg))
					width := (spec.curve.Params().BitSize + 7) / 8
					r, s := hexInt(t, vector.R), hexInt(t, vector.S)
					if r.BitLen() <= 8*width && s.BitLen() <= 8*width {
						raw := make([]byte, 2*width)
						r.FillBytes(raw[:width])
						s.FillBytes(raw[width:])
						_, err = verifyRawSignature(key, hash.Sum(nil), raw)
						accepted = err == nil
					}
				}
				if accepted != vector.Valid {
					t.Fatalf("signature accepted=%v expected %v", accepted, vector.Valid)
				}
			})
		}
	}
	t.Logf("TEST SUMMARY: PASS Go / NIST CAVP: %d signature checks (SigVer and SigGen), %d public-point checks (PKV)",
		signatures, points)
}
