// Command tkey-ecdsa-sign signs files with the TKey ECDSA device app.
package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	_ "crypto/sha256"
	_ "crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"os"
	"strings"

	"github.com/tillitis/tkeyclient"
)

type curveSpec struct {
	name  string
	id    byte
	curve elliptic.Curve
	hash  crypto.Hash
}

var curves = []curveSpec{
	{"P-256", 1, elliptic.P256(), crypto.SHA256},
	{"P-384", 2, elliptic.P384(), crypto.SHA384},
	{"P-521", 3, elliptic.P521(), crypto.SHA512},
}

type command struct {
	code byte
	size tkeyclient.CmdLen
}

func (c command) Code() byte                    { return c.code }
func (c command) CmdLen() tkeyclient.CmdLen     { return c.size }
func (c command) Endpoint() tkeyclient.Endpoint { return tkeyclient.DestApp }
func (c command) String() string                { return fmt.Sprintf("ECDSA command 0x%02x", c.code) }

type signer struct {
	device  *tkeyclient.TillitisKey
	id      int
	timerHz uint32
	curveID byte
}

// send creates a zero-padded frame and advances the transaction ID.
func (s *signer) send(cmd command, payload []byte) error {
	s.id = (s.id + 1) & 3
	frame, err := tkeyclient.NewFrameBuf(cmd, s.id)
	if err != nil {
		return err
	}
	if len(payload) > len(frame)-2 {
		return errors.New("request payload too large")
	}
	copy(frame[2:], payload)
	return s.device.Write(frame)
}

// receive reads one reply matching the current transaction.
func (s *signer) receive(cmd command) ([]byte, error) {
	frame, _, err := s.device.ReadFrame(cmd, s.id)
	if err != nil {
		return nil, err
	}
	return frame[2:], nil
}

// identify checks that the device is running the expected app protocol.
func (s *signer) identify() error {
	if err := s.send(command{9, tkeyclient.CmdLen1}, nil); err != nil {
		return err
	}
	reply, err := s.receive(command{10, tkeyclient.CmdLen32})
	if err != nil {
		return err
	}
	if string(reply[:8]) != "tk1 ecds" || binary.LittleEndian.Uint32(reply[8:12]) != 1 {
		return errors.New("unexpected app identity; unplug and reconnect the TKey")
	}
	s.timerHz = binary.LittleEndian.Uint32(reply[12:16])
	s.curveID = reply[16]
	return nil
}

// printTiming reports device compute time to stderr without changing binary output.
func (s *signer) printTiming(curve, operation string, encoded []byte) {
	if s.timerHz == 0 {
		return
	}
	ticks := binary.LittleEndian.Uint32(encoded)
	seconds := float64(ticks) / float64(s.timerHz)
	fmt.Fprintf(os.Stderr, "%s: %s %.3f s (%d device ticks)\n", curve, operation, seconds, ticks)
}

// publicKey reads and validates the compressed SEC 1 point.
func (s *signer) publicKey(spec curveSpec) (*ecdsa.PublicKey, error) {
	if err := s.send(command{1, tkeyclient.CmdLen4}, []byte{spec.id}); err != nil {
		return nil, err
	}
	reply, err := s.receive(command{2, tkeyclient.CmdLen128})
	if err != nil {
		return nil, err
	}
	width := (spec.curve.Params().BitSize + 7) / 8
	key, err := decodePublicKey(spec.curve, reply[:1+width])
	if err != nil {
		return nil, err
	}
	s.printTiming(spec.name, "public key", reply[1+width:1+width+4])
	return key, nil
}

// decodePublicKey validates the compressed SEC 1 point returned by the device.
func decodePublicKey(curve elliptic.Curve, point []byte) (*ecdsa.PublicKey, error) {
	x, y := elliptic.UnmarshalCompressed(curve, point)
	if x == nil {
		return nil, errors.New("invalid device public key")
	}
	return &ecdsa.PublicKey{Curve: curve, X: x, Y: y}, nil
}

// verifyRawSignature checks fixed-width r || s and encodes a valid signature as DER.
func verifyRawSignature(key *ecdsa.PublicKey, digest, signature []byte) ([]byte, error) {
	width := (key.Curve.Params().BitSize + 7) / 8
	if len(signature) != 2*width {
		return nil, errors.New("invalid device signature length")
	}
	r := new(big.Int).SetBytes(signature[:width])
	s := new(big.Int).SetBytes(signature[width:])
	if !ecdsa.Verify(key, digest, r, s) {
		return nil, errors.New("device signature failed verification")
	}
	return asn1.Marshal(struct{ R, S *big.Int }{r, s})
}

// sign requests a touch-authorized signature and verifies it before returning DER.
func (s *signer) sign(spec curveSpec, digest []byte, key *ecdsa.PublicKey) ([]byte, error) {
	if len(digest) != spec.hash.Size() {
		return nil, errors.New("unexpected digest length")
	}
	fmt.Fprintf(os.Stderr, "%s: touch the TKey when it flashes green.\n", spec.name)
	if err := s.send(command{7, tkeyclient.CmdLen128}, append([]byte{spec.id}, digest...)); err != nil {
		return nil, err
	}
	first, err := s.receive(command{8, tkeyclient.CmdLen128})
	if err != nil {
		return nil, fmt.Errorf("wait for signature (touch timeout or device error): %w", err)
	}
	second, err := s.receive(command{12, tkeyclient.CmdLen128})
	if err != nil {
		return nil, err
	}
	width := (spec.curve.Params().BitSize + 7) / 8
	signature := make([]byte, 2*width)
	copy(signature[:width], first[:width])
	copy(signature[width:], second[:width])
	der, err := verifyRawSignature(key, digest, signature)
	if err != nil {
		return nil, err
	}
	s.printTiming(spec.name, "signing", second[width:width+4])
	return der, nil
}

// hashFile streams a file through the selected curve's hash function.
func hashFile(path string, algorithm crypto.Hash) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	hash := algorithm.New()
	if _, err := io.Copy(hash, file); err != nil {
		return nil, err
	}
	return hash.Sum(nil), nil
}

// signerUSS encodes the signing purpose and curve before the optional raw USS.
func signerUSS(spec curveSpec, userUSS []byte) []byte {
	curve := strings.ToLower(strings.ReplaceAll(spec.name, "-", ""))
	return append([]byte("tkey-ecdsa-signer:v1:"+curve+"\x00"), userUSS...)
}

// run loads the app when the firmware loader is active and services one CLI operation.
func run(device *tkeyclient.TillitisKey, app string, spec curveSpec, inputPath string, testDevice bool, ussFile string) error {
	loader, err := device.FirmwareActive()
	if err != nil {
		return err
	}
	if !loader && testDevice {
		return errors.New("unplug and reconnect the TKey to start the test in loader mode")
	}
	if loader {
		if spec.id == 0 {
			spec = curves[1] // Default to P-384 for a freshly loaded app.
		}
		var userUSS []byte
		switch ussFile {
		case "":
		case "-":
			userUSS, err = io.ReadAll(os.Stdin)
		default:
			userUSS, err = os.ReadFile(ussFile)
		}
		if err != nil {
			clear(userUSS)
			return fmt.Errorf("read USS: %w", err)
		}
		uss := signerUSS(spec, userUSS)
		clear(userUSS)
		err = device.LoadAppFromFile(app, uss)
		clear(uss)
		if err != nil {
			return err
		}
	}
	device.SetReadTimeoutNoErr(90)
	s := signer{device: device}
	if err := s.identify(); err != nil {
		return err
	}
	if s.curveID != 0 {
		if int(s.curveID) > len(curves) {
			return fmt.Errorf("unsupported device curve ID %d", s.curveID)
		}
		deviceCurve := curves[s.curveID-1]
		if spec.id != 0 && spec.id != deviceCurve.id {
			return fmt.Errorf("device app uses %s, requested %s; unplug and reconnect to select a different curve", deviceCurve.name, spec.name)
		}
		spec = deviceCurve
	} else if spec.id == 0 {
		spec = curves[1] // Default to P-384 before any curve has been selected.
	}
	if testDevice {
		key, err := s.publicKey(spec)
		if err != nil {
			return fmt.Errorf("%s public key: %w", spec.name, err)
		}
		hash := spec.hash.New()
		hash.Write([]byte("TKey ECDSA hardware test"))
		if _, err := s.sign(spec, hash.Sum(nil), key); err != nil {
			return fmt.Errorf("%s: %w", spec.name, err)
		}
		fmt.Printf("%s: signature verified\n", spec.name)
		return nil
	}
	var digest []byte
	if inputPath != "" {
		digest, err = hashFile(inputPath, spec.hash)
		if err != nil {
			return err
		}
	}
	key, err := s.publicKey(spec)
	if err != nil {
		return err
	}
	if digest == nil {
		data, err := x509.MarshalPKIXPublicKey(key)
		if err != nil {
			return err
		}
		return pem.Encode(os.Stdout, &pem.Block{Type: "PUBLIC KEY", Bytes: data})
	}
	signature, err := s.sign(spec, digest, key)
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(signature)
	return err
}

func main() {
	port := flag.String("port", "", "TKey serial port")
	app := flag.String("app", "build/tkey-ecdsa-signer.bin", "device app binary")
	curve := flag.String("curve", "", "select the curve when unselected (default P-384)")
	publicOnly := flag.Bool("public-key-only", false, "write the PEM public key to stdout")
	testDevice := flag.Bool("test-device", false, "load the app and touch-test the selected curve")
	ussFile := flag.String("uss-file", "", "append raw USS bytes at app load (FILE or - for stdin)")
	flag.Parse()

	var spec curveSpec
	for _, candidate := range curves {
		if candidate.name == *curve {
			spec = candidate
		}
	}
	if *curve != "" && spec.id == 0 {
		log.Fatalf("unsupported curve: %q", *curve)
	}
	switch {
	case *publicOnly && *testDevice:
		log.Fatal("-public-key-only and -test-device cannot be used together")
	case (*publicOnly || *testDevice) && flag.NArg() != 0:
		log.Fatal("this operation takes no input file")
	case !*publicOnly && !*testDevice && (flag.NArg() != 1 || flag.Arg(0) == ""):
		log.Fatal("provide one file to sign; the DER signature is written to stdout")
	}
	tkeyclient.SilenceLogging()
	device := tkeyclient.New()
	if err := device.Connect(*port, tkeyclient.NoRemoteClose()); err != nil {
		log.Fatal(err)
	}
	err := run(device, *app, spec, flag.Arg(0), *testDevice, *ussFile)
	closeErr := device.Close()
	if err := errors.Join(err, closeErr); err != nil {
		log.Fatal(err)
	}
}
