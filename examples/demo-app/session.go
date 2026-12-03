package session

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
)

// Classical key agreement, still used by older clients.
func classic() (*ecdh.PrivateKey, error) { return ecdh.X25519().GenerateKey(rand.Reader) }

// New code path: ML-KEM-768 (FIPS 203) from the Go standard library.
func pq() (*mlkem.DecapsulationKey768, error) { return mlkem.GenerateKey768() }
