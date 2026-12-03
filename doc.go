// Package hpkepq adds post-quantum and PQ/T hybrid HPKE key encryption to
// github.com/lestrrat-go/jwx/v4, following draft-ietf-jose-hpke-pq-pqt-02.
//
// Import the package to register its algorithms and AKP JWK conversions:
//
//	import "github.com/jwx-go/hpkepq/v4"
//
// The algorithms are HPKE-8-KE, HPKE-9-KE, HPKE-10-KE, HPKE-12-KE and
// HPKE-13-KE. All of them use SHAKE256 as the HPKE KDF and AES-256-GCM as the
// HPKE AEAD, through the Go standard library's crypto/hpke.
//
// The specification is an Internet-Draft. Algorithm names, key formats and
// messages may change before it becomes an RFC.
//
// The package does not implement the integrated encryption algorithms
// (HPKE-8, HPKE-9, HPKE-10, HPKE-12 and HPKE-13), HPKE PSK mode, or the
// recipient_extra_info input.
//
// The draft requires that every recipient of a message with multiple
// recipients uses a quantum-resistant key management algorithm. Neither this
// package nor jwx checks that.
//
// Do not import this package together with github.com/jwx-go/reddy-pqchpke.
// Both register the name HPKE-10-KE, for different algorithms.
//
// Registration runs from init() and panics if it fails.
package hpkepq
