# github.com/jwx-go/hpkepq/v4 [![Go Reference](https://pkg.go.dev/badge/github.com/jwx-go/hpkepq/v4.svg)](https://pkg.go.dev/github.com/jwx-go/hpkepq/v4)

Post-quantum and PQ/T hybrid HPKE key encryption for
[github.com/lestrrat-go/jwx/v4](https://github.com/lestrrat-go/jwx), following
[draft-ietf-jose-hpke-pq-pqt-02](https://datatracker.ietf.org/doc/html/draft-ietf-jose-hpke-pq-pqt-02).

> **⚠ Experimental.** The specification is an Internet-Draft. Algorithm names, key formats and messages may change
> before it becomes an RFC, and this module will change with it.

# Algorithms

All algorithms use SHAKE256 as the HPKE KDF and AES-256-GCM as the HPKE AEAD.

| `alg`        | HPKE KEM        | `pub` bytes | `priv` bytes |
|--------------|-----------------|-------------|--------------|
| `HPKE-8-KE`  | MLKEM768-P256   | 1249        | 32           |
| `HPKE-9-KE`  | MLKEM768-X25519 | 1216        | 32           |
| `HPKE-10-KE` | MLKEM1024-P384  | 1665        | 32           |
| `HPKE-12-KE` | ML-KEM-768      | 1184        | 64           |
| `HPKE-13-KE` | ML-KEM-1024     | 1568        | 64           |

Keys use the `AKP` JWK key type. The `alg` member selects the algorithm, and a key works with that algorithm only.

The tests decrypt the key encryption examples in Appendix A of the draft.

# Usage

Install the module:

```bash
go get github.com/jwx-go/hpkepq/v4
```

Importing it registers the algorithms. See [`hpkepq_example_test.go`](./hpkepq_example_test.go) for a runnable
example that generates a key, publishes the public JWK, encrypts and decrypts.

On Go 1.26, build with `GOEXPERIMENT=jsonv2`, as jwx/v4 requires.

# Limitations

- The integrated encryption algorithms (`HPKE-8`, `HPKE-9`, `HPKE-10`, `HPKE-12`, `HPKE-13`) are not implemented.
- HPKE PSK mode and `recipient_extra_info` are not implemented.
- The draft requires every recipient of a message with multiple recipients to use a quantum-resistant key management
  algorithm. Neither this module nor jwx checks that.
- Do not import this module together with [`reddy-pqchpke`](https://github.com/jwx-go/reddy-pqchpke). Both register
  the name `HPKE-10-KE`, for different algorithms.

# Related modules

[`mlkem`](https://github.com/jwx-go/mlkem) implements the `ML-KEM-*` algorithms of `draft-ietf-jose-pqc-kem-05`.
Its keys and messages are not compatible with the ones in this module.
