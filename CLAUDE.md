# AGENTS.md

`github.com/jwx-go/hpkepq/v4`: PQ and PQ/T hybrid HPKE key encryption for jwx/v4.
Spec: `draft-ietf-jose-hpke-pq-pqt-02`, `-KE` algorithms only.

## Files

| File | Owns |
|------|------|
| `hpkepq.go` | algorithm identifiers, KEM table, HPKE info, `init()` registration |
| `keys.go` | `PublicKey` / `PrivateKey`, `jwebb.HPKEKeyEncrypter` / `Decrypter` |
| `jwk.go` | AKP JWK import and export |
| `testdata/` | `-KE` examples extracted from the draft, Appendix A |

## Commands

- Go 1.26: `GOEXPERIMENT=jsonv2 go test ./...`. Go 1.27+: do not set it.
- Lint: `golangci-lint run ./...`, version pinned in `.github/workflows/lint.yml`.

## Rules

- HPKE operations MUST use stdlib `crypto/hpke`. NEVER hand-roll a key schedule or KEM.
- Draft revision changes → update `testdata/` from the new Appendix A in the same commit.
- `init()` MUST panic when a `Register*` call fails.
- CI workflows and `.golangci.yml` come from `.companions/templates/` in jwx → edit the template there.
