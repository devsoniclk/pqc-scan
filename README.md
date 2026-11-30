# pqc-scan

**Find the cryptography in your codebase that a quantum computer will break, and get a migration inventory.**

NIST finalised the post-quantum standards in 2024: ML-KEM (FIPS 203), ML-DSA (FIPS 204) and SLH-DSA (FIPS 205). Governments now have deprecation deadlines for RSA and ECC; NIST IR 8547 targets disallowing them by 2035. Adversaries are already doing "harvest now, decrypt later". The first step of any migration is an **inventory**: you have to know where you use RSA, ECDSA, ECDH, X25519 and the rest. `pqc-scan` produces that inventory in seconds.

- Zero dependencies, pure Python 3.9+
- Detects RSA, ECDSA (incl. JWT `ES256`, `secp256k1`), ECDH, X25519/X448, Ed25519, DSA and finite-field DH, all of which Shor's algorithm breaks
- Flags Grover-weakened primitives (AES-128, SHA-1, MD5, 3DES)
- Recognises code that already uses PQC (ML-KEM, ML-DSA, SLH-DSA, Falcon, hybrid `X25519MLKEM768`) and reports a **PQ readiness %**
- Outputs: human text, JSON, **SARIF 2.1.0** (GitHub code scanning), **CycloneDX 1.6 CBOM**
- Works across Python, JS/TS, Go, Rust, Java/Kotlin, C/C++, C#, Ruby, PHP, Swift, Solidity, config files and PEMs

## Install

```bash
pip install git+https://github.com/devsoniclk/pqc-scan
```

## Use

```bash
pqc-scan ./my-service
pqc-scan . -f sarif -o pqc.sarif      # upload to GitHub code scanning
pqc-scan . -f cbom  -o cbom.json      # crypto bill of materials
pqc-scan . --fail-on broken           # CI gate
```

```
BROKEN  PQC001 src/auth/keys.py:14:7  RSA
         -> migrate to ML-KEM-768 (FIPS 203), ideally hybrid X25519MLKEM768 for encryption; ML-DSA-65 (FIPS 204) or SLH-DSA (FIPS 205) for signatures
BROKEN  PQC002 src/auth/jwt.ts:3:9  ECDSA
         -> migrate to ML-DSA-65 (FIPS 204) or SLH-DSA (FIPS 205)
WEAK    PQC102 scripts/etag.py:8:5  SHA-1
         -> migrate to SHA-256 or larger (SHA-384 / SHA3-384 for long-term)
PQ-SAFE PQC900 infra/tls.yaml:12:11  ML-KEM / Kyber

2 quantum-broken, 1 weakened, 1 post-quantum uses. PQ readiness: 25.0%
```

Suppress a line with a `pqc-scan: ignore` comment.

## GitHub Action

```yaml
- run: pip install git+https://github.com/devsoniclk/pqc-scan && pqc-scan . -f sarif -o pqc.sarif
- uses: github/codeql-action/upload-sarif@v3
  with: { sarif_file: pqc.sarif }
```

## How it works and its limits

This is a fast, pattern-based scanner. It will have some false positives, for example the string `P-256` in docs, and it won't see crypto chosen at runtime or hidden inside dependencies. Use it as the first inventory pass, then confirm the hot spots with a deeper analysis. Contributions of rules for more languages and libraries are welcome.

## Roadmap

- [ ] Dependency-level detection (lockfiles: `cryptography`, `node-forge`, `golang.org/x/crypto`, ...)
- [ ] TLS endpoint probing (does the server offer `X25519MLKEM768`?)
- [ ] Certificate/keystore scanning (key sizes, algorithms, expiry vs. migration date)

## License

MIT
