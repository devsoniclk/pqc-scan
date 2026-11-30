"""Detection rules.

Each rule maps a regex to a cryptographic primitive and its quantum risk:

* ``broken``   - broken by Shor's algorithm on a cryptographically relevant
                 quantum computer (RSA, ECC, finite-field DH/DSA).
* ``weakened`` - security roughly halved by Grover's algorithm (AES-128,
                 SHA-1-era sizes); upgrade key/digest size.
* ``safe``     - already post-quantum (ML-KEM, ML-DSA, SLH-DSA, ...).
"""
import re
from dataclasses import dataclass
from typing import Pattern, Tuple


@dataclass(frozen=True)
class Rule:
    id: str
    primitive: str
    family: str          # kem | signature | key-agreement | symmetric | hash
    risk: str            # broken | weakened | safe
    pattern: Pattern
    replacement: str

    @property
    def severity(self) -> str:
        return {"broken": "error", "weakened": "warning", "safe": "note"}[self.risk]


def _r(id, primitive, family, risk, regex, replacement):
    return Rule(id, primitive, family, risk, re.compile(regex, re.IGNORECASE), replacement)


ML_KEM = "ML-KEM-768 (FIPS 203), ideally hybrid X25519MLKEM768"
ML_DSA = "ML-DSA-65 (FIPS 204) or SLH-DSA (FIPS 205)"

RULES: Tuple[Rule, ...] = (
    # --- Shor-broken public key crypto ----------------------------------
    _r("PQC001", "RSA", "kem", "broken",
       r"\b(RSA_generate_key(_ex)?|rsa\.generate_private_key|RSA\.generate|generateKeyPair(Sync)?\(\s*['\"]rsa|KeyPairGenerator\.getInstance\(\s*\"RSA|rsa\.GenerateKey|RSA/ECB|RSA-OAEP|RSASSA-PSS|PKCS1v15|new\s+RSACryptoServiceProvider|RSA\.Create\(|-----BEGIN RSA)",
       ML_KEM + " for encryption; " + ML_DSA + " for signatures"),
    _r("PQC002", "ECDSA", "signature", "broken",
       r"\b(ECDSA|ec\.ECDSA|SHA256withECDSA|ecdsa\.(Sign|GenerateKey)|ES256|ES384|ES512|secp256k1|secp256r1|prime256v1|P-256|P-384|NIST\s?P-?521)\b",
       ML_DSA),
    _r("PQC003", "ECDH", "key-agreement", "broken",
       r"\b(ECDH|ec\.ECDH|ecdh\.P256|createECDH|KeyAgreement\.getInstance\(\s*\"ECDH)\b",
       ML_KEM),
    _r("PQC004", "X25519/X448", "key-agreement", "broken",
       r"\b(X25519(?!MLKEM)|X448|curve25519|nacl\.box|crypto_box)\b",
       "hybrid X25519MLKEM768"),
    _r("PQC005", "Ed25519/Ed448", "signature", "broken",
       r"\b(Ed25519|Ed448|EdDSA|nacl\.sign|crypto_sign)\b",
       ML_DSA),
    _r("PQC006", "DSA", "signature", "broken",
       r"\b(DSA_generate|dsa\.generate_private_key|SHA256withDSA|KeyPairGenerator\.getInstance\(\s*\"DSA)",
       ML_DSA),
    _r("PQC007", "Diffie-Hellman (finite field)", "key-agreement", "broken",
       r"\b(DH_generate_parameters|dh\.generate_parameters|createDiffieHellman|DiffieHellman|ffdhe\d{4}|KeyAgreement\.getInstance\(\s*\"DH)",
       ML_KEM),
    # --- Grover-weakened symmetric / hash -------------------------------
    _r("PQC101", "AES-128", "symmetric", "weakened",
       r"\b(AES[-_]?128|aes128|AES/(CBC|GCM|CTR)/\w+.*\b128\b|algorithms\.AES128)",
       "AES-256"),
    _r("PQC102", "SHA-1", "hash", "weakened",
       r"\b(SHA-?1|sha1\(|hashlib\.sha1|MessageDigest\.getInstance\(\s*\"SHA-?1)",
       "SHA-256 or larger (SHA-384 / SHA3-384 for long-term)"),
    _r("PQC103", "MD5", "hash", "weakened",
       r"\b(MD5|md5\(|hashlib\.md5)\b",
       "SHA-256 or larger"),
    _r("PQC104", "3DES", "symmetric", "weakened",
       r"\b(3DES|TripleDES|DESede|des-ede3)\b",
       "AES-256"),
    # --- already post-quantum (good) ------------------------------------
    _r("PQC900", "ML-KEM / Kyber", "kem", "safe",
       r"\b(ML-?KEM(-\d+)?|Kyber(512|768|1024)?|X25519MLKEM768)\b", "-"),
    _r("PQC901", "ML-DSA / Dilithium", "signature", "safe",
       r"\b(ML-?DSA(-\d+)?|Dilithium[235]?)\b", "-"),
    _r("PQC902", "SLH-DSA / SPHINCS+", "signature", "safe",
       r"\b(SLH-?DSA|SPHINCS\+?)\b", "-"),
    _r("PQC903", "FN-DSA / Falcon", "signature", "safe",
       r"\b(FN-?DSA|Falcon-?(512|1024))\b", "-"),
)
