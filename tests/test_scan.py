import json
import os
import tempfile
import unittest

from pqc_scan import scan_text, scan_path
from pqc_scan.report import to_sarif, to_cbom, summary
from pqc_scan.cli import main


class ScanTests(unittest.TestCase):
    def test_python_rsa(self):
        f = scan_text("key = rsa.generate_private_key(public_exponent=65537, key_size=2048)")
        self.assertEqual(f[0].rule_id, "PQC001")
        self.assertEqual(f[0].risk, "broken")

    def test_jwt_es256_and_go_ecdsa(self):
        ids = {f.rule_id for f in scan_text('alg: "ES256"\npriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)')}
        self.assertIn("PQC002", ids)

    def test_hybrid_is_safe_not_broken(self):
        f = scan_text("groups = X25519MLKEM768")
        self.assertEqual({x.risk for x in f}, {"safe"})

    def test_weakened(self):
        ids = {f.rule_id for f in scan_text("h = hashlib.sha1(data)\ncipher = AES-128")}
        self.assertEqual(ids, {"PQC102", "PQC101"})

    def test_ignore_comment(self):
        self.assertEqual(scan_text("md5(x)  # pqc-scan: ignore"), [])

    def test_summary_readiness(self):
        s = summary(scan_text("ML-KEM-768\nRSA-OAEP"))
        self.assertEqual(s["readiness_pct"], 50.0)

    def test_sarif_and_cbom_valid_json(self):
        f = scan_text("ECDH\nEd25519")
        sarif = json.loads(to_sarif(f))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["results"]), 2)
        cbom = json.loads(to_cbom(f))
        self.assertEqual(cbom["specVersion"], "1.6")

    def test_walk_and_fail_on(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "node_modules"))
            with open(os.path.join(d, "node_modules", "x.js"), "w") as fh:
                fh.write("RSA-OAEP")
            with open(os.path.join(d, "a.js"), "w") as fh:
                fh.write("crypto.createECDH('prime256v1')")
            res = scan_path(d)
            self.assertTrue(all("node_modules" not in r.path for r in res))
            self.assertTrue(res)
            self.assertEqual(main([d, "--fail-on", "broken", "-o", os.path.join(d, "r.txt")]), 1)


if __name__ == "__main__":
    unittest.main()
