#!/usr/bin/env python3
"""Tests for the ODR prototype. Run: python3 -m unittest -v test_odr"""
from __future__ import annotations

import base64
import json
import os
import pathlib
import tempfile
import threading
import unittest
import urllib.request


tmp = tempfile.mkdtemp(prefix="odr-test-")
os.environ["ODR_DATA"] = tmp
import odr  # noqa: E402


class OdrTest(unittest.TestCase):
    def setUp(self):
        for path in (odr.RECORDS, odr.ANCHORS):
            if path.exists():
                path.unlink()
        for path in odr.PUBLISHED.iterdir():
            if path.is_file():
                path.unlink()

    def test_hash_and_sealed_record(self):
        doc = b"my secret invention"
        digest = odr.sha256_bytes(doc)
        record, error = odr.make_record({"title": "T", "document_hash": digest, "mode": "sealed"})
        self.assertIsNone(error)
        self.assertEqual(record["state"], "Sealed")
        self.assertFalse((odr.PUBLISHED / digest).exists())
        self.assertTrue(odr.verify_chain()[0])

    def test_published_requires_matching_file(self):
        doc = b"published idea"
        digest = odr.sha256_bytes(doc)
        bad, error = odr.make_record(
            {
                "title": "P",
                "document_hash": digest,
                "mode": "published",
                "file_b64": base64.b64encode(b"other").decode(),
            }
        )
        self.assertIsNone(bad)
        self.assertIn("does not match", error)
        record, error = odr.make_record(
            {
                "title": "P",
                "document_hash": digest,
                "mode": "published",
                "file_b64": base64.b64encode(doc).decode(),
            }
        )
        self.assertIsNone(error)
        self.assertEqual(record["state"], "Published")
        self.assertEqual((odr.PUBLISHED / digest).read_bytes(), doc)

    def test_proof_verification_and_tamper(self):
        doc = b"the evidence"
        record, _ = odr.make_record({"title": "E", "document_hash": odr.sha256_bytes(doc)})
        proof = odr.proof_for(record["record_id"])
        self.assertTrue(odr.verify_proof(proof, doc)[0])
        self.assertFalse(odr.verify_proof(proof, b"different file")[0])
        proof["anchor"]["anchor_hash"] = "0" * 64
        self.assertFalse(odr.verify_proof(proof, doc)[0])

    def test_duplicate_and_bad_input(self):
        digest = odr.sha256_bytes(b"dup")
        self.assertIsNone(odr.make_record({"title": "D", "document_hash": digest})[1])
        _, error = odr.make_record({"title": "D", "document_hash": digest})
        self.assertIn("already exists", error)
        _, error = odr.make_record({"title": "", "document_hash": digest})
        self.assertIn("Title", error)
        _, error = odr.make_record({"title": "X", "document_hash": "abc"})
        self.assertIn("64-character", error)
        _, error = odr.make_record(
            {"title": "X", "document_hash": odr.sha256_bytes(b"z"), "mode": "bogus"}
        )
        self.assertIn("mode", error)

    def test_http_round_trip(self):
        httpd = odr.ThreadingHTTPServer(("127.0.0.1", 0), odr.Handler)
        port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{port}"
        try:
            doc = b"http test doc"
            payload = json.dumps(
                {"title": "HTTP", "document_hash": odr.sha256_bytes(doc)}
            ).encode()
            request = urllib.request.Request(
                base + "/api/records",
                data=payload,
                headers={"Content-Type": "application/json"},
            )
            record = json.loads(urllib.request.urlopen(request).read())
            self.assertEqual(record["title"], "HTTP")
            proof = json.loads(
                urllib.request.urlopen(
                    base + f"/api/records/{record['record_id']}/proof"
                ).read()
            )
            self.assertTrue(odr.verify_proof(proof, doc)[0])
            page = urllib.request.urlopen(base + f"/record/{record['record_id']}").read().decode()
            self.assertIn("HTTP", page)
            packet = urllib.request.urlopen(base + f"/export/{record['record_id']}").read().decode()
            self.assertIn("PROVISIONAL FILING PACKET", packet)
            chain = json.loads(urllib.request.urlopen(base + "/api/chain").read())
            self.assertTrue(chain["ok"])
        finally:
            httpd.shutdown()
            httpd.server_close()


if __name__ == "__main__":
    unittest.main()
