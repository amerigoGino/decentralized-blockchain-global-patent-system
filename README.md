# Decentralized Blockchain Global Patent System

An **Open Disclosure Registry (ODR)** Phase 1 prototype. It hashes a document in
the browser, records the hash in a JSONL register, creates a local hash-chain
anchor, verifies files against records, and exports a provisional-filing packet.

> **Prototype only:** this is not a blockchain, patent office, legal filing, or
> substitute for legal advice. The anchor is a local hash chain and can be
> rewritten by anyone who controls the server or its data. A record does not
> establish inventorship, ownership, novelty, or patent rights. Do not rely on
> this prototype for legal deadlines or as the sole copy of evidence.

## Requirements

- Python 3.10 or newer
- No third-party Python packages

## Run locally

```sh
python3 odr.py
```

Open <http://127.0.0.1:8090>. The server binds to loopback by default.

Configuration:

| Variable | Default | Description |
| --- | --- | --- |
| `ODR_PORT` | `8090` | HTTP port |
| `ODR_DATA` | `./data` beside `odr.py` | Directory for records and published files |
| `ODR_VERBOSE` | unset | Set to enable HTTP request logging |

Sealed mode sends only the document's SHA-256 digest and metadata to the local
server. Published mode sends the full file and stores it in `data/published`.
Published files are limited to 10 MiB.

## Verify a proof offline

Download a record's proof JSON from the record page or the
`/api/records/<record_id>/proof` endpoint, then run:

```sh
python3 verify.py proof.json
python3 verify.py proof.json document.pdf
```

The first command checks the proof's internal hash consistency. The second
also checks that the file matches the recorded SHA-256 digest. These checks do
not make the local anchor independently trustworthy.

## Tests

```sh
python3 -m unittest -v test_odr
```

The prototype has no authentication, access control, external timestamping,
or production deployment hardening. Do not expose it to an untrusted network.
