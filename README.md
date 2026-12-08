# CA Inspector 1.0.0

Read-only CA bundle and verified TLS diagnostics for Linux. GPLv3.

## Installation

Python 3.10+ and cryptography 42+ are required. On distributions with older packaged versions, use a virtual environment.

```sh
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
python3 main.py --help
```

## Usage

```sh
python3 main.py --inventory
python3 main.py --host example.org --host example.net --workers 4
python3 main.py --host example.org --min-tls 1.3 --json
python3 main.py --cafile /path/to/bundle.pem --strict
python3 -m unittest -v
```

The JSON report includes X.509 inventory, SHA-256 fingerprints, duplicate counts, SANs, effective trust sources, OpenSSL statistics and verified peer metadata. Python 3.13+ exposes verified chain retrieval; earlier versions report an empty chain. A parsed certificate is not necessarily trusted. Hashed CA directories may load lazily. Probe timing includes DNS, TCP and TLS, and the socket timeout is not a global deadline. Strict mode fails on reported warnings; inventory expiration alone is not a warning. Failed handshakes remain failed; no unverified fallback is implemented. No trust-store modifications are performed. Bundle reads are limited to 32 MiB. JSON schema extends the original format. Some legacy roots may trigger cryptography deprecation warnings. No live endpoint or cross-distribution testing has been performed.
