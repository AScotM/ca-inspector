"""Read-only X.509 inventory using the cryptography library."""
import hashlib
import re
import ssl
from datetime import datetime, timezone
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes

MAX_BUNDLE = 32 * 1024 * 1024
PEM_PATTERN = re.compile(rb'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----', re.S)


def describe(cert):
    now = datetime.now(timezone.utc)
    start = cert.not_valid_before_utc
    end = cert.not_valid_after_utc
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        names = san.get_values_for_type(x509.DNSName)
        addresses = [str(value) for value in san.get_values_for_type(x509.IPAddress)]
    except x509.ExtensionNotFound:
        names, addresses = [], []
    try:
        is_ca = cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound:
        is_ca = None
    return {
        'fingerprint': cert.fingerprint(hashes.SHA256()).hex(),
        'subject': cert.subject.rfc4514_string(),
        'issuer': cert.issuer.rfc4514_string(),
        'serial': format(cert.serial_number, 'x'),
        'not_before': start.isoformat(),
        'not_after': end.isoformat(),
        'days_remaining': (end - now).days,
        'status': 'not_yet_valid' if now < start else 'expired' if now > end else 'valid',
        'is_ca': is_ca,
        'dns_names': names,
        'ip_addresses': addresses,
        'signature_oid': cert.signature_algorithm_oid.dotted_string,
    }


def read_bundle(path):
    if not Path(path).is_file():
        raise ValueError('CA bundle must be a regular file')
    with open(path, 'rb') as stream:
        data = stream.read(MAX_BUNDLE + 1)
    if len(data) > MAX_BUNDLE:
        raise ValueError('CA bundle exceeds 32 MiB limit')
    return data


def inventory(data):
    records, errors = [], []
    for index, match in enumerate(PEM_PATTERN.finditer(data), 1):
        try:
            records.append(describe(x509.load_pem_x509_certificate(match.group())))
        except (ValueError, TypeError) as exc:
            errors.append(f'Block {index}: {exc}')
    counts = {}
    for record in records:
        key = record['fingerprint']
        counts[key] = counts.get(key, 0) + 1
    return {
        'sha256': hashlib.sha256(data).hexdigest(),
        'certificates': records,
        'errors': errors,
        'duplicates': {key: count for key, count in counts.items() if count > 1},
    }
