import ssl
import tempfile
import unittest
from pathlib import Path
from main import inspect_bundle, parse_target, create_context, safe_text, build_report
from inventory import inventory

class InspectorTests(unittest.TestCase):
    def test_invalid_certificate(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'bad.pem'
            path.write_text('-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n')
            result = inspect_bundle(str(path))
            self.assertEqual(result.valid_pem_blocks, 0)
            self.assertEqual(result.invalid_pem_blocks, 1)

    def test_ipv6(self):
        self.assertEqual(parse_target('[::1]:8443', 443), ('::1', 8443))
        with self.assertRaises(ValueError):
            parse_target('[example.org]', 443)

    def test_verification(self):
        context = create_context(None, None)
        self.assertTrue(context.check_hostname)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)

    def test_capath(self):
        with tempfile.TemporaryDirectory() as directory:
            report = build_report([], 443, None, directory, 1, 30)
            self.assertIsNone(report.effective_sources['cafile'])
            self.assertIsNone(report.bundle.path)

    def test_safe_text(self):
        self.assertNotIn('\x1b', safe_text('\x1b[31m'))

    def test_duplicates(self):
        cert = ssl.create_default_context().get_ca_certs(binary_form=True)[0]
        pem = ssl.DER_cert_to_PEM_cert(cert).encode()
        result = inventory(pem + pem)
        self.assertEqual(list(result['duplicates'].values()), [2])

if __name__ == '__main__':
    unittest.main()
