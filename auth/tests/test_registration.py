"""Credential handling for the GitHub manifest callback (no network)."""
import importlib.util
import json
from pathlib import Path
import stat
import tempfile
import unittest


spec = importlib.util.spec_from_file_location(
    'registration', Path(__file__).resolve().parents[1] / 'register-github.py')
registration = importlib.util.module_from_spec(spec)
spec.loader.exec_module(registration)


class CredentialsTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.data = {'owner': {'login': 'example'}, 'client_id': 'test-client',
                     'client_secret': 'test-secret', 'pem': 'test-key'}

    def test_wrong_owner_writes_nothing(self):
        with self.assertRaises(ValueError):
            registration.install_credentials(self.root, self.data, 'different')
        self.assertEqual(list(self.root.iterdir()), [])

    def test_missing_secret_writes_nothing(self):
        del self.data['client_secret']
        with self.assertRaises(ValueError):
            registration.install_credentials(self.root, self.data, 'example')
        self.assertEqual(list(self.root.iterdir()), [])

    def test_private_files_preserve_other_providers_and_app_key(self):
        providers = self.root / 'providers.json'
        providers.write_text(json.dumps({'google': {'client_id': 'existing'}}))
        registration.install_credentials(self.root, self.data, 'EXAMPLE')
        self.assertEqual(json.loads(providers.read_text()), {
            'google': {'client_id': 'existing'},
            'github': {'client_id': 'test-client', 'client_secret': 'test-secret'}})
        self.assertEqual(json.loads((self.root / 'github-app.json').read_text()),
                         self.data)
        for path in self.root.iterdir():
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_existing_provider_is_never_overwritten(self):
        registration.install_credentials(self.root, self.data, 'example')
        original = {p.name: p.read_bytes() for p in self.root.iterdir()}
        self.data['client_secret'] = 'replacement'
        with self.assertRaises(ValueError):
            registration.install_credentials(self.root, self.data, 'example')
        self.assertEqual({p.name: p.read_bytes() for p in self.root.iterdir()}, original)


if __name__ == '__main__':
    unittest.main()
