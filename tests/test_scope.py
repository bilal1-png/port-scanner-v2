import os
import tempfile
import unittest

from scanner.scope import check_scope


class ScopeTest(unittest.TestCase):
    def setUp(self):
        fd, self.path = tempfile.mkstemp(suffix=".txt")
        with os.fdopen(fd, "w") as f:
            f.write("127.0.0.1\n")

    def tearDown(self):
        os.unlink(self.path)

    def test_allowed(self):
        ip = check_scope("127.0.0.1", path=self.path, log=False)
        self.assertEqual(ip, "127.0.0.1")

    def test_refused(self):
        with self.assertRaises(ValueError):
            check_scope("8.8.8.8", path=self.path, log=False)


if __name__ == "__main__":
    unittest.main()
