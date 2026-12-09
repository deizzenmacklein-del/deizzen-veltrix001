import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class EntrypointTest(unittest.TestCase):
    def test_wsbridge_receives_its_arguments(self):
        """`veltrix wsbridge --listen host:port` must reach the bridge parser."""
        with tempfile.TemporaryDirectory() as tmp:
            proc = subprocess.Popen(
                [sys.executable, os.path.join(ROOT, "veltrix.py"), "wsbridge",
                 "--listen", "127.0.0.1:10016", "--target", "127.0.0.1:22",
                 "--path", "/sshws"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                import time
                time.sleep(1.5)
                self.assertIsNone(proc.poll(), "bridge exited early")
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()


if __name__ == "__main__":
    unittest.main()
