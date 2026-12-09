"""Regression test: Xray runs as nobody; the error log must exist and be writable.

If the error log file is missing, `User=nobody` cannot write it and Xray stops
at startup, so no inbound port opens. `apply()` must create the log first.
"""

import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

# Point every path at a temp dir before importing the app code.
_TMP = Path(tempfile.mkdtemp(prefix="veltrix-perm-test-"))
os.environ.setdefault("VELTRIX_ETC", str(_TMP / "etc"))
os.environ.setdefault("VELTRIX_OPT", str(_TMP / "opt"))
os.environ.setdefault("VELTRIX_LOG", str(_TMP / "varlog"))
os.environ.setdefault("VELTRIX_RUN", str(_TMP / "run"))
os.environ.setdefault("VELTRIX_BACKUPS", str(_TMP / "backups"))

from core import paths  # noqa: E402
from protocols import xray  # noqa: E402


class XrayPermissionFixTest(unittest.TestCase):
    def test_apply_creates_writable_error_log_before_restart(self):
        self.assertFalse((paths.LOG_DIR / "xray-error.log").exists())

        def fake_validate(_tmp_path):
            class _Result:
                ok = True
                out = ""
                err = ""
            return _Result()

        calls = []

        def fake_control(unit, action):
            calls.append((unit, action))
            # At the moment of the restart the log must already exist.
            log = Path(paths.LOG_DIR / "xray-error.log")
            assert log.exists(), "error log missing at restart time"
            class _Result:
                ok = True
                out = ""
                err = ""
            return _Result()

        with mock.patch.object(xray, "binary", return_value="/bin/true"), \
             mock.patch.object(xray, "validate", side_effect=fake_validate), \
             mock.patch.object(xray, "unit", return_value="xray"), \
             mock.patch.object(xray, "config_path", return_value=str(_TMP / "cfg" / "config.json")), \
             mock.patch.object(xray.service, "control", side_effect=fake_control), \
             mock.patch.object(xray.service, "port_listening", return_value=True), \
             mock.patch.object(xray, "wait_until", return_value=True):
            ok, _message = xray.apply({"inbounds": []})

        self.assertTrue(ok)
        log = paths.LOG_DIR / "xray-error.log"
        self.assertTrue(log.exists(), "error log was not created")
        mode = stat.S_IMODE(log.stat().st_mode)
        self.assertEqual(mode & 0o222, 0o222, f"error log mode {oct(mode)} is not writable by all")
        dir_mode = stat.S_IMODE(paths.LOG_DIR.stat().st_mode)
        self.assertEqual(dir_mode & 0o111, 0o111, f"log dir mode {oct(dir_mode)} has no execute bit")
        config = Path(_TMP / "cfg" / "config.json")
        self.assertTrue(config.exists())
        self.assertEqual(stat.S_IMODE(config.stat().st_mode) & 0o444, 0o444)
        parent = config.parent
        self.assertEqual(stat.S_IMODE(parent.stat().st_mode) & 0o111, 0o111)


if __name__ == "__main__":
    unittest.main()
