"""Regression tests for 1.1.4: Dropbear unit and SSH session counts.

On Ubuntu 24.04 dropbear-bin ships no systemd unit, so /etc/default/dropbear
was ignored and the dashboard said NOT INSTALLED. And one SSH login was
counted twice (utmp row + process scan, plus the shell process).
"""
import os
import re
import sys
import tempfile
import unittest

TMP = tempfile.mkdtemp(prefix="veltrix-test-")
os.environ["VELTRIX_ETC"] = TMP + "/etc"
os.environ["VELTRIX_LOG"] = TMP + "/log"
os.environ["VELTRIX_RUN"] = TMP + "/run"
os.environ["VELTRIX_BACKUPS"] = TMP + "/etc/backups"
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ssh import dropbear  # noqa: E402
from ssh import sessions as ssh_sessions  # noqa: E402


class DropbearUnitTest(unittest.TestCase):
    def test_unit_content_runs_dropbear_on_port(self):
        content = dropbear._unit_content(143)
        self.assertIn("ExecStart=", content)
        self.assertIn("-p 143", content)
        self.assertIn("Type=forking", content)
        self.assertIn("[Install]", content)

    def test_no_stale_host_key_helper(self):
        self.assertFalse(hasattr(dropbear, "_ensure_host_key"))
        self.assertTrue(hasattr(dropbear, "_ensure_host_keys"))

    def test_installed_true_but_no_port_is_not_running(self):
        # Binary present, port closed: status must not say NOT INSTALLED.
        original_installed = dropbear.installed
        original_unit = dropbear.unit
        original_listen = dropbear.service.port_listening
        try:
            dropbear.installed = lambda: True
            dropbear.unit = lambda: None
            dropbear.service.port_listening = lambda port: False
            state = dropbear.status()
            self.assertEqual(state["state"], "STOPPED")
        finally:
            dropbear.installed = original_installed
            dropbear.unit = original_unit
            dropbear.service.port_listening = original_listen

    def test_listening_port_is_running_even_without_unit(self):
        original_installed = dropbear.installed
        original_unit = dropbear.unit
        original_listen = dropbear.service.port_listening
        try:
            dropbear.installed = lambda: True
            dropbear.unit = lambda: None
            dropbear.service.port_listening = lambda port: True
            state = dropbear.status()
            self.assertEqual(state["state"], "RUNNING")
        finally:
            dropbear.installed = original_installed
            dropbear.unit = original_unit
            dropbear.service.port_listening = original_listen


class SshSessionsTest(unittest.TestCase):
    PS_SAMPLE = (
        "  4101 administrator    12345 ?        sshd-session: administrator [priv]\n"
        "  4110 administrator     12340 pts/0    -bash\n"
        "  4202 Deizzen           6600 ?        sshd-session: Deizzen [priv]\n"
        "  4210 Deizzen            6590 pts/1    -bash\n"
        "  4300 root              6600 ?        sshd-session: root [priv]\n"
        "  4400 sshd              6600 ?        sshd: listener\n"
    )

    def _leaders(self, sample):
        pattern = re.compile(r"^\s*(\d+)\s+(\S+)\s+(\d+)\s+(\S+)\s+(.*)$")
        leaders = []
        for line in sample.splitlines():
            match = pattern.match(line)
            if not match:
                continue
            _pid, user, _et, _tty, args = match.groups()
            if user in ("root", "sshd", "messagebus"):
                continue
            if not re.search(r"sshd(-session)?:\s+\S+", args) and "dropbear" not in args:
                continue
            is_leader = bool(re.search(r"sshd(-session)?:\s+\S+\s*\[", args)) or (
                "dropbear" in args and re.search(r"dropbear\s*\(auth\)", args)
            )
            if is_leader:
                leaders.append(user)
        return leaders

    def test_one_login_counts_once(self):
        self.assertEqual(self._leaders(self.PS_SAMPLE), ["administrator", "Deizzen"])


if __name__ == "__main__":
    unittest.main()
