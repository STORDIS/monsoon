# Copyright 2026 STORDIS GmbH
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
"""Tests for the timeout of vtysh commands.

Run from the src/ folder:  python -m unittest discover -s sonic_exporter/test -t .
"""

import os
import stat
import tempfile
import time
import unittest
from unittest import mock

from sonic_exporter import vtysh as vtysh_module
from sonic_exporter.vtysh import VtySH

TIMEOUT = 0.5


class VtyshTimeoutTest(unittest.TestCase):
    """Runs VtySH against a fake vtysh script that is first on PATH."""

    def setUp(self):
        bin_dir = tempfile.TemporaryDirectory()
        self.addCleanup(bin_dir.cleanup)
        self.bin_dir = bin_dir.name
        path = self.bin_dir + os.pathsep + os.environ.get("PATH", "")
        for patcher in (
            mock.patch.dict(os.environ, {"PATH": path}),
            mock.patch.object(vtysh_module, "command_timeout", TIMEOUT),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def _fake_vtysh(self, script):
        path = os.path.join(self.bin_dir, "vtysh")
        with open(path, "w") as file:
            file.write("#!/bin/sh\n" + script + "\n")
        os.chmod(path, os.stat(path).st_mode | stat.S_IEXEC)

    def test_output_is_parsed(self):
        self._fake_vtysh("""echo '{"default": {"routes": {}}}'""")
        result = VtySH().run_command("show ip route vrf all summary")
        self.assertEqual(result, {"default": {"routes": {}}})

    def test_hanging_command_is_killed(self):
        # Like the vtysh wrapper on SONiC (docker exec), the script runs a child
        # process that keeps stdout open after the script itself is killed.
        self._fake_vtysh("sleep 5\n:")
        start = time.monotonic()
        with self.assertLogs("sonic_exporter.vtysh", "WARNING"):
            result = VtySH().run_command("show bgp vrf all summary")
        self.assertEqual(result, {})
        self.assertLess(time.monotonic() - start, 3)


if __name__ == "__main__":
    unittest.main()
