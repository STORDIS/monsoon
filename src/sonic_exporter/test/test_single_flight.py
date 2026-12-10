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
"""Tests for SingleFlightCollector.

Run from the src/ folder:  python -m unittest discover -s sonic_exporter/test -t .
"""

import threading
import unittest
from unittest import mock

from sonic_exporter import utilities
from sonic_exporter.utilities import SingleFlightCollector

TIMEOUT = 5


class _WaitObservedEvent(threading.Event):
    """An Event that tells the test when a thread starts waiting on it."""

    def __init__(self):
        super().__init__()
        self.someone_waits = threading.Event()

    def wait(self, timeout=None):
        self.someone_waits.set()
        return super().wait(timeout)


class _ObservedFlight(utilities._Flight):
    def __init__(self):
        super().__init__()
        self.done = _WaitObservedEvent()


class _BlockingCollector:
    """Counts its collections; each one blocks until the test releases it."""

    def __init__(self, error=None):
        self.calls = 0
        self.error = error
        self.started = threading.Event()
        self.release = threading.Event()

    def collect(self):
        self.calls += 1
        self.started.set()
        self.release.wait(TIMEOUT)
        if self.error is not None:
            raise self.error
        yield f"metrics of collection {self.calls}"


class _Scrape(threading.Thread):
    def __init__(self, collector):
        super().__init__(daemon=True)
        self.collector = collector
        self.result = None
        self.error = None

    def run(self):
        try:
            self.result = self.collector.collect()
        except Exception as error:
            self.error = error


class SingleFlightCollectorTest(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.object(utilities, "_Flight", _ObservedFlight)
        patcher.start()
        self.addCleanup(patcher.stop)

    def _start_overlapping_scrapes(self, wrapped):
        """Start a scrape, then a second one while the first is collecting."""
        collector = SingleFlightCollector(wrapped)
        first = _Scrape(collector)
        first.start()
        self.assertTrue(wrapped.started.wait(TIMEOUT))
        flight = collector._running
        second = _Scrape(collector)
        second.start()
        self.assertTrue(flight.done.someone_waits.wait(TIMEOUT))
        wrapped.release.set()
        first.join(TIMEOUT)
        second.join(TIMEOUT)
        self.assertFalse(first.is_alive() or second.is_alive())
        return collector, first, second

    def test_overlapping_scrapes_share_one_collection(self):
        wrapped = _BlockingCollector()
        _, first, second = self._start_overlapping_scrapes(wrapped)
        self.assertEqual(wrapped.calls, 1)
        self.assertEqual(first.result, ["metrics of collection 1"])
        self.assertIs(second.result, first.result)

    def test_scrape_after_a_finished_collection_collects_again(self):
        wrapped = _BlockingCollector()
        wrapped.release.set()
        collector = SingleFlightCollector(wrapped)
        self.assertEqual(collector.collect(), ["metrics of collection 1"])
        self.assertEqual(collector.collect(), ["metrics of collection 2"])
        self.assertEqual(wrapped.calls, 2)

    def test_error_reaches_every_waiting_scrape_and_next_scrape_retries(self):
        error = RuntimeError("redis unavailable")
        wrapped = _BlockingCollector(error=error)
        collector, first, second = self._start_overlapping_scrapes(wrapped)
        self.assertIs(first.error, error)
        self.assertIs(second.error, error)
        wrapped.error = None
        self.assertEqual(collector.collect(), ["metrics of collection 2"])


if __name__ == "__main__":
    unittest.main()
