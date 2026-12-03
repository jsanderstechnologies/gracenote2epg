"""Tests for sequential HTTP 429 cooldown handling and 15s series timeout."""

import io
import unittest
import urllib.error
from unittest.mock import MagicMock, patch

from gracenote2epg.downloader.base import OptimizedDownloader
from gracenote2epg.downloader.series import SeriesDownloader


class _FakeUrlResponse:
    def __init__(self, body: bytes):
        self._body = body

    def read(self):
        return self._body


class _FakeRequestsResponse:
    def __init__(self, status_code: int, content: bytes = b"{}", headers=None):
        self.status_code = status_code
        self.content = content
        self.text = content.decode("utf-8", errors="replace")
        self.headers = headers or {}


class SequentialRateLimitTests(unittest.TestCase):
    def test_urllib_429_cools_down_and_recovers(self):
        engine = OptimizedDownloader(base_delay=0.0, min_delay=0.0)
        sleeps = []

        err_429 = urllib.error.HTTPError(
            url="https://example.test/api",
            code=429,
            msg="Too Many Requests",
            hdrs={"Retry-After": "42"},
            fp=io.BytesIO(b"rate limited"),
        )
        ok_body = b'{"seriesId": "SH03715567", "title": "Recovered Show"}'

        calls = {"n": 0}

        def fake_urlopen(req, timeout=None):
            calls["n"] += 1
            if calls["n"] == 1:
                raise err_429
            return _FakeUrlResponse(ok_body)

        with patch("gracenote2epg.downloader.base.time.sleep", side_effect=sleeps.append), patch(
            "gracenote2epg.downloader.base.urllib.request.urlopen", side_effect=fake_urlopen
        ):
            content = engine.download_with_retry_urllib(
                "https://example.test/api", data=b"programSeriesID=SH03715567", timeout=15
            )

        self.assertEqual(content, ok_body)
        self.assertEqual(calls["n"], 2)
        self.assertIn(42.0, sleeps)
        self.assertEqual(engine.consecutive_rate_limits, 0)
        self.assertEqual(engine.waf_blocks, 1)
        self.assertGreaterEqual(engine.current_delay, 2.0)

    def test_urllib_429_escalates_without_retry_after_and_caps_retries(self):
        engine = OptimizedDownloader(base_delay=0.0, min_delay=0.0)
        sleeps = []

        def always_429(req, timeout=None):
            raise urllib.error.HTTPError(
                url="https://example.test/api",
                code=429,
                msg="Too Many Requests",
                hdrs={},
                fp=io.BytesIO(b"rate limited"),
            )

        with patch("gracenote2epg.downloader.base.time.sleep", side_effect=sleeps.append), patch(
            "gracenote2epg.downloader.base.urllib.request.urlopen", side_effect=always_429
        ):
            content = engine.download_with_retry_urllib(
                "https://example.test/api", max_rate_limit_retries=3
            )

        self.assertIsNone(content)
        # 3 cooldown sleeps before giving up on the 4th 429
        cooldowns = [s for s in sleeps if s >= 15.0]
        self.assertEqual(len(cooldowns), 3)
        self.assertGreater(cooldowns[2], cooldowns[0])

    def test_requests_429_cools_down_and_recovers(self):
        engine = OptimizedDownloader(base_delay=0.0, min_delay=0.0)
        sleeps = []
        responses = iter(
            [
                _FakeRequestsResponse(429, b"Too Many Requests", headers={"Retry-After": "25"}),
                _FakeRequestsResponse(200, b'{"channels": []}'),
            ]
        )
        engine.session.get = MagicMock(side_effect=lambda *a, **kw: next(responses))

        with patch("gracenote2epg.downloader.base.time.sleep", side_effect=sleeps.append):
            content = engine.download_with_retry("https://example.test/grid")

        self.assertEqual(content, b'{"channels": []}')
        self.assertIn(25.0, sleeps)
        self.assertEqual(engine.consecutive_rate_limits, 0)

    def test_series_downloader_uses_15s_timeout(self):
        http_engine = MagicMock()
        http_engine.download_with_retry_urllib.return_value = b'{"title": "Test Show"}'
        cache_manager = MagicMock()
        cache_manager.save_series_details.return_value = True

        sd = SeriesDownloader(http_engine, cache_manager)
        ok = sd._download_single_series("SH0001", 1, 1)

        self.assertTrue(ok)
        _, kwargs = http_engine.download_with_retry_urllib.call_args
        self.assertEqual(kwargs.get("timeout"), 15)

    def test_lineup_manager_extracts_headend_for_cable_and_ota(self):
        from gracenote2epg.config.lineup import LineupManager

        mgr = LineupManager()
        ota = mgr.get_lineup_config({"zipcode": "92101", "lineupid": "auto"}, "USA")
        self.assertEqual(ota["headend_id"], "lineupId")
        self.assertEqual(ota["device_type"], "-")

        cable = mgr.get_lineup_config({"zipcode": "92101", "lineupid": "USA-CA04486-X"}, "USA")
        self.assertEqual(cable["headend_id"], "CA04486")
        self.assertEqual(cable["device_type"], "X")

        can_basic = mgr.get_lineup_config(
            {"zipcode": "J3B1M4", "lineupid": "CAN-0004268-DEFAULT"}, "CAN"
        )
        self.assertEqual(can_basic["headend_id"], "0004268")
        self.assertEqual(can_basic["device_type"], "-")


if __name__ == "__main__":
    unittest.main()
