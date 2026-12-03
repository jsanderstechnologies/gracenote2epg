"""
gracenote2epg.downloader.base - HTTP download engine

Handles low-level HTTP downloads with WAF protection, adaptive delays, connection reuse,
and intelligent retry logic. This is the core HTTP engine used by specialized downloaders.
"""

import json
import logging
import random
import time
import urllib.request
import urllib.error
import urllib.parse
from typing import Optional, Dict, Any

import requests
from requests.adapters import HTTPAdapter

from .http import USER_AGENT
from urllib3.util.retry import Retry
import urllib3


class OptimizedDownloader:
    """HTTP download engine with WAF protection and adaptive delays"""

    def __init__(self, base_delay: float = 1.0, min_delay: float = 0.5):
        self.session: Optional[requests.Session] = None
        self.last_request_time = 0
        self.base_delay = base_delay
        self.min_delay = min_delay
        self.current_delay = base_delay
        self.consecutive_failures = 0
        self.consecutive_rate_limits = 0
        self.waf_blocks = 0
        self.total_requests = 0

        # Initialize session
        self.init_session()

    def init_session(self):
        """Initialize optimized session with forced connection reuse"""
        if self.session:
            self.session.close()

        self.session = requests.Session()

        # Realistic headers with forced Keep-Alive
        base_headers = {
            "User-Agent": USER_AGENT,
            "Accept": "application/json, text/html, application/xhtml+xml, */*",
            "Accept-Language": "en-US,en;q=0.9,fr;q=0.8",
            "Accept-Encoding": "gzip, deflate, br",
            "DNT": "1",
            "Connection": "keep-alive",
            "Keep-Alive": "timeout=60, max=100",
            "Upgrade-Insecure-Requests": "1",
            "Cache-Control": "no-cache",
            "Pragma": "no-cache",
        }
        self.session.headers.update(base_headers)

        # Optimized configuration for connection reuse
        retry_strategy = Retry(total=0, backoff_factor=0, status_forcelist=[])  # Don't auto-retry

        # Optimized adapter with minimal connection pool
        adapter = HTTPAdapter(
            pool_connections=1,  # Single connection pool
            pool_maxsize=1,  # Single connection in pool
            max_retries=retry_strategy,
            pool_block=True,  # Block if pool full to force reuse
        )

        self.session.mount("https://", adapter)
        self.session.mount("http://", adapter)

        # Configure urllib3 for persistence
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

        logging.debug("HTTP engine initialized with persistent connections")

    def adaptive_delay(self):
        """Apply adaptive delay between requests"""
        # Calculate adaptive delay
        if self.consecutive_failures > 2:
            self.current_delay = min(self.base_delay * (1.5**self.consecutive_failures), 15.0)
        elif self.consecutive_failures == 0:
            self.current_delay = max(self.min_delay, self.current_delay * 0.95)

        # Add random variation
        delay = self.current_delay + random.uniform(-0.2, 0.5)
        delay = max(self.min_delay, delay)

        # Respect delay since last request
        elapsed = time.time() - self.last_request_time
        if elapsed < delay:
            sleep_time = delay - elapsed
            logging.debug(
                "  Adaptive delay: %.2fs (failures: %d)", sleep_time, self.consecutive_failures
            )
            time.sleep(sleep_time)

        self.last_request_time = time.time()

    def is_waf_blocked(self, response_text: str) -> bool:
        """Detect WAF blocking"""
        waf_indicators = [
            "Human Verification",
            "captcha-container",
            "AwsWafIntegration",
            "403 Forbidden",
            "Access Denied",
            "challenge.js",
        ]
        return any(indicator in response_text for indicator in waf_indicators)

    def handle_waf_block(self, extra_delay_range: tuple = (3, 8)):
        """Handle WAF blocking with appropriate backoff"""
        self.waf_blocks += 1
        self.consecutive_failures += 1
        extra_delay = random.uniform(*extra_delay_range)
        logging.warning("  WAF block detected, backing off %.1fs...", extra_delay)
        time.sleep(extra_delay)

    def handle_rate_limit(self, retry_after: Optional[str] = None) -> float:
        """Handle HTTP 429 rate limiting with escalating cooldown and slower pacing."""
        self.waf_blocks += 1
        self.consecutive_failures += 1
        self.consecutive_rate_limits += 1

        cooldown: Optional[float] = None
        if retry_after is not None:
            try:
                parsed = float(str(retry_after).strip())
                if parsed > 0:
                    cooldown = min(parsed, 180.0)
            except (ValueError, TypeError):
                cooldown = None

        if cooldown is None:
            base = min(15.0 * (1.5 ** (self.consecutive_rate_limits - 1)), 90.0)
            cooldown = base + random.uniform(0.0, 5.0)

        # Slow down subsequent request pacing after hitting a 429 wall
        self.current_delay = min(max(self.current_delay * 1.5, 2.0), 5.0)
        logging.warning(
            "  HTTP 429 rate-limited (streak %d), cooling down %.1fs before retrying...",
            self.consecutive_rate_limits,
            cooldown,
        )
        time.sleep(cooldown)
        self.last_request_time = time.time()
        return cooldown

    def download_with_retry_urllib(
        self,
        url: str,
        data: Optional[bytes] = None,
        max_retries: int = 3,
        timeout: Optional[int] = None,
        max_rate_limit_retries: int = 6,
    ) -> Optional[bytes]:
        """Download using urllib (for series details) with intelligent retry and WAF/429 handling"""
        self.total_requests += 1

        # Adaptive timeouts based on history
        if timeout is None:
            if self.consecutive_failures == 0:
                timeout = 15  # Allow slow overviewDetails responses on attempt 1
            elif self.consecutive_failures == 1:
                timeout = 18
            else:
                timeout = 20

        attempt = 0
        rate_limit_attempts = 0
        while attempt < max_retries:
            self.adaptive_delay()

            current_timeout = timeout + (attempt * 3)  # Increase timeout on each retry

            # Build display URL with parameters
            if data:
                display_url = f'{url}?{data.decode("utf-8") if isinstance(data, bytes) else data}'
            else:
                display_url = url

            logging.debug(
                "  Attempt %d/%d: %s (timeout: %ds)",
                attempt + 1,
                max_retries,
                display_url[:100] + "..." if len(display_url) > 100 else display_url,
                current_timeout,
            )

            try:
                # Use urllib exactly like the original working version
                url_request = urllib.request.Request(
                    url, data=data, headers={"User-Agent": USER_AGENT}
                )
                json_content = urllib.request.urlopen(url_request, timeout=current_timeout).read()

                if json_content and len(json_content) > 10:
                    # Check that it's valid JSON
                    try:
                        json.loads(json_content)
                        self.consecutive_failures = max(0, self.consecutive_failures - 1)
                        self.consecutive_rate_limits = 0
                        logging.debug("  Success: %d bytes received", len(json_content))
                        return json_content
                    except json.JSONDecodeError:
                        logging.warning("  Invalid JSON received on attempt %d", attempt + 1)
                        self.consecutive_failures += 1
                else:
                    logging.warning(
                        "  Empty/small response on attempt %d: %d bytes",
                        attempt + 1,
                        len(json_content) if json_content else 0,
                    )
                    self.consecutive_failures += 1

            except urllib.error.HTTPError as e:
                if e.code == 403:
                    self.handle_waf_block()
                    attempt += 1
                    continue
                if e.code == 429:
                    rate_limit_attempts += 1
                    retry_after = e.headers.get("Retry-After") if getattr(e, "headers", None) else None
                    if rate_limit_attempts <= max_rate_limit_retries:
                        self.handle_rate_limit(retry_after=retry_after)
                        continue
                    logging.warning(
                        "  HTTP 429 persisted after %d cooldown retries", max_rate_limit_retries
                    )
                    break
                logging.warning("  HTTP Error %d on attempt %d: %s", e.code, attempt + 1, e.reason)
                if e.code in [404, 410]:
                    break  # Don't retry for permanent errors
                self.consecutive_failures += 1

            except urllib.error.URLError as e:
                logging.warning("  URL Error on attempt %d: %s", attempt + 1, str(e.reason))
                self.consecutive_failures += 1

            except Exception as e:
                logging.warning("  Unexpected error on attempt %d: %s", attempt + 1, str(e))
                self.consecutive_failures += 1

            attempt += 1
            # Wait before retry
            if attempt < max_retries:
                retry_delay = random.uniform(1, 3)
                time.sleep(retry_delay)

        # All retries failed
        logging.warning("  All %d attempts failed", max_retries)
        return None

    def download_with_retry(
        self,
        url: str,
        method: str = "GET",
        data: Optional[str] = None,
        max_retries: int = 3,
        timeout: Optional[int] = None,
        max_rate_limit_retries: int = 6,
    ) -> Optional[bytes]:
        """Download with intelligent retry, adaptive timeouts and WAF/429 handling (for guide)"""
        self.total_requests += 1

        # Adaptive timeouts based on history
        if timeout is None:
            if self.consecutive_failures == 0:
                timeout = 15
            elif self.consecutive_failures == 1:
                timeout = 18
            else:
                timeout = 20

        attempt = 0
        rate_limit_attempts = 0
        while attempt < max_retries:
            self.adaptive_delay()

            current_timeout = timeout + (attempt * 3)  # Increase timeout on each retry

            # Build display URL with parameters for POST
            if method.upper() == "POST" and data:
                display_url = f"{url}?{data}"
            else:
                display_url = url

            logging.debug(
                "  Attempt %d/%d: %s (timeout: %ds)",
                attempt + 1,
                max_retries,
                display_url[:100] + "..." if len(display_url) > 100 else display_url,
                current_timeout,
            )

            try:
                if method.upper() == "POST":
                    response = self.session.post(
                        url, data=data, timeout=current_timeout, allow_redirects=False
                    )
                else:
                    response = self.session.get(url, timeout=current_timeout, allow_redirects=False)

                # Check WAF / rate-limit blocking
                if response.status_code == 403:
                    self.handle_waf_block()
                    attempt += 1
                    continue

                if response.status_code == 429:
                    rate_limit_attempts += 1
                    retry_after = response.headers.get("Retry-After") if getattr(response, "headers", None) else None
                    if rate_limit_attempts <= max_rate_limit_retries:
                        self.handle_rate_limit(retry_after=retry_after)
                        continue
                    logging.warning(
                        "  HTTP 429 persisted after %d cooldown retries", max_rate_limit_retries
                    )
                    break

                if self.is_waf_blocked(response.text):
                    self.handle_waf_block((5, 12))  # Longer delay for CAPTCHA
                    attempt += 1
                    continue

                # Check response status
                if response.status_code == 200:
                    self.consecutive_failures = max(0, self.consecutive_failures - 1)
                    self.consecutive_rate_limits = 0
                    logging.debug("  Success: %d bytes received", len(response.content))
                    return response.content
                else:
                    logging.warning("  HTTP %d received", response.status_code)
                    if response.status_code in [404, 410]:
                        break  # Don't retry for permanent errors
                    self.consecutive_failures += 1

            except requests.exceptions.Timeout:
                logging.warning("  Timeout (%ds) on attempt %d", current_timeout, attempt + 1)
                self.consecutive_failures += 1

            except requests.exceptions.ConnectionError as e:
                logging.warning("  Connection error on attempt %d: %s", attempt + 1, str(e))
                self.consecutive_failures += 1
                # Force reconnection on connection errors
                self.session.close()
                self.init_session()

            except requests.exceptions.RequestException as e:
                logging.warning("  Request error on attempt %d: %s", attempt + 1, str(e))
                self.consecutive_failures += 1

            attempt += 1
            # Wait before retry
            if attempt < max_retries:
                retry_delay = random.uniform(1, 3)
                time.sleep(retry_delay)

        # All retries failed
        logging.warning("  All %d attempts failed", max_retries)
        return None

    def close(self):
        """Clean shutdown"""
        if self.session:
            self.session.close()
            self.session = None
            logging.debug("HTTP engine closed")

    def get_statistics(self) -> Dict[str, Any]:
        """Get download statistics"""
        return {
            "total_requests": self.total_requests,
            "waf_blocks": self.waf_blocks,
            "consecutive_failures": self.consecutive_failures,
            "current_delay": self.current_delay,
        }

    def __enter__(self):
        """Context manager entry"""
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        """Context manager exit"""
        self.close()


class DownloaderStatsMixin:
    """Shared download counters and statistics for the specialized downloaders.

    The guide and series downloaders both track downloaded/cached/failed counts
    and report the same overall success rate and statistics dict; this mixin owns
    that logic so the two stay in sync.
    """

    downloaded_count: int = 0
    cached_count: int = 0
    failed_count: int = 0
    # Network request counters from the parallel pool (0 in sequential mode,
    # where the shared OptimizedDownloader engine reports its own totals).
    http_requests: int = 0
    rate_limited: int = 0

    def _reset_counters(self):
        self.downloaded_count = 0
        self.cached_count = 0
        self.failed_count = 0
        self.http_requests = 0
        self.rate_limited = 0

    def _calculate_success_rate(self) -> float:
        """Overall success rate (downloads + cache hits) for the stats display."""
        total = self.downloaded_count + self.cached_count + self.failed_count
        if total == 0:
            return 100.0
        return (self.downloaded_count + self.cached_count) / total * 100

    def get_downloader_statistics(self) -> Dict[str, Any]:
        """Statistics dict consumed by the parser/main statistics report."""
        cached_or_downloaded = self.cached_count + self.downloaded_count
        return {
            "downloaded": self.downloaded_count,
            "cached": self.cached_count,
            "failed": self.failed_count,
            "total": self.downloaded_count + self.cached_count + self.failed_count,
            "success_rate": self._calculate_success_rate(),
            "cache_efficiency": (
                (self.cached_count / cached_or_downloaded * 100) if cached_or_downloaded > 0 else 0
            ),
            "http_requests": self.http_requests,
            "rate_limited": self.rate_limited,
        }
