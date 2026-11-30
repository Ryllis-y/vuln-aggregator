import unittest
from email.message import Message
from urllib.error import HTTPError, URLError
from unittest.mock import patch

from vuln_aggregator.adapters._common import JsonClient
from vuln_aggregator.models import SourceFetchError


class TestAdapterTransport(unittest.TestCase):
    @patch("vuln_aggregator.adapters._common.urlopen", side_effect=URLError(TimeoutError()))
    def test_timeout_retries_once(self, open_url):
        with self.assertRaises(SourceFetchError) as raised:
            JsonClient("osv")("https://example.com/query")
        self.assertEqual(raised.exception.kind, "timeout")
        self.assertTrue(raised.exception.retryable)
        self.assertEqual(open_url.call_count, 2)

    @patch("vuln_aggregator.adapters._common.urlopen")
    def test_rate_limit_does_not_retry_immediately(self, open_url):
        headers = Message()
        headers["Retry-After"] = "120"
        open_url.side_effect = HTTPError("https://example.com/query", 429, "Too many requests", headers, None)
        with self.assertRaises(SourceFetchError) as raised:
            JsonClient("osv")("https://example.com/query")
        self.assertEqual(raised.exception.kind, "rate_limited")
        self.assertTrue(raised.exception.retryable)
        open_url.assert_called_once()
