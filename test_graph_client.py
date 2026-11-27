import unittest
from unittest.mock import patch, Mock
from graph_client import fetch_signin_pages, get_signins
from datetime import datetime, timezone


class TestGraphClient(unittest.TestCase):

    def test_pagination(self):
        page1 = {
            "value": [
                {"id": "signin-1"},
                {"id": "signin-2"}
            ],
            "@odata.nextLink": "https://graph.microsoft.com/v1.0/auditLogs/signIns?$skiptoken=abc"
        }

        page2 = {
            "value": [
                {"id": "signin-3"}
            ]
        }

        response1 = Mock()
        response1.status_code = 200
        response1.json.return_value = page1

        response2 = Mock()
        response2.status_code = 200
        response2.json.return_value = page2

        with patch("graph_client.requests.get") as mock_get:
            mock_get.side_effect = [response1, response2]

            result = fetch_signin_pages(
                token="dummy-token",
                params={"$top": 100}
            )

            self.assertEqual(
                result,
                [
                    {"id": "signin-1"},
                    {"id": "signin-2"},
                    {"id": "signin-3"}
                ]
            )

            self.assertEqual(mock_get.call_count, 2)

    def test_retrieval_period_above_maximum(self):
        with self.assertRaises(ValueError):
            get_signins(days=31)

    def test_zero_retrieval_period(self):
        with self.assertRaises(ValueError):
            get_signins(days=0)

    def test_negative_retrieval_period(self):
        with self.assertRaises(ValueError):
            get_signins(days=-1)

    def test_default_retrieval_period(self):
        with patch("graph_client.get_access_token") as mock_auth, \
             patch("graph_client.fetch_signin_pages") as mock_fetch, \
             patch("graph_client.datetime") as mock_datetime:
    
            mock_auth.return_value = "dummy-token"
            mock_fetch.return_value = [{"id": "signin-1"}]
            mock_datetime.now.return_value = datetime(2026, 11, 27, 12, 0, 0, tzinfo=timezone.utc)

            result = get_signins()

            self.assertEqual(result, mock_fetch.return_value)
            mock_auth.assert_called_once()
            mock_fetch.assert_called_once_with(mock_auth.return_value,
                {"$top": 100,
                 "$filter": "createdDateTime ge 2026-11-26T12:00:00Z"}
            )

    def test_seven_day_retrieval_period(self):
        with patch("graph_client.get_access_token") as mock_auth, \
             patch("graph_client.fetch_signin_pages") as mock_fetch, \
             patch("graph_client.datetime") as mock_datetime:
    
            mock_auth.return_value = "dummy-token"
            mock_fetch.return_value = [{"id": "signin-1"}]
            mock_datetime.now.return_value = datetime(2026, 11, 27, 12, 0, 0, tzinfo=timezone.utc)

            result = get_signins(7)

            self.assertEqual(result, mock_fetch.return_value)
            mock_auth.assert_called_once()
            mock_fetch.assert_called_once_with(mock_auth.return_value,
                {"$top": 100,
                 "$filter": "createdDateTime ge 2026-11-20T12:00:00Z"}
            )

    def test_thirty_day_retrieval_period(self):
        with patch("graph_client.get_access_token") as mock_auth, \
             patch("graph_client.fetch_signin_pages") as mock_fetch, \
             patch("graph_client.datetime") as mock_datetime:
    
            mock_auth.return_value = "dummy-token"
            mock_fetch.return_value = [{"id": "signin-1"}]
            mock_datetime.now.return_value = datetime(2026, 11, 27, 12, 0, 0, tzinfo=timezone.utc)

            result = get_signins(30)

            self.assertEqual(result, mock_fetch.return_value)
            mock_auth.assert_called_once()
            mock_fetch.assert_called_once_with(mock_auth.return_value,
                {"$top": 100,
                 "$filter": "createdDateTime ge 2026-10-28T12:00:00Z"}
            )


if __name__ == "__main__":
    unittest.main()