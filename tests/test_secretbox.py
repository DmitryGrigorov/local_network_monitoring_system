"""Secret protection: round-trip, the base64 fallback, unreadable blobs. Values are invented.
python -m unittest discover -s tests"""
import base64
import os
import platform
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from backend import secretbox  # noqa: E402

SECRET = "invented-пароль 123 ✓"
ON_WINDOWS = platform.system().lower().startswith("win")


class RoundTripTest(unittest.TestCase):
    def test_round_trip(self):
        for text in (SECRET, "a", "x" * 5000, "строка\nс переносом", "  spaces kept  "):
            self.assertEqual(secretbox.reveal(secretbox.protect(text)), text)

    def test_blob_is_ascii_with_a_known_prefix_and_hides_the_text(self):
        blob = secretbox.protect(SECRET)
        self.assertTrue(blob.isascii())
        self.assertTrue(blob.startswith(("dp:", "b64:")))
        self.assertNotIn("invented", blob)

    def test_empty_stays_empty(self):
        self.assertEqual(secretbox.protect(""), "")
        self.assertEqual(secretbox.protect(None), "")
        self.assertEqual(secretbox.reveal(""), "")
        self.assertEqual(secretbox.reveal(None), "")

    @unittest.skipUnless(ON_WINDOWS, "DPAPI exists on Windows only")
    def test_windows_uses_dpapi_not_plain_base64(self):
        blob = secretbox.protect(SECRET)
        self.assertTrue(blob.startswith("dp:"))
        self.assertNotIn(SECRET.encode("utf-8"), base64.b64decode(blob[3:]))


class FallbackTest(unittest.TestCase):
    def test_other_systems_store_marked_base64(self):
        with mock.patch.object(secretbox, "_IS_WIN", False), mock.patch.object(secretbox, "_dpapi") as dpapi:
            blob = secretbox.protect(SECRET)
            dpapi.assert_not_called()
            self.assertEqual(blob, "b64:" + base64.b64encode(SECRET.encode("utf-8")).decode("ascii"))
            self.assertEqual(secretbox.reveal(blob), SECRET)

    def test_dpapi_refusal_falls_back_to_base64(self):
        with mock.patch.object(secretbox, "_IS_WIN", True), mock.patch.object(secretbox, "_dpapi", side_effect=OSError("DPAPI отказал")):
            blob = secretbox.protect(SECRET)
        self.assertTrue(blob.startswith("b64:"))
        self.assertEqual(secretbox.reveal(blob), SECRET)

    def test_dpapi_blob_is_passed_through_base64(self):
        with mock.patch.object(secretbox, "_IS_WIN", True), mock.patch.object(secretbox, "_dpapi", return_value=b"\x00\xffsealed") as dpapi:
            blob = secretbox.protect(SECRET)
        dpapi.assert_called_once_with(SECRET.encode("utf-8"), True)
        self.assertEqual(blob, "dp:" + base64.b64encode(b"\x00\xffsealed").decode("ascii"))
        with mock.patch.object(secretbox, "_dpapi", return_value=SECRET.encode("utf-8")) as dpapi:
            self.assertEqual(secretbox.reveal(blob), SECRET)
        dpapi.assert_called_once_with(b"\x00\xffsealed", False)


class UnreadableTest(unittest.TestCase):
    def test_unknown_format_reads_as_empty(self):
        for blob in ("garbage", "plain:text", "B64:QQ==", SECRET):
            self.assertEqual(secretbox.reveal(blob), "", blob)

    def test_damaged_base64_reads_as_empty(self):
        self.assertEqual(secretbox.reveal("b64:!!!not base64!!!"), "")
        self.assertEqual(secretbox.reveal("b64:" + base64.b64encode(b"\xff\xfe\xfd").decode()), "")   # not UTF-8

    def test_blob_from_another_account_reads_as_empty(self):
        with mock.patch.object(secretbox, "_dpapi", side_effect=OSError("DPAPI отказал")):
            self.assertEqual(secretbox.reveal("dp:" + base64.b64encode(b"sealed elsewhere").decode()), "")

    def test_damaged_dpapi_blob_reads_as_empty(self):
        self.assertEqual(secretbox.reveal("dp:" + base64.b64encode(b"definitely not a DPAPI blob").decode()), "")
        self.assertEqual(secretbox.reveal("dp:%%%"), "")


if __name__ == "__main__":
    unittest.main()
