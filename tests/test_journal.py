"""Plain-text journal: one line per record, a file per day, the tail for the UI, cleanup of old days.
Everything is written into a temporary folder.
python -m unittest discover -s tests"""
import os
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from backend import journal  # noqa: E402


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.dir = self.tmp.name
        self.pc = mock.patch.dict(journal._cleaned, {"day": None})
        self.pc.start()

    def tearDown(self):
        self.pc.stop()
        self.tmp.cleanup()

    def read(self, ts=None):
        with open(journal.path_for(self.dir, ts), encoding="utf-8") as f:
            return f.read().splitlines()

    def touch(self, name, text="old\n"):
        os.makedirs(journal.folder(self.dir), exist_ok=True)
        with open(os.path.join(journal.folder(self.dir), name), "w", encoding="utf-8") as f:
            f.write(text)

    def files(self):
        return sorted(os.listdir(journal.folder(self.dir)))

    def day(self, back=0):
        return time.strftime("%Y-%m-%d", time.localtime(time.time() - back * 86400))


class PathTest(Base):
    def test_folder_and_file_of_a_day(self):
        ts = time.mktime((2026, 3, 9, 12, 0, 0, 0, 0, -1))
        self.assertEqual(journal.folder(self.dir), os.path.join(self.dir, "journal"))
        self.assertEqual(journal.path_for(self.dir, ts), os.path.join(self.dir, "journal", "2026-03-09.log"))

    def test_today_by_default(self):
        self.assertEqual(os.path.basename(journal.path_for(self.dir)), self.day() + ".log")

    def test_flat(self):
        self.assertEqual(journal._flat("  one  \n\n  two\r\nthree  "), "one / two / three")
        self.assertEqual(journal._flat("single"), "single")
        self.assertEqual(journal._flat(""), "")
        self.assertEqual(journal._flat(12.5), "12.5")
        self.assertEqual(journal._flat(None), "None")


class WriteTest(Base):
    def test_first_write_creates_the_folder_and_the_file(self):
        self.assertFalse(os.path.exists(journal.folder(self.dir)))
        self.assertTrue(journal.write(self.dir, "СОБЫТИЕ", "alert", "текст"))
        self.assertEqual(self.files(), [self.day() + ".log"])

    def test_line_format(self):
        t = list(time.localtime(time.time() - 86400))                     # yesterday, 07:05:03
        t[3:6] = 7, 5, 3
        ts = time.mktime(time.struct_time(t))
        journal.write(self.dir, "ДОЗОР", "bad   ", "Интернет напрямую: не отвечает", ts=ts)
        self.assertEqual(self.read(ts), [self.day(1) + " 07:05:03 | ДОЗОР   | bad | Интернет напрямую: не отвечает"])

    def test_kind_is_padded_so_columns_line_up(self):
        journal.write(self.dir, "СОБЫТИЕ", "a")
        journal.write(self.dir, "ДОЗОР", "b")
        a, b = self.read()
        self.assertEqual(a.index(" | a"), b.index(" | b"))

    def test_record_without_fields(self):
        journal.write(self.dir, "СЛУЖБА")
        self.assertRegex(self.read()[0], r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d \| СЛУЖБА $")

    def test_multiline_text_stays_one_line(self):
        journal.write(self.dir, "СОБЫТИЕ", "alert", "первая\n  вторая  \n\nтретья")
        self.assertEqual(len(self.read()), 1)
        self.assertTrue(self.read()[0].endswith("| alert | первая / вторая / третья"))

    def test_lines_are_appended_in_order(self):
        for i in range(3):
            journal.write(self.dir, "СОБЫТИЕ", f"запись {i}")
        self.assertEqual([l.rsplit(" | ", 1)[1] for l in self.read()], ["запись 0", "запись 1", "запись 2"])

    def test_the_day_of_the_record_picks_the_file(self):
        yesterday = time.time() - 86400
        journal.write(self.dir, "СОБЫТИЕ", "вчера", ts=yesterday)
        journal.write(self.dir, "СОБЫТИЕ", "сегодня")
        self.assertEqual(self.files(), sorted([self.day(1) + ".log", self.day() + ".log"]))
        self.assertTrue(self.read(yesterday)[0].endswith("вчера"))

    def test_failure_is_swallowed(self):
        blocker = os.path.join(self.dir, "plain-file")
        with open(blocker, "w") as f:
            f.write("x")
        self.assertFalse(journal.write(blocker, "СОБЫТИЕ", "x"))          # a file where the data folder should be
        with mock.patch("builtins.open", side_effect=OSError("disk full")):
            self.assertFalse(journal.write(self.dir, "СОБЫТИЕ", "x"))


class TailTest(Base):
    def test_no_journal_yet(self):
        self.assertEqual(journal.tail(self.dir), [])

    def test_last_lines_of_today(self):
        for i in range(10):
            journal.write(self.dir, "СОБЫТИЕ", f"n{i}")
        got = journal.tail(self.dir, 3)
        self.assertEqual([l.rsplit(" | ", 1)[1] for l in got], ["n7", "n8", "n9"])

    def test_short_today_is_topped_up_from_yesterday_in_time_order(self):
        journal.write(self.dir, "СОБЫТИЕ", "y1", ts=time.time() - 86400)
        journal.write(self.dir, "СОБЫТИЕ", "y2", ts=time.time() - 86400)
        journal.write(self.dir, "СОБЫТИЕ", "t1")
        self.assertEqual([l.rsplit(" | ", 1)[1] for l in journal.tail(self.dir, 200)], ["y1", "y2", "t1"])
        self.assertEqual([l.rsplit(" | ", 1)[1] for l in journal.tail(self.dir, 2)], ["y2", "t1"])

    def test_yesterday_is_not_read_when_today_is_enough(self):
        journal.write(self.dir, "СОБЫТИЕ", "y1", ts=time.time() - 86400)
        journal.write(self.dir, "СОБЫТИЕ", "t1")
        journal.write(self.dir, "СОБЫТИЕ", "t2")
        self.assertEqual([l.rsplit(" | ", 1)[1] for l in journal.tail(self.dir, 2)], ["t1", "t2"])

    def test_the_day_before_yesterday_is_never_shown(self):
        journal.write(self.dir, "СОБЫТИЕ", "old", ts=time.time() - 2 * 86400)
        self.assertEqual(journal.tail(self.dir), [])


class CleanupTest(Base):
    def test_days_older_than_the_limit_are_removed_on_the_first_write_of_a_day(self):
        self.touch("2000-01-01.log")
        self.touch(self.day(journal.KEEP_DAYS + 2) + ".log")
        self.touch(self.day(journal.KEEP_DAYS - 2) + ".log")
        self.touch("notes.txt")                                           # not ours
        self.touch("1999-01-01.txt")
        journal.write(self.dir, "СОБЫТИЕ", "x")
        self.assertEqual(self.files(), sorted(["1999-01-01.txt", "notes.txt", self.day(journal.KEEP_DAYS - 2) + ".log",
                                               self.day() + ".log"]))

    def test_cleanup_runs_once_a_day(self):
        journal.write(self.dir, "СОБЫТИЕ", "x")                           # new file → cleanup done for today
        self.touch("2000-01-01.log")
        os.remove(journal.path_for(self.dir))
        journal.write(self.dir, "СОБЫТИЕ", "x")                           # new file again, same day
        self.assertIn("2000-01-01.log", self.files())

    def test_appending_to_an_existing_file_does_not_scan_the_folder(self):
        journal.write(self.dir, "СОБЫТИЕ", "x")
        with mock.patch.object(journal, "_cleanup") as cleanup:
            journal.write(self.dir, "СОБЫТИЕ", "y")
            cleanup.assert_not_called()

    def test_file_that_cannot_be_removed_does_not_stop_the_write(self):
        self.touch("2000-01-01.log")
        with mock.patch.object(journal.os, "remove", side_effect=PermissionError("in use")):
            self.assertTrue(journal.write(self.dir, "СОБЫТИЕ", "x"))
        self.assertEqual(len(self.read()), 1)


if __name__ == "__main__":
    unittest.main()
