"""Channel congestion maths: weights, overlap on 2.4 GHz, the calmest channel per band.
python -m unittest discover -s tests"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from backend import channels  # noqa: E402

NOW = 1_000_000.0


def ap(channel, signal=50, band=None, ssid="Net-A", age=0, **kw):
    band = band or ("2.4 GHz" if channel <= 14 else "5 GHz")
    d = {"ssid": ssid, "channel": channel, "band": band, "signal": signal, "last_ts": NOW - age}
    d.update(kw)
    return d


def analyze(nets, **kw):
    return channels.analyze(nets, now=NOW, **kw)


def row(res, band, channel):
    return next(r for r in res[band]["channels"] if r["channel"] == channel)


class WeightTest(unittest.TestCase):
    def test_weight_follows_the_signal_within_bounds(self):
        self.assertEqual([channels._weight(s) for s in (None, 0, 5, 10, 55, 100, 140)], [0.1, 0.1, 0.1, 0.1, 0.55, 1.0, 1.0])


class AnalyzeTest(unittest.TestCase):
    def test_empty_air(self):
        res = analyze([])
        self.assertEqual(set(res), {"2.4 GHz", "5 GHz"})
        self.assertEqual((res["2.4 GHz"]["aps"], res["2.4 GHz"]["best"]), (0, None))
        self.assertEqual([r["channel"] for r in res["2.4 GHz"]["channels"]], [1, 6, 11])    # always shown
        self.assertEqual(res["5 GHz"], {"aps": 0, "channels": [], "best": None})

    def test_load_on_the_channel_itself(self):
        res = analyze([ap(6, 80), ap(6, 40, ssid="Net-B")])
        r = row(res, "2.4 GHz", 6)
        self.assertEqual((r["aps"], r["overlap"], r["load"], r["loudest"], r["ssids"]), (2, 0, 1.2, 80, ["Net-A", "Net-B"]))

    def test_neighbours_within_two_channels_count_half(self):
        res = analyze([ap(3, 100)])
        self.assertEqual((row(res, "2.4 GHz", 1)["load"], row(res, "2.4 GHz", 1)["overlap"]), (0.5, 1))
        self.assertEqual(row(res, "2.4 GHz", 5)["load"], 0.5)
        self.assertEqual((row(res, "2.4 GHz", 6)["load"], row(res, "2.4 GHz", 6)["overlap"]), (0.0, 0))   # three away
        self.assertEqual(row(res, "2.4 GHz", 3)["load"], 1.0)
        self.assertEqual([r["channel"] for r in res["2.4 GHz"]["channels"]], [1, 2, 3, 4, 5, 6, 11])

    def test_only_1_6_11_are_proposed(self):
        res = analyze([ap(1, 90), ap(6, 90), ap(11, 90)])                  # 3, 4, 8, 9 are quieter but overlap two of them
        self.assertIn(res["2.4 GHz"]["best"], (1, 6, 11))

    def test_calmest_proposed_channel_wins(self):
        res = analyze([ap(1, 90), ap(6, 20), ap(11, 60)])
        self.assertEqual(res["2.4 GHz"]["best"], 6)

    def test_overlap_from_the_side_counts_against_a_channel(self):
        res = analyze([ap(1, 60), ap(4, 100), ap(5, 100), ap(11, 40)])     # 6 is empty itself but drowned from 4 and 5
        self.assertEqual(row(res, "2.4 GHz", 6)["load"], 1.0)
        self.assertEqual(res["2.4 GHz"]["best"], 11)

    def test_tie_goes_to_the_lowest_channel(self):
        res = analyze([ap(6, 50)])
        self.assertEqual(res["2.4 GHz"]["best"], 1)

    def test_5ghz_channels_do_not_overlap(self):
        res = analyze([ap(36, 90), ap(40, 90)])
        self.assertEqual([(r["channel"], r["load"], r["overlap"]) for r in res["5 GHz"]["channels"]], [(36, 0.9, 0), (40, 0.9, 0)])
        self.assertEqual(res["5 GHz"]["best"], 44)                         # the first free one

    def test_bands_are_counted_separately(self):
        res = analyze([ap(1), ap(36), ap(149)])
        self.assertEqual((res["2.4 GHz"]["aps"], res["5 GHz"]["aps"]), (1, 2))

    def test_stale_networks_are_left_out(self):
        res = analyze([ap(1, 90, age=301), ap(6, 90, age=300)])
        self.assertEqual(res["2.4 GHz"]["aps"], 1)
        self.assertEqual(row(res, "2.4 GHz", 1)["aps"], 0)
        self.assertEqual(analyze([ap(1, 90, age=301)], fresh_sec=600)["2.4 GHz"]["aps"], 1)

    def test_last_seen_is_used_when_there_is_no_reading_time(self):
        n = ap(6)
        del n["last_ts"]
        self.assertEqual(analyze([dict(n, last_seen=NOW - 10)])["2.4 GHz"]["aps"], 1)
        self.assertEqual(analyze([n])["2.4 GHz"]["aps"], 0)                # never seen: not live

    def test_network_without_channel_or_band_is_left_out(self):
        res = analyze([dict(ap(6), channel=None), dict(ap(6), channel=0), dict(ap(6), band=None), dict(ap(6), band="")])
        self.assertEqual(res["2.4 GHz"]["aps"], 0)

    def test_band_and_channel_must_agree(self):
        res = analyze([ap(36, band="2.4 GHz"), ap(6, band="5 GHz"), ap(37, band="6 GHz")])
        self.assertEqual((res["2.4 GHz"]["aps"], res["5 GHz"]["aps"]), (0, 0))

    def test_hidden_networks_get_a_label_and_names_are_capped(self):
        res = analyze([ap(6, ssid=None), ap(6, ssid="")] + [ap(6, ssid=f"Net-{i}") for i in range(8)])
        r = row(res, "2.4 GHz", 6)
        self.assertEqual(r["aps"], 10)
        self.assertEqual(len(r["ssids"]), 6)
        self.assertIn("(скрытая)", r["ssids"])

    def test_missing_signal_counts_as_the_weakest(self):
        r = row(analyze([ap(6, None)]), "2.4 GHz", 6)
        self.assertEqual((r["load"], r["loudest"]), (0.1, 0))


if __name__ == "__main__":
    unittest.main()
