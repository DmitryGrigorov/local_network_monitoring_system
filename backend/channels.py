"""Wi-Fi channel congestion from the passive survey.

For each band: how many access points sit on (and overlap) each channel, weighted by how loud
they are here, and which channel is the calmest for your own access point.
2.4 GHz channels overlap (a 20 MHz signal covers ±2 channels), so only 1 / 6 / 11 are proposed;
5 GHz channels are taken as non-overlapping (20 MHz view — wide 40/80 MHz is not in netsh output).
"""

import time

PROPOSE_24 = (1, 6, 11)
COMMON_5 = (36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140,
            149, 153, 157, 161, 165)


def _weight(signal):
    # a neighbour at 90% hurts far more than one at 15%; ~0.1 … 1.0
    return max(0.1, min(1.0, (signal or 0) / 100.0))


def analyze(networks, fresh_sec=300, now=None):
    now = now or time.time()
    live = [n for n in networks if n.get("channel") and now - (n.get("last_ts") or n.get("last_seen") or 0) <= fresh_sec]
    out = {}
    for band, chans, overlap in (("2.4 GHz", range(1, 14), 2), ("5 GHz", COMMON_5, 0)):
        aps = [n for n in live if (n.get("band") or "").startswith(band[:1]) and
               (n["channel"] <= 14) == (band == "2.4 GHz")]
        rows = []
        for ch in chans:
            on = [n for n in aps if n["channel"] == ch]
            near = [n for n in aps if n["channel"] != ch and abs(n["channel"] - ch) <= overlap]
            load = sum(_weight(n.get("signal")) for n in on) + 0.5 * sum(_weight(n.get("signal")) for n in near)
            rows.append({"channel": ch, "aps": len(on), "overlap": len(near), "load": round(load, 2),
                         "loudest": max([n.get("signal") or 0 for n in on], default=0),
                         "ssids": sorted({n.get("ssid") or "(скрытая)" for n in on})[:6]})
        pool = [r for r in rows if r["channel"] in (PROPOSE_24 if band == "2.4 GHz" else COMMON_5)]
        best = min(pool, key=lambda r: (r["load"], r["channel"])) if aps else None
        out[band] = {"aps": len(aps), "channels": [r for r in rows if r["aps"] or r["overlap"] or
                                                    r["channel"] in PROPOSE_24],
                     "best": best["channel"] if best else None}
    return out
