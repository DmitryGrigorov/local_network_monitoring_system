"""Network Monitoring System launcher (the file keeps its old name, bjorn.py).

Starts the local web app and opens it in your browser.
Run:  python bjorn.py
Then open http://127.0.0.1:8200  (opens automatically).
"""

import threading
import webbrowser

import uvicorn

HOST = "127.0.0.1"
PORT = 8200
URL = f"http://{HOST}:{PORT}"

BANNER = r"""
   ___  _____   ___  _____  ___  _  _
  | _ )| __\ \ / / | | _ \ \| \| |     NETWORK MONITORING SYSTEM
  | _ \| _| \ V /| |_|   /| .` |     home network: traffic, beacons,
  |___/|___| |_|  \___/|_|_\|_|\_|    devices, wi-fi survey

  Scan your OWN networks and property only.
  Open: %s
""" % URL


def _open():
    webbrowser.open(URL)


if __name__ == "__main__":
    print(BANNER)
    from backend import macos_location

    loc = macos_location.ensure_permission()
    if loc:
        print(f"[i] macOS location permission: {loc}")
    threading.Timer(1.8, _open).start()
    uvicorn.run("backend.app:app", host=HOST, port=PORT, log_level="info")
