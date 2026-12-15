"""macOS: ask the system for Location permission so CoreWLAN returns SSIDs/BSSIDs.

macOS hides network names from apps without Location access, and an app only appears in
System Settings → Location Services after it has *requested* access. Bjorn never reads the
location itself — this exists only to trigger the system prompt.
"""

import sys

# CLAuthorizationStatus values
NOT_DETERMINED, RESTRICTED, DENIED, AUTHORIZED_ALWAYS, AUTHORIZED_WHEN_IN_USE = 0, 1, 2, 3, 4
_NAMES = {
    NOT_DETERMINED: "not determined",
    RESTRICTED: "restricted",
    DENIED: "denied",
    AUTHORIZED_ALWAYS: "authorized",
    AUTHORIZED_WHEN_IN_USE: "authorized",
}


def ensure_permission(timeout=60.0):
    """Request Location access if undecided; wait (spinning the run loop) for the answer.

    Returns a short status string, or None when not on macOS / CoreLocation is missing.
    """
    if sys.platform != "darwin":
        return None
    try:
        import CoreLocation  # pyobjc-framework-CoreLocation
        from Foundation import NSDate, NSRunLoop
    except ImportError:
        return None

    if not CoreLocation.CLLocationManager.locationServicesEnabled():
        return "location services off"

    manager = CoreLocation.CLLocationManager.alloc().init()
    status = manager.authorizationStatus()
    if status == NOT_DETERMINED:
        print("[*] macOS спросит разрешение на геолокацию — нажми «Разрешить» "
              "(нужно только чтобы видеть имена Wi‑Fi сетей).")
        manager.requestWhenInUseAuthorization()
        loop = NSRunLoop.currentRunLoop()
        waited = 0.0
        while manager.authorizationStatus() == NOT_DETERMINED and waited < timeout:
            loop.runUntilDate_(NSDate.dateWithTimeIntervalSinceNow_(0.25))
            waited += 0.25
        status = manager.authorizationStatus()
    return _NAMES.get(status, str(status))
