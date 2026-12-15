"""Keeps secrets (Telegram token, Wi-Fi passwords) out of plain sight in data/bjorn.db.

Windows: DPAPI (CryptProtectData) — the blob opens only under the same Windows account, so a copied
database file gives nothing away. Elsewhere there is no dependency-free equivalent: the value is
stored base64-encoded and marked as such; the database lives in data/ (git-ignored), readable by
the owner only as far as file permissions allow.
"""

import base64
import platform

_IS_WIN = platform.system().lower().startswith("win")


def _dpapi(data, protect):
    import ctypes
    from ctypes import wintypes

    class BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    buf = ctypes.create_string_buffer(data, len(data))
    src = BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    out = BLOB()
    fn = ctypes.windll.crypt32.CryptProtectData if protect else ctypes.windll.crypt32.CryptUnprotectData
    if not fn(ctypes.byref(src), None, None, None, None, 0, ctypes.byref(out)):
        raise OSError("DPAPI отказал")
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(out.pbData)


def protect(text):
    """str → storable blob ('' stays '')."""
    if not text:
        return ""
    raw = text.encode("utf-8")
    if _IS_WIN:
        try:
            return "dp:" + base64.b64encode(_dpapi(raw, True)).decode("ascii")
        except Exception:
            pass
    return "b64:" + base64.b64encode(raw).decode("ascii")


def reveal(blob):
    """Storable blob → str; '' if empty or unreadable (другая учётная запись Windows)."""
    if not blob:
        return ""
    try:
        if blob.startswith("dp:"):
            return _dpapi(base64.b64decode(blob[3:]), False).decode("utf-8")
        if blob.startswith("b64:"):
            return base64.b64decode(blob[4:]).decode("utf-8")
    except Exception:
        return ""
    return ""
