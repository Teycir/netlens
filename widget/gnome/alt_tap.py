#!/usr/bin/env python3
"""Print "toggle" each time one Alt key is tapped twice on its own (X11 only).

XInput2 raw events arrive whichever window has the focus. Only key codes and
timestamps are looked at, nothing is stored or logged, and the only output is
the word "toggle". Exits when the reader of stdout goes away.
"""
import ctypes
import os
import select
import sys
from ctypes import POINTER, byref, c_char, c_char_p, c_int, c_long, c_ubyte, c_uint, c_ulong, c_void_p

MAX_HOLD_MS = 300
MAX_GAP_MS = 400
GENERIC_EVENT = 35
ALL_MASTER_DEVICES = 1
RAW_KEY_PRESS, RAW_KEY_RELEASE, RAW_BUTTON_PRESS = 13, 14, 15
ALT_KEYSYMS = (0xFFE9, 0xFFEA)  # Alt_L, Alt_R (AltGr is a different keysym)


class DoubleTap:
    def __init__(self):
        self.reset()

    def reset(self):
        self.down = None    # (key, time) of the current clean Alt press
        self.tapped = None  # (key, time) when the last clean tap ended

    def press(self, key, time):
        self.down = (key, time)

    def release(self, key, time):
        """True when this release completes a double tap of one key."""
        if self.down is None or self.down[0] != key:  # X can deliver a release twice
            return False
        down, self.down = self.down[1], None
        if time - down > MAX_HOLD_MS:
            self.tapped = None
            return False
        if self.tapped and self.tapped[0] == key and down - self.tapped[1] <= MAX_GAP_MS:
            self.tapped = None
            return True
        self.tapped = (key, time)
        return False


class Cookie(ctypes.Structure):
    _fields_ = [("type", c_int), ("serial", c_ulong), ("send_event", c_int),
                ("display", c_void_p), ("extension", c_int), ("evtype", c_int),
                ("cookie", c_uint), ("data", c_void_p)]


class Event(ctypes.Union):
    _fields_ = [("cookie", Cookie), ("pad", c_long * 24)]


class RawEvent(ctypes.Structure):  # leading fields of XIRawEvent
    _fields_ = [("type", c_int), ("serial", c_ulong), ("send_event", c_int),
                ("display", c_void_p), ("extension", c_int), ("evtype", c_int),
                ("time", c_ulong), ("deviceid", c_int), ("sourceid", c_int),
                ("detail", c_int)]


class EventMask(ctypes.Structure):
    _fields_ = [("deviceid", c_int), ("mask_len", c_int), ("mask", POINTER(c_ubyte))]


def load(name, signatures):
    library = ctypes.CDLL(name)
    for function, restype, argtypes in signatures:
        getattr(library, function).restype = restype
        getattr(library, function).argtypes = argtypes
    return library


def main():
    # XWayland would connect, but never sees keys typed into Wayland windows.
    if os.environ.get("XDG_SESSION_TYPE") == "wayland":
        sys.exit("alt_tap: not available in a Wayland session")
    x11 = load("libX11.so.6", [
        ("XOpenDisplay", c_void_p, [c_char_p]),
        ("XDefaultRootWindow", c_ulong, [c_void_p]),
        ("XConnectionNumber", c_int, [c_void_p]),
        ("XKeysymToKeycode", c_ubyte, [c_void_p, c_ulong]),
        ("XQueryKeymap", c_int, [c_void_p, c_char * 32]),
        ("XPending", c_int, [c_void_p]),
        ("XNextEvent", c_int, [c_void_p, POINTER(Event)]),
        ("XGetEventData", c_int, [c_void_p, POINTER(Cookie)]),
        ("XFreeEventData", None, [c_void_p, POINTER(Cookie)]),
    ])
    xi = load("libXi.so.6", [
        ("XIQueryVersion", c_int, [c_void_p, POINTER(c_int), POINTER(c_int)]),
        ("XISelectEvents", c_int, [c_void_p, c_ulong, POINTER(EventMask), c_int]),
    ])
    display = x11.XOpenDisplay(None)
    if not display or xi.XIQueryVersion(display, byref(c_int(2)), byref(c_int(2))):
        sys.exit("alt_tap: no X display with XInput 2")

    bits = (c_ubyte * 2)()
    for event_type in (RAW_KEY_PRESS, RAW_KEY_RELEASE, RAW_BUTTON_PRESS):
        bits[event_type >> 3] |= 1 << (event_type & 7)
    mask = EventMask(ALL_MASTER_DEVICES, len(bits), bits)
    xi.XISelectEvents(display, x11.XDefaultRootWindow(display), byref(mask), 1)
    alts = {x11.XKeysymToKeycode(display, keysym) for keysym in ALT_KEYSYMS} - {0}

    def only_key_down(code):
        keys = (c_char * 32)()
        x11.XQueryKeymap(display, keys)
        held = {i for i in range(256) if keys.raw[i // 8] >> (i % 8) & 1}
        return held <= {code}

    taps = DoubleTap()
    event = Event()
    poller = select.poll()
    poller.register(x11.XConnectionNumber(display), select.POLLIN)
    poller.register(sys.stdout.fileno(), 0)  # reports only errors: reader gone
    while True:
        while x11.XPending(display):
            x11.XNextEvent(display, byref(event))
            cookie = event.cookie
            if cookie.type != GENERIC_EVENT or not x11.XGetEventData(display, byref(cookie)):
                continue
            raw = ctypes.cast(cookie.data, POINTER(RawEvent)).contents
            kind, code, time = cookie.evtype, raw.detail, raw.time
            x11.XFreeEventData(display, byref(cookie))
            if kind == RAW_KEY_PRESS and code in alts and only_key_down(code):
                taps.press(code, time)
            elif kind == RAW_KEY_RELEASE:
                if code in alts and taps.release(code, time):
                    print("toggle", flush=True)
            else:
                taps.reset()
        if any(fd == sys.stdout.fileno() for fd, _ in poller.poll()):
            return


if __name__ == "__main__":
    main()
