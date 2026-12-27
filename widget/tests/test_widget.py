"""Widget logic that runs without a desktop: python3 -m unittest discover -s widget/tests"""
import os
import pathlib
import subprocess
import sys
import unittest

WIDGET = pathlib.Path(__file__).resolve().parents[1]
sys.path[:0] = [str(WIDGET), str(WIDGET / "gnome")]
import alt_tap
import netlens_widget

LEFT, RIGHT = 64, 108


def toggles(*events):
    """Feed (action, key, time) events to DoubleTap; return the times it fired."""
    taps, fired = alt_tap.DoubleTap(), []
    for action, key, time in events:
        if action == "down":
            taps.press(key, time)
        elif action == "other":
            taps.reset()
        elif taps.release(key, time):
            fired.append(time)
    return fired


def tap(key, at, held=80):
    return [("down", key, at), ("up", key, at + held)]


class DoubleTapTest(unittest.TestCase):
    def test_two_quick_taps_of_one_key(self):
        for key in (LEFT, RIGHT):
            self.assertEqual(toggles(*tap(key, 0), *tap(key, 200)), [280])

    def test_duplicate_releases_are_ignored(self):
        first, second = tap(LEFT, 0), tap(LEFT, 200)
        self.assertEqual(toggles(*first, first[1], *second, second[1]), [280])

    def test_left_then_right_does_not_count(self):
        self.assertEqual(toggles(*tap(LEFT, 0), *tap(RIGHT, 200)), [])

    def test_slow_or_held_taps_do_not_count(self):
        self.assertEqual(toggles(*tap(LEFT, 0), *tap(LEFT, 600)), [])
        self.assertEqual(toggles(*tap(LEFT, 0, held=500), *tap(LEFT, 600)), [])

    def test_another_key_in_between_cancels(self):
        self.assertEqual(toggles(*tap(LEFT, 0), ("other", 38, 120), *tap(LEFT, 200)), [])

    def test_three_taps_toggle_once(self):
        self.assertEqual(toggles(*tap(LEFT, 0), *tap(LEFT, 200), *tap(LEFT, 400)), [280])

    def test_wayland_session_is_refused(self):
        done = subprocess.run(
            [sys.executable, "-B", str(WIDGET / "gnome" / "alt_tap.py")],
            env={**os.environ, "XDG_SESSION_TYPE": "wayland"},
            capture_output=True, text=True, timeout=10,
        )
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("Wayland", done.stderr)


class IndicatorTest(unittest.TestCase):
    def test_busiest_counts_only_running_processes(self):
        def process(name, seen, open_now):
            return {"name": name, "last_seen": seen, "latest_established": open_now}
        rows = [process("a", "2", 1), process("b", "2", 3), process("a", "2", 4), process("old", "1", 9)]
        self.assertEqual(netlens_widget.busiest(rows), ["a: 5 open", "b: 3 open"])

    def test_names_are_made_printable_and_short(self):
        self.assertEqual(netlens_widget.clean("ev\x1b\nil"), "evil")
        self.assertEqual(netlens_widget.clean("x" * 40, 10), "x" * 9 + "…")


if __name__ == "__main__":
    unittest.main()
