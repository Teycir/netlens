"""The report window's launch, on a private bus and a virtual display."""
import os, pathlib, shutil, subprocess, sys, tempfile, unittest

REPORT = pathlib.Path(__file__).resolve().parents[1] / "gnome" / "report.py"

# What a window from v0.10 looks like on the bus: the old name, no command lines.
OLD_WINDOW = """
from gi.repository import Gio
app = Gio.Application(application_id="io.github.teycir.NetLensReport")
app.connect("activate", lambda a: (a.hold(), print("ready", flush=True)))
app.run()
"""

# Exit 0 if the report is still up after a few seconds, else its own status.
SESSION = """
python3 -c "$1" > "$3/old" & old=$!
for _ in $(seq 50); do grep -q ready "$3/old" && break; sleep 0.1; done
grep -q ready "$3/old" || exit 90
timeout 5 python3 -B "$2" --all; status=$?
kill $old
[ $status -eq 124 ] && exit 0
exit $status
"""


def can_run():
    if not all(map(shutil.which, ("xvfb-run", "dbus-run-session"))):
        return False
    probe = 'import gi; gi.require_version("Adw", "1"); gi.require_foreign("cairo")'
    return subprocess.run([sys.executable, "-c", probe], capture_output=True).returncode == 0


@unittest.skipUnless(can_run(), "needs xvfb-run, dbus-run-session, libadwaita and python3-gi-cairo")
class ReportLaunchTest(unittest.TestCase):
    def test_opens_while_an_older_window_is_still_running(self):
        with tempfile.TemporaryDirectory() as home:
            env = {k: v for k, v in os.environ.items() if k != "WAYLAND_DISPLAY"}
            done = subprocess.run(
                ["xvfb-run", "-a", "dbus-run-session", "--", "bash", "-c", SESSION, "session",
                 OLD_WINDOW, str(REPORT), home],
                env={**env, "HOME": home, "GDK_BACKEND": "x11"},
                capture_output=True, text=True, timeout=60)
            self.assertEqual(done.returncode, 0, done.stdout[-2000:])  # xvfb-run merges stderr


if __name__ == "__main__":
    unittest.main()
