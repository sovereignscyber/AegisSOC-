import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class V2WebUiTest(unittest.TestCase):
    def test_refresh_updates_in_place_without_full_view_restart(self):
        js = (ROOT / "dashboard_v2" / "ui.py").read_text(encoding="utf-8")
        self.assertNotIn("S.cache={};await renderCurrent()", js)
        self.assertIn("function renderView(id,d)", js)
        self.assertIn("S.cache[id]=d", js)
        self.assertIn("const y=window.scrollY;renderView(id,d);window.scrollTo(0,y)", js)

    def test_soar_stays_dry_run_without_authorized_socket(self):
        js = (ROOT / "dashboard_v2" / "ui.py").read_text(encoding="utf-8")
        self.assertIn("checked'+(d.adapter_present?'':' disabled')+'> dry run", js)
        self.assertIn('id="soarRun">Dry-run</button>', js)
        self.assertIn("S.cache.soar=null", js)

    def test_stderr_logging_cannot_kill_requests(self):
        app = (ROOT / "dashboard_v2" / "app.py").read_text(encoding="utf-8")
        self.assertIn("def _stderr(", app)
        self.assertIn("except (OSError, ValueError):", app)
        self.assertNotIn("sys.stderr.write(f\"{time.strftime", app)

    def test_light_theme_is_the_default(self):
        ui = (ROOT / "dashboard_v2" / "ui.py").read_text(encoding="utf-8")
        self.assertIn('<meta name="color-scheme" content="light">', ui)
        self.assertNotIn('<meta name="color-scheme" content="dark">', ui)
        self.assertIn("--bg:#f4f7fb", ui)
        self.assertIn("/* light theme:", ui)

    def test_event_detail_wires_stored_ai_decision(self):
        js = (ROOT / "dashboard_v2" / "ui.py").read_text(encoding="utf-8")
        app = (ROOT / "dashboard_v2" / "app.py").read_text(encoding="utf-8")
        self.assertIn("function bindAiDecision(id)", js)
        self.assertIn('id="aiDecisionBtn"', js)
        self.assertIn("FALSE POSITIVE", js)
        self.assertIn(r"/api/v2/events/([^/]+)/ai-decision", app)
        self.assertIn('"status": "stored_decision"', app)

    def test_served_javascript_parses(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("node not available")
        sys.path.insert(0, str(ROOT))
        from dashboard_v2.ui import JS
        with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, encoding="utf-8") as f:
            f.write(JS)
            path = f.name
        try:
            result = subprocess.run([node, "--check", path], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr[:500])
        finally:
            Path(path).unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
