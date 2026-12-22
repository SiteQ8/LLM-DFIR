"""Tests of the triage script in made-up home folders. python3 -m unittest discover tests"""

import os
import re
import subprocess
import sys
import tempfile
import unittest

SCRIPT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts", "llm_triage.py")


@unittest.skipIf(os.name == "nt", "the home folder is set with HOME")
class Outputs(unittest.TestCase):
    def triage(self, history, *options):
        """Runs the script for a home that holds one shell history, and returns what it printed and what it wrote."""
        with tempfile.TemporaryDirectory() as home:
            if history is not None:
                with open(os.path.join(home, ".bash_history"), "w", encoding="utf-8") as f:
                    f.write(history)
            out = os.path.join(home, "evidence")
            run = subprocess.run([sys.executable, SCRIPT, "--output", out, *options],
                                 capture_output=True, text=True, env={**os.environ, "HOME": home})
            self.assertEqual(run.returncode, 0, run.stderr)
            with open(os.path.join(out, "report.html"), encoding="utf-8") as f:
                report = f.read()
            named = re.findall(re.escape(out) + r"/(\S+)", run.stdout.split("Outputs saved:")[1].split("Done.")[0])
            return named, sorted(os.listdir(out)), report

    def test_only_files_that_exist_are_named(self):
        for history, options in (("ls\n", ()), ("export TOKEN=x\n", ()), ("export TOKEN=x\n", ("--no-content",)), (None, ())):
            named, written, _ = self.triage(history, *options)
            self.assertEqual(sorted(named), written)

    def test_iocs_are_written_when_something_is_found(self):
        self.assertIn("iocs.json", self.triage("export TOKEN=x\n")[1])
        self.assertNotIn("iocs.json", self.triage("ls\n")[1])

    def test_the_report_says_when_nothing_was_searched(self):
        self.assertIn("Nothing found in the files that were searched.", self.triage("ls\n")[2])
        self.assertIn("The contents were not searched.", self.triage("export TOKEN=x\n", "--no-content")[2])

    def test_an_empty_home_names_no_inventory(self):
        _, written, report = self.triage(None)
        self.assertNotIn("evidence_inventory.csv", written)
        self.assertNotIn("evidence_inventory.csv", report)
        self.assertIn("No file was found in the places it looks in.", report)


if __name__ == "__main__":
    unittest.main()
