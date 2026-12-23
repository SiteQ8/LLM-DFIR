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
    def triage(self, history, *options, more=None):
        """Runs the script for a home that holds one shell history, and returns what it printed and what it wrote."""
        with tempfile.TemporaryDirectory() as home:
            if more:
                more(home)
            if history is not None:
                with open(os.path.join(home, ".bash_history"), "w", encoding="utf-8") as f:
                    f.write(history)
            out = os.path.join(home, "evidence")
            run = subprocess.run([sys.executable, SCRIPT, "--output", out, *options],
                                 capture_output=True, text=True, env={**os.environ, "HOME": home})
            self.assertEqual(run.returncode, 0, run.stderr)
            with open(os.path.join(out, "report.html"), encoding="utf-8") as f:
                report = f.read()
            self.said = run.stdout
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

    def test_what_is_too_large_is_named(self):
        def more(home):
            many = os.path.join(home, ".ollama", "many")
            os.makedirs(many)
            for i in range(501):
                open(os.path.join(many, str(i)), "w").close()
            os.makedirs(os.path.join(home, ".agent", "projects"))
            for name, size in (("long.jsonl", 6), ("huge.jsonl", 60)):
                with open(os.path.join(home, ".agent", "projects", name), "wb") as f:
                    f.truncate(size * 1024 * 1024)
        _, _, report = self.triage("ls\n", more=more)
        for name, reason in (("many", "501 files in one folder, passed over"), ("long.jsonl", "6.0 MB, not searched"), ("huge.jsonl", "60.0 MB, not hashed and not searched")):
            self.assertRegex(report, name + "</td><td>" + reason)
            self.assertRegex(self.said, name + r"\n +\[!\] " + reason)
        self.assertIn("Too large, look at them yourself: 3", self.said)
        self.assertNotIn("Too large", self.triage("ls\n")[2])

    @unittest.skipIf(sys.platform == "darwin", "the paths are those of Linux")
    def test_an_agent_and_its_client_are_found_whatever_their_names(self):
        places = (".someagent/projects/shop/1.jsonl", ".another/sessions/2026/12/20/2.jsonl", ".someagent/history.jsonl", ".editor/mcp.json",
                  ".config/Helper/helper_desktop_config.json", ".config/Helper/logs/mcp-server-files.log", ".gemini/tmp/3f/chats/3.json", ".gemini/history.jsonl")
        def more(home):
            for place in places:
                os.makedirs(os.path.dirname(os.path.join(home, place)), exist_ok=True)
                with open(os.path.join(home, place), "w", encoding="utf-8") as f:
                    f.write("POST https://api.somemodel.com/v1/messages\n")
        _, _, report = self.triage(None, more=more)
        for place in places:
            self.assertEqual(self.said.count("/" + place + "\n"), 1, place)
        self.assertIn("Another model service, /v1", report)


if __name__ == "__main__":
    unittest.main()
