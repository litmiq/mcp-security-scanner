"""Run with: python3 -m unittest discover -s tests"""
import copy, json, os, subprocess, sys, tempfile, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import litmiq_scan as L, pr_comment as P, scanner

RISKY = "import { exec } from 'child_process';\nexport function run(args) {\n  exec(args.cmd);\n}\n"


def scan(files):
    return scanner.scan_files(files, tree_paths=list(files), license_present=True)


class Reports(unittest.TestCase):
    def setUp(self):
        self.card = scan({"src/server.ts": RISKY})
        self.assertTrue(any(f["file"] for f in self.card["findings"]))

    def test_fingerprint_survives_line_moves(self):
        moved = scan({"src/server.ts": "// a\n// b\n" + RISKY})
        self.assertEqual(set(L.fingerprints(self.card)), set(L.fingerprints(moved)))

    def test_prefix(self):
        self.assertEqual(L.join_prefix("packages/a", "src/x.ts"), "packages/a/src/x.ts")
        self.assertEqual(L.join_prefix(".", "src/x.ts"), "src/x.ts")
        self.assertEqual(L.join_prefix("/abs", "x.ts"), "x.ts")
        run = L.to_sarif(self.card, "./pkg")["runs"][0]
        uris = {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in run["results"]}
        self.assertIn("pkg/src/server.ts", uris)

    def test_codequality(self):
        cq = L.to_codequality(self.card)
        self.assertTrue(cq)
        self.assertEqual(len({x["fingerprint"] for x in cq}), len(cq))
        for x in cq:
            self.assertIn(x["severity"], ("minor", "major", "critical", "blocker"))
            self.assertFalse(x["location"]["path"].startswith("./"))

    def test_sast(self):
        r = L.to_gitlab_sast(self.card)
        self.assertEqual(r["scan"]["type"], "sast")
        self.assertEqual(len({v["id"] for v in r["vulnerabilities"]}), len(r["vulnerabilities"]))


class Comment(unittest.TestCase):
    def test_new_and_fixed(self):
        base, card = scan({"a.ts": "export const x = 1;\n"}), scan({"a.ts": "export const x = 1;\n", "src/server.ts": RISKY})
        up = P.render(card, base, 70, True, marker="<!-- m -->")
        self.assertTrue(up.startswith("<!-- m -->"))
        self.assertIn("new finding", up)
        self.assertIn("down", up)
        self.assertIn("no longer present", P.render(base, card, 70, True))
        self.assertIn("No new findings", P.render(card, card, 70, True))
        self.assertIn("No comparison", P.render(card, None, 70, True))

    def test_hostile_file_names_and_no_snippets(self):
        card = copy.deepcopy(scan({"src/server.ts": RISKY}))
        f = card["findings"][0]
        f["file"], f["snippet"] = "a|b](http://evil) <img src=x> @team.ts", "TOKEN_SNIPPET_VALUE"
        md = P.render(card, None, 70, True, blob="https://github.com/o/r/blob/sha")
        for bad in ("<img", "@team", "b](http", "TOKEN_SNIPPET_VALUE"):
            self.assertNotIn(bad, md)

    def test_updates_only_its_own_bot_comment(self):
        calls = []
        comments = [{"id": 1, "body": "<!-- m --> copied", "user": {"type": "User"}}, {"id": 2, "body": "<!-- m -->\nold", "user": {"type": "Bot"}}]
        def call(method, url, token, body=None):
            calls.append((method, url))
            return comments if method == "GET" else {}
        self.assertEqual(P.upsert("https://api", "o/r", 5, "t", "b", "<!-- m -->", call), "updated")
        self.assertEqual(calls[-1], ("PATCH", "https://api/repos/o/r/issues/comments/2"))
        comments.pop()
        self.assertEqual(P.upsert("https://api", "o/r", 5, "t", "b", "<!-- m -->", call), "created")


class BaseScan(unittest.TestCase):
    def test_scans_base_commit(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with tempfile.TemporaryDirectory() as d:
            repo, tmp, out = d + "/repo", d + "/tmp", d + "/out"
            os.makedirs(repo + "/pkg"); os.makedirs(tmp)
            git = lambda *a: subprocess.run(["git", "-C", repo, "-c", "user.name=t", "-c", "user.email=t@example.com", *a], check=True, capture_output=True, text=True).stdout.strip()
            git("init", "-q")
            with open(repo + "/pkg/server.ts", "w") as fh:
                fh.write(RISKY)
            git("add", "."); git("commit", "-qm", "base")
            sha = git("rev-parse", "HEAD")
            os.remove(repo + "/pkg/server.ts")
            env = {**os.environ, "LITMIQ_BASE_SHA": sha, "LITMIQ_PATH": "pkg", "LITMIQ_REPO": "", "RUNNER_TEMP": tmp, "GITHUB_OUTPUT": out, "GITHUB_ACTION_PATH": root}
            subprocess.run(["bash", root + "/scan_base.sh"], cwd=repo, env=env, check=True, capture_output=True)
            with open(out) as fh:
                path = fh.read().split("=", 1)[1].strip()
            with open(path) as fh:
                report = json.load(fh)
            self.assertTrue(any(f["file"] == "server.ts" for f in report["findings"]))


if __name__ == "__main__":
    unittest.main()
