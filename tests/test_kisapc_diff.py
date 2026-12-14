import contextlib
import copy
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import kisapc_diff as kd  # noqa: E402

SENSITIVE = ["EXAMPLE-PC", "example-user", "S-1-5-21", "합성-근거값", "합성-증적", "합성 예제 OS"]


def item(item_id, status, title="항목"):
    return {"Id": item_id, "Title": title, "Severity": "상", "Status": status,
            "Check": {"Checks": [{"Actual": "합성-근거값"}]}}


def doc(items, computer="EXAMPLE-PC", started="2026-01-01 09:00:00"):
    return {"Tool": "KisaPc 2.0.4", "RunId": "20260101-EXAMPLE-PC", "Computer": computer,
            "Os": "합성 예제 OS", "User": "example-user", "UserSid": "S-1-5-21-0-0-0-1001",
            "Executor": "EXAMPLE-PC\\example-user", "StartedAt": started, "Items": items,
            "Evidence": [{"Path": "C:\\Users\\example-user\\합성-증적.txt"}]}


class DiffTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name
        self.out = os.path.join(self.dir, "report.html")

    def write(self, name, data, raw=None):
        path = os.path.join(self.dir, name)
        if raw is not None:
            Path(path).write_bytes(raw)
        else:  # PowerShell writes UTF-8 with BOM
            Path(path).write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8-sig")
        return path

    def run_main(self, before, after, *extra):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = kd.main([before, after, "-o", self.out, *extra])
        return code, out.getvalue(), err.getvalue()

    def report(self):
        return Path(self.out).read_text(encoding="utf-8")

    def test_preserve_input_and_existing_output(self):
        b = self.write("b.json", doc([item("PC-01", "양호")]))
        original = Path(b).read_bytes()
        self.assertEqual(self.run_main(b, b, "-o", b)[0], 2)
        self.assertEqual(Path(b).read_bytes(), original)

    def test_failed_query_is_not_a_regression(self):
        a = item("PC-01", "취약")
        a["Current"] = {"Status": "취약", "Error": "query failed"}
        self.assertEqual(kd.classify(item("PC-01", "양호"), a), "undetermined")

    def test_classification(self):
        before = {"A": item("A", "취약"), "B": item("B", "양호"), "C": item("C", "취약"),
                  "D": item("D", "양호"), "E": item("E", "미점검"), "F": item("F", "양호")}
        after = {"A": item("A", "양호"), "B": item("B", "취약"), "C": item("C", "취약"),
                 "D": item("D", "양호"), "E": item("E", "취약"), "G": item("G", "양호")}
        groups = kd.compare(before, after)
        got = {k: [r["id"] for r in v] for k, v in groups.items()}
        self.assertEqual(got, {"new_vuln": ["B"], "still_vuln": ["C"], "undetermined": ["E"],
                               "added": ["G"], "missing": ["F"], "improved": ["A"],
                               "still_good": ["D"]})
        self.assertEqual((groups["undetermined"][0]["before"], groups["missing"][0]["after"]),
                         ("미판정", "없음"))

    def test_good_to_bad_is_labeled_new_vulnerability(self):
        b = self.write("b.json", doc([item("PC-02", "양호")]))
        a = self.write("a.json", doc([item("PC-02", "취약")], started="2026-02-01 09:00:00"))
        code, out, _ = self.run_main(b, a)
        self.assertEqual(code, 1)
        self.assertIn("신규 취약 1", out)
        self.assertIn("<td class='ng'>신규 취약</td>", self.report())
        self.assertIn("이전 양호 → 현재 취약", self.report())

    def test_no_new_vulnerability_exits_zero(self):
        b = self.write("b.json", doc([item("PC-01", "취약")]))
        a = self.write("a.json", doc([item("PC-01", "양호")]))
        self.assertEqual(self.run_main(b, a)[0], 0)

    def test_report_hides_sensitive_fields(self):
        code, _, _ = self.run_main(str(ROOT / "examples" / "before.json"),
                                   str(ROOT / "examples" / "after.json"))
        self.assertEqual(code, 1)
        text = self.report()
        for s in SENSITIVE + ["20260101-090000", "before.json"]:
            self.assertNotIn(s, text)
        self.assertIn("두 결과의 PC 이름이 같습니다.", text)
        self.assertIn("비밀번호 관리정책 설정", text)

    def test_pc_mismatch_is_refused_without_flag(self):
        b = self.write("b.json", doc([item("A", "양호")], computer="PC-ONE"))
        a = self.write("a.json", doc([item("A", "양호")], computer="PC-TWO"))
        code, _, err = self.run_main(b, a)
        self.assertEqual(code, 2)
        self.assertIn("PC 이름이 다릅니다", err)
        self.assertFalse(os.path.exists(self.out))
        code, _, _ = self.run_main(b, a, "--allow-pc-mismatch")
        self.assertEqual(code, 0)
        text = self.report()
        self.assertIn("경고: 두 결과의 PC 이름이 다릅니다", text)
        self.assertNotIn("PC-ONE", text)

    def test_pc_name_case_is_ignored_and_missing_name_is_unknown(self):
        b = self.write("b.json", doc([item("A", "양호")], computer="example-pc"))
        a = self.write("a.json", doc([item("A", "양호")]))
        self.assertEqual(self.run_main(b, a)[0], 0)
        Path(self.out).unlink()
        a2 = self.write("a2.json", doc([item("A", "양호")], computer=None))
        self.assertEqual(self.run_main(b, a2)[0], 0)
        self.assertIn("같은 PC인지 확인하지 못했습니다", self.report())

    def test_single_item_object_and_html_escaping(self):
        evil = "<script>alert(1)</script>"
        b = self.write("b.json", doc(item("A", "양호", evil)))  # one item serialized as an object
        a = self.write("a.json", doc([item("A", "양호", evil)]))
        self.assertEqual(self.run_main(b, a)[0], 0)
        text = self.report()
        self.assertNotIn("<script>", text)
        self.assertIn("&lt;script&gt;", text)

    def test_input_errors(self):
        good = self.write("good.json", doc([item("A", "양호")]))
        other = copy.deepcopy(doc([item("A", "양호")]))
        other["Tool"] = "KisaPc 2.0.3"
        cases = {
            "wrong version": (self.write("v.json", other), "2.0.4의 점검결과.json이 아닙니다"),
            "not json": (self.write("x.json", None, raw=b"{not json"), "JSON 형식이 아닙니다"),
            "missing file": (os.path.join(self.dir, "none.json"), "파일을 열 수 없습니다"),
            "duplicate id": (self.write("d.json", doc([item("A", "양호"), item("A", "취약")])),
                             "두 번 나옵니다"),
            "no id": (self.write("n.json", doc([{"Status": "양호"}])), "Id"),
            "no items": (self.write("i.json", doc(None)), "Items"),
        }
        for name, (path, message) in cases.items():
            with self.subTest(name):
                code, _, err = self.run_main(good, path)
                self.assertEqual(code, 2)
                self.assertIn(message, err)
                self.assertFalse(os.path.exists(self.out))

    def test_reversed_order_is_refused(self):
        b = self.write("b.json", doc([item("A", "양호")], started="2026-03-01 09:00:00"))
        a = self.write("a.json", doc([item("A", "양호")], started="2026-02-01 09:00:00"))
        code, _, err = self.run_main(b, a)
        self.assertEqual(code, 2)
        self.assertIn("순서를 바꿔", err)

    def test_cli_script_and_usage_error(self):
        proc = subprocess.run([sys.executable, str(ROOT / "kisapc_diff.py"),
                               str(ROOT / "examples" / "before.json"),
                               str(ROOT / "examples" / "after.json"), "-o", self.out],
                              capture_output=True, text=True, encoding="utf-8")
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn("신규 취약 1 · 지속 취약 1 · 미판정 1 · 신규 항목 1 · 누락 항목 1 · 개선 1 · 유지 양호 1",
                      proc.stdout)
        proc = subprocess.run([sys.executable, str(ROOT / "kisapc_diff.py")], capture_output=True)
        self.assertEqual(proc.returncode, 2)


if __name__ == "__main__":
    unittest.main()
