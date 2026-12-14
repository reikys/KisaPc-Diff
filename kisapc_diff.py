#!/usr/bin/env python3
"""KisaPc-Diff: compare two KisaPc v2.0.4 result files (점검결과.json) from the same PC.

Writes a standalone Korean HTML report. Only item codes, titles, severities,
statuses and check times are shown; PC name, user, SID, OS, run ID, evidence
and detailed check values are never written to the report.
"""
import argparse
import html
import json
import sys

__version__ = "0.1.0"
SUPPORTED_TOOL = "KisaPc 2.0.4"
EXIT_OK, EXIT_NEW_VULN, EXIT_ERROR = 0, 1, 2
GOOD, BAD, UNDETERMINED = "양호", "취약", "미판정"

# (key, label, meaning) in report order, most urgent first.
CATEGORIES = [
    ("new_vuln", "신규 취약", "이전 양호 → 현재 취약"),
    ("still_vuln", "지속 취약", "이전에도 현재도 취약"),
    ("undetermined", "미판정", "이전 또는 현재 결과가 양호·취약으로 판정되지 않음"),
    ("added", "신규 항목", "현재 결과에만 있는 항목"),
    ("missing", "누락 항목", "이전 결과에만 있는 항목"),
    ("improved", "개선", "이전 취약 → 현재 양호"),
    ("still_good", "유지 양호", "이전에도 현재도 양호"),
]
TRANSITIONS = {
    (GOOD, BAD): "new_vuln",
    (BAD, BAD): "still_vuln",
    (BAD, GOOD): "improved",
    (GOOD, GOOD): "still_good",
}


class InputError(Exception):
    pass


def load(path):
    """Read one result file and return (doc, items by Id)."""
    try:
        with open(path, encoding="utf-8-sig") as f:
            doc = json.load(f)
    except OSError as e:
        raise InputError(f"파일을 열 수 없습니다: {path} ({e.strerror})")
    except (ValueError, UnicodeDecodeError):
        raise InputError(f"JSON 형식이 아닙니다: {path}")
    if not isinstance(doc, dict) or doc.get("Tool") != SUPPORTED_TOOL:
        raise InputError(f"{SUPPORTED_TOOL}의 점검결과.json이 아닙니다: {path}")
    items = doc.get("Items")
    if isinstance(items, dict):  # PowerShell can serialize a one-item array as an object
        items = [items]
    if not isinstance(items, list) or not items:
        raise InputError(f"점검 항목(Items)이 없습니다: {path}")
    by_id = {}
    for item in items:
        item_id = item.get("Id") if isinstance(item, dict) else None
        if not isinstance(item_id, str) or not item_id:
            raise InputError(f"항목 코드(Id)가 없는 항목이 있습니다: {path}")
        if item_id in by_id:
            raise InputError(f"항목 코드 {item_id}가 두 번 나옵니다: {path}")
        by_id[item_id] = item
    return doc, by_id


def status(item):
    s = item.get("Status")
    current = item.get("Current")
    if current is not None:
        if not isinstance(current, dict) or current.get("Error") or current.get("Status") != s:
            return UNDETERMINED
    return s if s in (GOOD, BAD) else UNDETERMINED


def classify(before, after):
    if before is None:
        return "added"
    if after is None:
        return "missing"
    return TRANSITIONS.get((status(before), status(after)), "undetermined")


def pc_state(before_doc, after_doc):
    """'same', 'different' or 'unknown'. Windows computer names ignore case."""
    b, a = before_doc.get("Computer"), after_doc.get("Computer")
    if not isinstance(b, str) or not isinstance(a, str) or not b or not a:
        return "unknown"
    return "same" if b.casefold() == a.casefold() else "different"


def compare(before_items, after_items):
    groups = {key: [] for key, _, _ in CATEGORIES}
    for item_id in sorted(set(before_items) | set(after_items)):
        b, a = before_items.get(item_id), after_items.get(item_id)
        meta = a or b
        groups[classify(b, a)].append({
            "id": item_id,
            "title": str(meta.get("Title") or ""),
            "severity": str(meta.get("Severity") or ""),
            "before": status(b) if b else "없음",
            "after": status(a) if a else "없음",
        })
    return groups


def render(groups, pc, before_time, after_time):
    e = lambda v: html.escape(str(v))  # noqa: E731
    pc_text = {
        "same": ("ok", "두 결과의 PC 이름이 같습니다."),
        "different": ("ng", "경고: 두 결과의 PC 이름이 다릅니다. 다른 PC끼리 비교한 결과일 수 있습니다."),
        "unknown": ("warn", "PC 이름이 없는 결과가 있어 같은 PC인지 확인하지 못했습니다."),
    }[pc]
    out = [
        "<!doctype html><html lang='ko'><head><meta charset='utf-8'>",
        "<meta name='viewport' content='width=device-width, initial-scale=1'>",
        "<title>KisaPc 점검 결과 비교 보고서</title><style>",
        "body{font-family:'Malgun Gothic','Apple SD Gothic Neo',sans-serif;margin:24px;color:#222}",
        "table{border-collapse:collapse;width:100%;margin:8px 0 20px}th,td{border:1px solid #ccc;padding:6px 8px;text-align:left}",
        "th{background:#f3f3f3}.ok{color:#1a7f37}.ng{color:#c62828;font-weight:bold}.warn{color:#b26a00}",
        "h2 small{font-weight:normal;color:#666;font-size:.7em}",
        "</style></head><body><main>",
        "<h1>KisaPc 점검 결과 비교 보고서</h1>",
        f"<p>이전 점검: {e(before_time or '시각 정보 없음')} · 현재 점검: {e(after_time or '시각 정보 없음')}</p>",
        f"<p class='{pc_text[0]}'>{e(pc_text[1])}</p>",
        "<h2>요약</h2><table><tr><th>구분</th><th>뜻</th><th>항목 수</th></tr>",
    ]
    for key, label, meaning in CATEGORIES:
        cls = " class='ng'" if key == "new_vuln" and groups[key] else ""
        out.append(f"<tr><td{cls}>{e(label)}</td><td>{e(meaning)}</td><td{cls}>{len(groups[key])}</td></tr>")
    out.append("</table>")
    for key, label, meaning in CATEGORIES:
        rows = groups[key]
        if not rows:
            continue
        out.append(f"<h2>{e(label)} <small>{e(meaning)}</small></h2>")
        out.append("<table><tr><th>코드</th><th>점검 항목</th><th>중요도</th><th>이전</th><th>현재</th></tr>")
        for r in rows:
            out.append(f"<tr><td>{e(r['id'])}</td><td>{e(r['title'])}</td><td>{e(r['severity'])}</td>"
                       f"<td>{e(r['before'])}</td><td>{e(r['after'])}</td></tr>")
        out.append("</table>")
    out.append("<p><small>판정 근거, 사용자, PC 이름 같은 정보는 이 보고서에 넣지 않습니다. "
               f"KisaPc-Diff {e(__version__)}</small></p></main></body></html>")
    return "\n".join(out) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="kisapc-diff",
        description="같은 PC의 KisaPc v2.0.4 점검결과.json 두 개를 비교해 한국어 HTML 보고서를 만듭니다.",
        epilog="종료 코드: 0 신규 취약 없음, 1 신규 취약 있음, 2 입력·사용법 오류(보고서를 만들지 않음).",
    )
    parser.add_argument("before", help="이전 점검결과.json")
    parser.add_argument("after", help="현재 점검결과.json")
    parser.add_argument("-o", "--output", default="kisapc-diff-report.html",
                        help="보고서 HTML 경로 (기본: kisapc-diff-report.html)")
    parser.add_argument("--allow-pc-mismatch", action="store_true",
                        help="PC 이름이 달라도 비교합니다(PC 이름을 바꾼 경우에만 사용)")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = parser.parse_args(argv)

    try:
        (before_doc, before_items), (after_doc, after_items) = load(args.before), load(args.after)
        pc = pc_state(before_doc, after_doc)
        if pc == "different" and not args.allow_pc_mismatch:
            raise InputError("두 결과의 PC 이름이 다릅니다. 같은 PC의 결과만 비교합니다. "
                             "PC 이름을 바꾼 경우에만 --allow-pc-mismatch를 붙이세요.")
        b_time, a_time = before_doc.get("StartedAt"), after_doc.get("StartedAt")
        if isinstance(b_time, str) and isinstance(a_time, str) and b_time > a_time:
            raise InputError("이전 결과가 현재 결과보다 나중에 점검되었습니다. 두 파일의 순서를 바꿔 주세요.")
        groups = compare(before_items, after_items)
        report = render(groups, pc, b_time, a_time)
        try:
            with open(args.output, "x", encoding="utf-8") as f:
                f.write(report)
        except FileExistsError:
            raise InputError("이미 파일이 있습니다. 새 출력 경로를 선택하세요.")
        except OSError as e:
            raise InputError(f"보고서를 저장할 수 없습니다: {args.output} ({e.strerror})")
    except InputError as e:
        print(f"오류: {e}", file=sys.stderr)
        return EXIT_ERROR

    print(" · ".join(f"{label} {len(groups[key])}" for key, label, _ in CATEGORIES))
    print(f"보고서: {args.output}")
    return EXIT_NEW_VULN if groups["new_vuln"] else EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
