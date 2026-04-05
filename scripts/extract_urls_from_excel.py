#!/usr/bin/env python3
import argparse
import re
from pathlib import Path
from openpyxl import load_workbook

URL_RE = re.compile(r"https?://[^\s,，;；]+", re.I)


def resolve_sheet_name(wb, target: str):
    if target in wb.sheetnames:
        return target
    for s in wb.sheetnames:
        if s.startswith(target):
            return s
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--excel", required=True, help="Path to .xlsx/.xlsm")
    ap.add_argument("--sheet", required=True, help="Sheet name (supports prefix fallback)")
    ap.add_argument("--column", default="E", help="Column letter, default E")
    ap.add_argument("--out", required=True, help="Output txt file (one URL per line)")
    args = ap.parse_args()

    excel = Path(args.excel).expanduser()
    wb = load_workbook(excel, data_only=True, read_only=True, keep_vba=True)
    sheet = resolve_sheet_name(wb, args.sheet)
    if not sheet:
        raise SystemExit(f"Sheet not found: {args.sheet}; available={wb.sheetnames}")

    ws = wb[sheet]
    col = args.column.upper().strip()
    urls = []
    for row in range(1, ws.max_row + 1):
        v = ws[f"{col}{row}"].value
        if v is None:
            continue
        text = str(v).strip()
        if not text:
            continue
        found = URL_RE.findall(text)
        if found:
            urls.extend(found)
        elif text.lower().startswith("http"):
            urls.append(text)

    out = Path(args.out).expanduser()
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(urls), encoding="utf-8")

    print(f"sheet={sheet}")
    print(f"count={len(urls)}")
    print(f"out={out}")


if __name__ == "__main__":
    main()
