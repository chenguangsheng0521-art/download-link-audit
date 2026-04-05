#!/bin/zsh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SKILL_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
WORKSPACE="${WORKSPACE:-$(cd "$SKILL_DIR/../.." && pwd)}"
EXCEL_FILE="${EXCEL_FILE:-$WORKSPACE/automation/files/input.xlsm}"
URL_FILE="$WORKSPACE/automation/_task_b_urls.txt"
REPORT_DIR="$WORKSPACE/automation/reports"
STAMP="$(date +%Y-%m-%d_%H%M%S)"
OUT_FILE="$REPORT_DIR/task_b_deep_${STAMP}.json"
NODE_BIN="${NODE_BIN:-node}"

mkdir -p "$REPORT_DIR"

python3 "$SCRIPT_DIR/extract_urls_from_excel.py" \
  --excel "$EXCEL_FILE" \
  --sheet "德星渠道链接同步" \
  --column E \
  --out "$URL_FILE"

"$NODE_BIN" "$SCRIPT_DIR/app_audit.mjs" \
  --url-file "$URL_FILE" \
  --out-file "$OUT_FILE"

echo "JSON: $OUT_FILE"
echo "Excel: ${OUT_FILE%.json}.xlsx"
