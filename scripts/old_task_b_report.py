#!/usr/bin/env python3
import json
import sys
from pathlib import Path
from openpyxl import Workbook

if len(sys.argv) != 3:
    print('Usage: old_task_b_report.py input.json output.xlsx', file=sys.stderr)
    sys.exit(1)

infile = Path(sys.argv[1])
outfile = Path(sys.argv[2])
with infile.open('r', encoding='utf-8') as f:
    data = json.load(f)
results = data.get('results', [])

wb = Workbook()
ws = wb.active
ws.title = '全量结果'
fail_ws = wb.create_sheet('异常结果')
headers = ['域名', '页面可访问', 'HTTP状态', 'Android', 'iOS', '浏览器拦截']
ws.append(headers)
fail_ws.append(headers)
for r in results:
    row = [
        r.get('url', ''),
        '是' if r.get('siteOk') else '否',
        r.get('status', ''),
        r.get('android', ''),
        r.get('ios', ''),
        '是' if r.get('blockedByBrowser') else '否',
    ]
    ws.append(row)
    if (not r.get('siteOk')) or r.get('android') != 'OK' or r.get('ios') != 'OK':
        fail_ws.append(row)

for sheet in (ws, fail_ws):
    sheet.freeze_panes = 'A2'
    for col in ['A','B','C','D','E','F']:
        sheet.column_dimensions[col].width = 22

outfile.parent.mkdir(parents=True, exist_ok=True)
wb.save(outfile)
print(f'xlsx: {outfile}')
