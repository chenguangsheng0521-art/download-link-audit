---
name: download-link-audit
description: Audit batches of landing-page URLs for web reachability plus Android/iOS download triggerability in a headless browser (no foreground popups). Use when user asks for '下载链路巡检', '安卓/ios下载检测', or provides many URLs to verify open status and download-link behavior.
---

Run this skill for background download-link checks.

## Workflow

### A) 固定文件模式（默认，任务b）
1. 从约定的 Excel 文件读取链接：
   - 文件：由执行环境提供（建议放在 `automation/files/` 下）
   - sheet：`德星渠道链接同步`（若不存在，允许匹配同前缀 sheet，如 `德星渠道链接同步0530`）
   - 列：`E`
2. 先执行提取：
   - `python3 skills/download-link-audit/scripts/extract_urls_from_excel.py --excel <excel-file> --sheet "德星渠道链接同步" --column E --out automation/_task_b_urls.txt`
3. 先向用户报告“读取到多少行（count）”，再继续执行审计。
4. 运行审计：
   - `node skills/download-link-audit/scripts/audit_links.mjs --url-file automation/_task_b_urls.txt`

### B) 手动URL列表模式（兼容）
1. Save incoming URL list to a temp text file (space/newline separated).
2. Ensure environment variables are set (see `references/env.example`).
3. Run:
   - `node skills/download-link-audit/scripts/audit_links.mjs --url-file <file>`

5. Report summary first:
   - 总条数 / 处理中 / 已完成 / 待处理 / 状态
5. Report result metrics:
   - 站点可访问 / 站点失败
   - Android: OK / 有按钮但失败 / 未识别
   - iOS: OK / 有按钮但失败 / 未识别
6. Optionally provide top failure samples from `samples`.

## Rules

- Always run headless mode (no foreground windows).
- Do not download packages to local disk.
- Use only link-triggerability checks (click/network/redirect outcomes).
