# download-link-audit

Audit landing-page URL batches for reachability and Android / iOS download triggerability in a headless browser.

## What it does
- Check whether each landing page is reachable
- Detect Android download trigger behavior
- Detect iOS download trigger behavior
- Summarize pass/fail counts and samples
- Support Excel extraction mode and manual URL list mode

## Main scripts
- `scripts/audit_links.mjs`
- `scripts/app_audit.mjs`
- `scripts/extract_urls_from_excel.py`
- `scripts/run_task_b.sh`
- `scripts/run_task_b_deep.sh`

## Notes
- Headless only
- Does not download packages to local disk
- Uses generalized paths / environment-based runtime assumptions for portability

## License
MIT
