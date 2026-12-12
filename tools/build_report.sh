#!/usr/bin/env bash
# Rebuild docs/PROJECT_REPORT.pdf from docs/PROJECT_REPORT.md.
# Requires pandoc and Google Chrome/Chromium; diagrams are pre-rendered PNGs in
# docs/diagrams/ (sources: docs/diagrams/*.mmd, render with mermaid-cli `mmdc`).
set -euo pipefail
cd "$(dirname "$0")/../docs"
pandoc PROJECT_REPORT.md -s --metadata title="FileSecure — Final Project Report" \
  --css report_style.css --embed-resources -o PROJECT_REPORT.html
"${CHROME:-google-chrome}" --headless=new --no-sandbox --disable-gpu --no-pdf-header-footer \
  --print-to-pdf=PROJECT_REPORT.pdf PROJECT_REPORT.html
rm -f PROJECT_REPORT.html
echo "Wrote docs/PROJECT_REPORT.pdf"
