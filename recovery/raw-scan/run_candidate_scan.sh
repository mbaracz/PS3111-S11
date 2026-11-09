#!/bin/bash
# Candidate scan.
# Writes to config.output_dir() (S11_OUTPUT, default ./ps3111-output).
# On a transport hang the scan saves its checkpoint and returns rc=2
# reload the burner and re-run this script, it resumes from the checkpoint.
if [ $# -ne 0 ]; then echo "usage: $0 (takes no arguments)" >&2; exit 1; fi
REPO=$(cd "$(dirname "$0")/../.." && pwd)
python3-rawio -I "$REPO"/recovery/raw-scan/candidate_scan.py
rc=$?
if [ "$rc" -eq 0 ]; then echo "scan done"; exit 0; fi
if [ "$rc" -eq 2 ]; then echo "transport hang: reload the burner, then re-run (resumes from the checkpoint)"; exit 2; fi
echo "rc=$rc, stop"; exit "$rc"
