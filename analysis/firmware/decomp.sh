#!/bin/bash
# Decompile the normal0/normal1 loader (Xtensa).
# GHIDRA_HEADLESS: path to Ghidra's support/analyzeHeadless.
# S11_FW_DIR: firmware-analysis directory, holds fw712/<binary>.bin inputs and receives the *.c outputs.
set -e
GH="${GHIDRA_HEADLESS:?set GHIDRA_HEADLESS to .../support/analyzeHeadless}"
PROJ="${S11_FW_DIR:?set S11_FW_DIR to the firmware-analysis directory}"
SD=$(cd "$(dirname "$0")" && pwd)/ghidra
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
for spec in "normal0_5c0e0000.bin:0x5c0e0000:normal0.c:gh0" "normal1_5c0c8000.bin:0x5c0c8000:normal1.c:gh1"; do
  bin="${spec%%:*}"; rest="${spec#*:}"; base="${rest%%:*}"; rest2="${rest#*:}"; out="${rest2%%:*}"; pn="${rest2##*:}"
  echo "=== decompiling $bin @ $base -> $out (project $pn) ==="
  "$GH" "$TMP" "$pn" -import "$PROJ/fw712/$bin" \
    -processor "Xtensa:LE:32:default" -loader BinaryLoader -loader-baseAddr "$base" \
    -scriptPath "$SD" -postScript DumpXtensa.java "$TMP/$out" "$base" \
    -deleteProject 2>&1 | grep -iE "error|exception|analyz|script|elapsed" | tail -4
  rc=${PIPESTATUS[0]}
  [ "$rc" -eq 0 ] || { echo "error: analyzeHeadless failed with exit code $rc" >&2; exit "$rc"; }
  # analyzeHeadless exits 0 after a failed script, so only the end marker proves a complete dump.
  # A line outside the // comments proves that at least one function decompiled.
  # The dump stays in $TMP until these checks pass, so a failed run keeps the previous output.
  [ "$(tail -n 1 "$TMP/$out" 2>/dev/null)" = "// end of dump" ] && grep -qv '^// ' "$TMP/$out" || {
    echo "error: no complete dump from Ghidra for $bin, $PROJ/$out not updated" >&2; exit 1; }
  cp "$TMP/$out" "$PROJ/$out"
  echo "  -> $(wc -l < "$PROJ/$out") lines"
done
echo "done: $PROJ/normal0.c $PROJ/normal1.c"
