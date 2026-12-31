#!/usr/bin/env bash
# FileGuard FIM - Cross-Platform One-Command Updater (Linux / Kali Linux)
# Thin Bash launcher that delegates all update, backup, migration, restart,
# and health-check logic to scripts/updater.py.
set -euo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "${PROJECT_ROOT}"

UPDATER_SCRIPT="${PROJECT_ROOT}/scripts/updater.py"
if [[ ! -f "${UPDATER_SCRIPT}" ]]; then
  echo "Error: Shared updater engine not found at ${UPDATER_SCRIPT}" >&2
  exit 1
fi

PYTHON_BIN=""
for candidate in \
  "${PROJECT_ROOT}/venv/bin/python" \
  "${PROJECT_ROOT}/venv/bin/python3" \
  "${PROJECT_ROOT}/.venv/bin/python" \
  "${PROJECT_ROOT}/.venv/bin/python3"; do
  if [[ -x "${candidate}" ]]; then
    PYTHON_BIN="${candidate}"
    break
  fi
done

if [[ -z "${PYTHON_BIN}" ]]; then
  echo "Error: Existing Python virtual environment not found in '${PROJECT_ROOT}'. Run ./scripts/install_linux.sh first." >&2
  exit 1
fi

exec "${PYTHON_BIN}" "${UPDATER_SCRIPT}" "$@"
