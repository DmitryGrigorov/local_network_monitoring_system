#!/usr/bin/env bash
# Network Monitoring System — запуск на macOS (и Linux). Первый запуск ставит зависимости в свою .venv рядом с проектом,
# системный Python не трогается. Дальше: ./run.sh
set -euo pipefail
cd "$(dirname "$0")"

PY=python3
command -v "$PY" >/dev/null 2>&1 || {
  echo "[!] python3 не найден. macOS: xcode-select --install  или  brew install python"; exit 1; }

if [ ! -x .venv/bin/python ]; then
  echo "[*] Первый запуск: создаю .venv и ставлю зависимости…"
  "$PY" -m venv .venv
  .venv/bin/python -m pip install --upgrade pip >/dev/null
  .venv/bin/python -m pip install -r requirements.txt
  touch .venv/.deps-stamp
elif [ requirements.txt -nt .venv/.deps-stamp ]; then
  echo "[*] requirements.txt изменился — доустанавливаю зависимости…"
  .venv/bin/python -m pip install -q -r requirements.txt
  touch .venv/.deps-stamp
fi

if [ "$(uname)" = "Darwin" ]; then
  echo "[i] macOS показывает имена сетей только с разрешением на геолокацию:"
  echo "    Системные настройки → Конфиденциальность и безопасность → Службы геолокации → Терминал."
fi

echo "[*] Bjorn просыпается…"
exec .venv/bin/python bjorn.py
