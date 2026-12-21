#!/usr/bin/env bash
set -Eeuo pipefail

: "${SOURCE_DATABASE_URL:?SOURCE_DATABASE_URL is required}"
: "${TARGET_DATABASE_URL:?TARGET_DATABASE_URL is required}"

echo "MIGRATION_START schema=asistencias"
echo "Exporting schema and non-historical application data from source."

pg_dump "$SOURCE_DATABASE_URL" \
  --schema=asistencias \
  --no-owner \
  --no-acl \
  --exclude-table-data='asistencias.asistencias' \
  --exclude-table-data='asistencias.historial_asistencias' \
  --exclude-table-data='asistencias.gps_posiciones' \
  --format=plain \
| psql "$TARGET_DATABASE_URL" --set ON_ERROR_STOP=1 --single-transaction

echo "MIGRATION_SUCCESS schema=asistencias historical_attendance_and_gps=excluded"
