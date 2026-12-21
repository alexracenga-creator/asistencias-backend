#!/usr/bin/env bash
set -Eeuo pipefail

: "${SOURCE_DATABASE_URL:?SOURCE_DATABASE_URL is required}"
: "${TARGET_DATABASE_URL:?TARGET_DATABASE_URL is required}"

echo "MIGRATION_START schema=asistencias"
echo "Exporting schema and independent application data; attendance/GPS-linked rows are excluded."

pg_dump "$SOURCE_DATABASE_URL" \
  --schema=asistencias \
  --no-owner \
  --no-acl \
  --exclude-table-data='asistencias.asistencias' \
  --exclude-table-data='asistencias.historial_asistencias' \
  --exclude-table-data='asistencias.gps_posiciones' \
  --exclude-table-data='asistencias.actividades_conductores' \
  --exclude-table-data='asistencias.asistencia_asignaciones' \
  --exclude-table-data='asistencias.conductor_kit_historial' \
  --exclude-table-data='asistencias.conductor_kit_prestamos' \
  --exclude-table-data='asistencias.conductor_kit_recogidas' \
  --exclude-table-data='asistencias.conductor_kit_recursos_adicionales' \
  --exclude-table-data='asistencias.conductor_kit_recursos_adicionales_asignaciones' \
  --exclude-table-data='asistencias.conductor_kit_solicitudes' \
  --exclude-table-data='asistencias.marcadores_escalera_no_localizada' \
  --format=plain \
| psql "$TARGET_DATABASE_URL" --set ON_ERROR_STOP=1 --single-transaction

echo "MIGRATION_SUCCESS schema=asistencias attendance_and_gps_history=excluded"
