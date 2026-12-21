#!/usr/bin/env bash
set -Eeuo pipefail
: "${TARGET_DATABASE_URL:?TARGET_DATABASE_URL is required}"
echo "VERIFY_START"
psql "$TARGET_DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL'
SELECT 'TABLES=' || count(*) FROM information_schema.tables WHERE table_schema='asistencias' AND table_type='BASE TABLE';
SELECT 'FOREIGN_KEYS=' || count(*) FROM pg_constraint c JOIN pg_namespace n ON n.oid=c.connamespace WHERE n.nspname='asistencias' AND c.contype='f';
SELECT 'INDEXES=' || count(*) FROM pg_indexes WHERE schemaname='asistencias';
SELECT 'SEQUENCES=' || count(*) FROM information_schema.sequences WHERE sequence_schema='asistencias';
SELECT 'USERS=' || count(*) FROM asistencias.usuarios;
SELECT 'ROLES=' || count(*) FROM asistencias.roles;
SELECT 'PERMISSIONS=' || count(*) FROM asistencias.permisos;
SELECT 'SITES=' || count(*) FROM asistencias.sedes;
SQL
echo "VERIFY_SUCCESS"
