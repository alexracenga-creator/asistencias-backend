-- Migración aditiva para compatibilidad con la APK de conductores.
-- Segura para volver a ejecutar; no borra ni modifica registros existentes.
ALTER TABLE asistencias.actividades_conductores
  ADD COLUMN IF NOT EXISTS observacion text;

CREATE TABLE IF NOT EXISTS asistencias.estado_conductores (
  conductor_id bigint PRIMARY KEY
    REFERENCES asistencias.usuarios(id) ON DELETE CASCADE,
  estado varchar(40) NOT NULL DEFAULT 'DISPONIBLE'
    CHECK (estado IN ('DISPONIBLE','EN_ALMUERZO','VEHICULO_VARADO','OTRA_ACTIVIDAD','FINALIZADO')),
  actividad_id bigint NULL
    REFERENCES asistencias.actividades_conductores(id) ON DELETE SET NULL,
  actualizado_at timestamptz NOT NULL DEFAULT now(),
  finalizado_at timestamptz NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT ck_estado_conductor_finalizado CHECK (
    (estado = 'FINALIZADO' AND finalizado_at IS NOT NULL)
    OR (estado <> 'FINALIZADO' AND finalizado_at IS NULL)
  )
);
