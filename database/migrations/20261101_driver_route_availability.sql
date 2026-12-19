ALTER TABLE asistencias.estado_conductores
  ADD COLUMN IF NOT EXISTS ruta_activa boolean NOT NULL DEFAULT false;

ALTER TABLE asistencias.estado_conductores
  ADD COLUMN IF NOT EXISTS ruta_fecha date NULL;
