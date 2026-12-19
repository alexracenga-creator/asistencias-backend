-- Marcadores temporales para reportar escaleras no localizadas.
-- Se conserva separado de gps_posiciones para no contaminar el historial GPS.
CREATE TABLE IF NOT EXISTS asistencias.marcadores_escalera_no_localizada (
    id BIGSERIAL PRIMARY KEY,
    tecnico_id BIGINT NOT NULL REFERENCES asistencias.usuarios(id) ON DELETE CASCADE,
    asistencia_id UUID NULL REFERENCES asistencias.asistencias(id) ON DELETE SET NULL,
    sede_id BIGINT NOT NULL REFERENCES asistencias.sedes(id) ON DELETE RESTRICT,
    latitud DOUBLE PRECISION NOT NULL CHECK (latitud >= -90 AND latitud <= 90),
    longitud DOUBLE PRECISION NOT NULL CHECK (longitud >= -180 AND longitud <= 180),
    precision_metros DOUBLE PRECISION NULL CHECK (precision_metros IS NULL OR precision_metros >= 0),
    direccion_tecnico TEXT NULL,
    activo BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Un solo marcador activo por tÃƒÂ©cnico; los nuevos reportes actualizan el mismo registro.
CREATE UNIQUE INDEX IF NOT EXISTS uq_marcador_escalera_tecnico_activo
    ON asistencias.marcadores_escalera_no_localizada (tecnico_id)
    WHERE activo = TRUE;

CREATE INDEX IF NOT EXISTS ix_marcador_escalera_sede_fecha
    ON asistencias.marcadores_escalera_no_localizada (sede_id, created_at DESC)
    WHERE activo = TRUE;
