BEGIN;

CREATE TABLE IF NOT EXISTS asistencias.conductor_kit_recursos_adicionales (
    id bigserial PRIMARY KEY,
    asistencia_id uuid NOT NULL
        REFERENCES asistencias.asistencias(id) ON DELETE RESTRICT,
    conductor_id bigint NULL
        REFERENCES asistencias.usuarios(id) ON DELETE RESTRICT,
    tecnico_id bigint NOT NULL
        REFERENCES asistencias.usuarios(id) ON DELETE RESTRICT,
    nombre_recurso varchar(160) NOT NULL
        CHECK (length(btrim(nombre_recurso)) > 0),
    cantidad_solicitada integer NOT NULL
        CHECK (cantidad_solicitada > 0),
    cantidad_reservada integer NOT NULL DEFAULT 0
        CHECK (cantidad_reservada >= 0
           AND cantidad_reservada <= cantidad_solicitada),
    estado varchar(20) NOT NULL DEFAULT 'REGISTRADO'
        CHECK (estado IN ('REGISTRADO', 'CERRADO')),
    creado_at timestamptz NOT NULL DEFAULT now(),
    actualizado_at timestamptz NOT NULL DEFAULT now(),
    cerrado_at timestamptz NULL
);

ALTER TABLE asistencias.conductor_kit_prestamos
    ADD COLUMN IF NOT EXISTS recurso_adicional_id bigint NULL
    REFERENCES asistencias.conductor_kit_recursos_adicionales(id)
    ON DELETE RESTRICT;

CREATE INDEX IF NOT EXISTS ix_kit_recursos_adicionales_asistencia
    ON asistencias.conductor_kit_recursos_adicionales(asistencia_id, creado_at DESC);

CREATE INDEX IF NOT EXISTS ix_kit_recursos_adicionales_conductor
    ON asistencias.conductor_kit_recursos_adicionales(conductor_id, creado_at DESC);

CREATE INDEX IF NOT EXISTS ix_kit_prestamos_recurso_adicional
    ON asistencias.conductor_kit_prestamos(recurso_adicional_id)
    WHERE recurso_adicional_id IS NOT NULL;

COMMIT;