-- Recursos adicionales temporales por asistencia.
-- No crea unidades físicas ni modifica el inventario fijo del KIT.
CREATE TABLE IF NOT EXISTS asistencias.conductor_kit_recursos_adicionales_asignaciones (
    id bigserial PRIMARY KEY,
    recurso_adicional_id bigint NOT NULL
        REFERENCES asistencias.conductor_kit_recursos_adicionales(id) ON DELETE RESTRICT,
    asistencia_id uuid NOT NULL
        REFERENCES asistencias.asistencias(id) ON DELETE RESTRICT,
    conductor_id bigint NULL
        REFERENCES asistencias.usuarios(id) ON DELETE RESTRICT,
    tecnico_id bigint NOT NULL
        REFERENCES asistencias.usuarios(id) ON DELETE RESTRICT,
    nombre_recurso varchar(160) NOT NULL CHECK (length(btrim(nombre_recurso)) > 0),
    cantidad integer NOT NULL CHECK (cantidad > 0),
    estado varchar(20) NOT NULL DEFAULT 'ACTIVO'
        CHECK (estado IN ('ACTIVO', 'DEVUELTO')),
    creado_at timestamptz NOT NULL DEFAULT now(),
    devuelto_at timestamptz NULL,
    devuelto_por_panel_id bigint NULL
        REFERENCES asistencias.usuarios_panel(id) ON DELETE RESTRICT,
    motivo_devolucion varchar(100) NULL,
    actualizado_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_kit_recursos_adicionales_asig_conductor_activo
    ON asistencias.conductor_kit_recursos_adicionales_asignaciones (conductor_id, creado_at)
    WHERE estado = 'ACTIVO';

CREATE INDEX IF NOT EXISTS idx_kit_recursos_adicionales_asig_asistencia_activo
    ON asistencias.conductor_kit_recursos_adicionales_asignaciones (asistencia_id)
    WHERE estado = 'ACTIVO';

CREATE INDEX IF NOT EXISTS idx_kit_recursos_adicionales_asig_recurso_activo
    ON asistencias.conductor_kit_recursos_adicionales_asignaciones (recurso_adicional_id)
    WHERE estado = 'ACTIVO';
