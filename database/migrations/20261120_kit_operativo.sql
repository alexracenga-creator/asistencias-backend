BEGIN;

CREATE TABLE IF NOT EXISTS asistencias.conductor_kit_items (
    id bigserial PRIMARY KEY,
    conductor_id bigint NOT NULL
        REFERENCES asistencias.usuarios(id) ON DELETE RESTRICT,
    nombre varchar(160) NOT NULL,
    creado_at timestamptz NOT NULL DEFAULT now(),
    actualizado_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT uq_conductor_kit_item UNIQUE (conductor_id, nombre)
);

CREATE TABLE IF NOT EXISTS asistencias.conductor_kit_unidades (
    id bigserial PRIMARY KEY,
    item_id bigint NOT NULL
        REFERENCES asistencias.conductor_kit_items(id) ON DELETE RESTRICT,
    numero_unidad integer NOT NULL CHECK (numero_unidad > 0),
    estado varchar(20) NOT NULL DEFAULT 'DISPONIBLE'
        CHECK (estado IN ('DISPONIBLE','OCUPADA','INACTIVA')),
    creado_at timestamptz NOT NULL DEFAULT now(),
    actualizado_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT uq_conductor_kit_unidad UNIQUE (item_id, numero_unidad)
);

CREATE TABLE IF NOT EXISTS asistencias.conductor_kit_solicitudes (
    id bigserial PRIMARY KEY,
    conductor_id bigint NOT NULL
        REFERENCES asistencias.usuarios(id) ON DELETE RESTRICT,
    tecnico_id bigint NOT NULL
        REFERENCES asistencias.usuarios(id) ON DELETE RESTRICT,
    asistencia_id uuid NOT NULL
        REFERENCES asistencias.asistencias(id) ON DELETE RESTRICT,
    nombre_herramienta varchar(160) NOT NULL,
    estado varchar(20) NOT NULL DEFAULT 'PENDIENTE'
        CHECK (estado IN ('PENDIENTE','AUTORIZADA','RECHAZADA')),
    cantidad_autorizada integer NULL
        CHECK (cantidad_autorizada IS NULL OR cantidad_autorizada > 0),
    autorizado_por_panel_id bigint NULL
        REFERENCES asistencias.usuarios_panel(id) ON DELETE RESTRICT,
    autorizado_por_app_id bigint NULL
        REFERENCES asistencias.usuarios(id) ON DELETE RESTRICT,
    autorizado_at timestamptz NULL,
    observacion text NULL,
    creado_at timestamptz NOT NULL DEFAULT now(),
    actualizado_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT ck_kit_solicitud_autorizacion CHECK (
        (
            estado = 'PENDIENTE'
            AND autorizado_por_panel_id IS NULL
            AND autorizado_por_app_id IS NULL
            AND autorizado_at IS NULL
            AND cantidad_autorizada IS NULL
        )
        OR
        (
            estado = 'AUTORIZADA'
            AND (
                (autorizado_por_panel_id IS NOT NULL AND autorizado_por_app_id IS NULL)
                OR
                (autorizado_por_panel_id IS NULL AND autorizado_por_app_id IS NOT NULL)
            )
            AND autorizado_at IS NOT NULL
            AND cantidad_autorizada IS NOT NULL
        )
        OR
        (
            estado = 'RECHAZADA'
            AND (
                (autorizado_por_panel_id IS NOT NULL AND autorizado_por_app_id IS NULL)
                OR
                (autorizado_por_panel_id IS NULL AND autorizado_por_app_id IS NOT NULL)
            )
            AND autorizado_at IS NOT NULL
            AND cantidad_autorizada IS NULL
        )
    )
);

CREATE TABLE IF NOT EXISTS asistencias.conductor_kit_prestamos (
    id bigserial PRIMARY KEY,
    unidad_id bigint NOT NULL
        REFERENCES asistencias.conductor_kit_unidades(id) ON DELETE RESTRICT,
    asistencia_id uuid NOT NULL
        REFERENCES asistencias.asistencias(id) ON DELETE RESTRICT,
    tecnico_id bigint NOT NULL
        REFERENCES asistencias.usuarios(id) ON DELETE RESTRICT,
    solicitud_id bigint NULL
        REFERENCES asistencias.conductor_kit_solicitudes(id) ON DELETE RESTRICT,
    estado varchar(20) NOT NULL DEFAULT 'ACTIVO'
        CHECK (estado IN ('ACTIVO','LIBERADO')),
    entregado_at timestamptz NOT NULL DEFAULT now(),
    liberado_at timestamptz NULL,
    creado_at timestamptz NOT NULL DEFAULT now(),
    actualizado_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT ck_kit_prestamo_fechas CHECK (
        (estado = 'ACTIVO' AND liberado_at IS NULL)
        OR
        (estado = 'LIBERADO' AND liberado_at IS NOT NULL)
    )
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_conductor_kit_unidad_activa
ON asistencias.conductor_kit_prestamos(unidad_id)
WHERE estado = 'ACTIVO';

CREATE INDEX IF NOT EXISTS ix_conductor_kit_items_conductor
ON asistencias.conductor_kit_items(conductor_id);

CREATE INDEX IF NOT EXISTS ix_conductor_kit_solicitudes_estado
ON asistencias.conductor_kit_solicitudes(estado, creado_at DESC);

CREATE INDEX IF NOT EXISTS ix_conductor_kit_solicitudes_asistencia
ON asistencias.conductor_kit_solicitudes(asistencia_id);

CREATE INDEX IF NOT EXISTS ix_conductor_kit_prestamos_asistencia
ON asistencias.conductor_kit_prestamos(asistencia_id, estado);

CREATE TABLE IF NOT EXISTS asistencias.conductor_kit_historial (
    id bigserial PRIMARY KEY,
    conductor_id bigint NOT NULL
        REFERENCES asistencias.usuarios(id) ON DELETE RESTRICT,
    unidad_id bigint NULL
        REFERENCES asistencias.conductor_kit_unidades(id) ON DELETE RESTRICT,
    solicitud_id bigint NULL
        REFERENCES asistencias.conductor_kit_solicitudes(id) ON DELETE RESTRICT,
    prestamo_id bigint NULL
        REFERENCES asistencias.conductor_kit_prestamos(id) ON DELETE RESTRICT,
    asistencia_id uuid NULL
        REFERENCES asistencias.asistencias(id) ON DELETE RESTRICT,
    actor_usuario_panel_id bigint NULL
        REFERENCES asistencias.usuarios_panel(id) ON DELETE RESTRICT,
    actor_usuario_app_id bigint NULL
        REFERENCES asistencias.usuarios(id) ON DELETE RESTRICT,
    accion varchar(40) NOT NULL,
    detalle jsonb NOT NULL DEFAULT '{}'::jsonb,
    creado_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT ck_kit_historial_actor CHECK (
        actor_usuario_panel_id IS NULL
        OR actor_usuario_app_id IS NULL
    )
);

CREATE INDEX IF NOT EXISTS ix_conductor_kit_historial_conductor
ON asistencias.conductor_kit_historial(conductor_id, creado_at DESC);

-- Inventario inicial confirmado: seis unidades por conductor activo.
-- Solo crea registros que todavía no existan.
WITH catalogo(nombre, cantidad) AS (
    VALUES
        ('Escalera de extensión', 2),
        ('Escalera de tijera', 1),
        ('Auxiliar SENA', 1),
        ('Portátil', 1),
        ('Taladro', 1)
),
conductores AS (
    SELECT u.id
    FROM asistencias.usuarios u
    JOIN asistencias.roles r ON r.id = u.rol_id
    WHERE upper(r.codigo) = 'CONDUCTOR'
      AND r.activo = true
      AND u.activo = true
)
INSERT INTO asistencias.conductor_kit_items (conductor_id, nombre)
SELECT c.id, cat.nombre
FROM conductores c
CROSS JOIN catalogo cat
ON CONFLICT (conductor_id, nombre) DO NOTHING;

WITH catalogo(nombre, cantidad) AS (
    VALUES
        ('Escalera de extensión', 2),
        ('Escalera de tijera', 1),
        ('Auxiliar SENA', 1),
        ('Portátil', 1),
        ('Taladro', 1)
),
nuevas_unidades AS (
    INSERT INTO asistencias.conductor_kit_unidades (item_id, numero_unidad)
    SELECT i.id, serie.numero
    FROM asistencias.conductor_kit_items i
    JOIN catalogo cat ON cat.nombre = i.nombre
    JOIN asistencias.usuarios u ON u.id = i.conductor_id AND u.activo = true
    JOIN asistencias.roles r ON r.id = u.rol_id
        AND upper(r.codigo) = 'CONDUCTOR'
        AND r.activo = true
    CROSS JOIN LATERAL generate_series(1, cat.cantidad) AS serie(numero)
    ON CONFLICT (item_id, numero_unidad) DO NOTHING
    RETURNING id, item_id
)
INSERT INTO asistencias.conductor_kit_historial (
    conductor_id,
    unidad_id,
    accion,
    detalle
)
SELECT
    i.conductor_id,
    nu.id,
    'INVENTARIO_INICIAL',
    jsonb_build_object(
        'herramienta', i.nombre,
        'origen', 'migracion_inicial'
    )
FROM nuevas_unidades nu
JOIN asistencias.conductor_kit_items i ON i.id = nu.item_id;

COMMIT;