import 'dotenv/config';
import rateLimit from '@fastify/rate-limit';
import Fastify from 'fastify';
import cors from '@fastify/cors';
import jwt from '@fastify/jwt';
import bcrypt from 'bcryptjs';
import pg from 'pg';
import ExcelJS from 'exceljs';
import { scrypt as scryptCallback, timingSafeEqual } from 'node:crypto';
const scryptAsync = (password, salt, keylen, options) => new Promise((resolve, reject) => {
    scryptCallback(password, salt, keylen, options, (err, derivedKey) => {
        if (err)
            reject(err);
        else
            resolve(derivedKey);
    });
});
const { Pool } = pg;
const app = Fastify({
    logger: {
        level: 'info',
        redact: {
            paths: [
                'req.headers.authorization',
                'req.headers.cookie',
                'req.body.password',
                'req.body.cedula',
                'req.body.token',
                'res.headers.set-cookie'
            ],
            censor: '[OCULTO]'
        }
    }
});
const pool = new Pool({
    connectionString: process.env.DATABASE_URL,
    max: 10
});
const corsOrigins = (process.env.CORS_ORIGIN ||
    'http://localhost:5173,http://127.0.0.1:5173,http://localhost:4173,http://127.0.0.1:4173,http://localhost:3000,http://127.0.0.1:3000')
    .split(',')
    .map(origin => origin.trim())
    .filter(Boolean);

await app.register(cors, { origin: corsOrigins });
const jwtSecret = process.env.JWT_SECRET;
if (!jwtSecret) {
    throw new Error('JWT_SECRET es obligatorio');
}
await app.register(jwt, { secret: jwtSecret });
await app.register(rateLimit, {
    global: false,
    max: 20,
    timeWindow: '15 minutes'
});
// Cache de validación de sesión de muy corta duración. Evita repetir la misma
// consulta de cuenta en cada endpoint sin dejar cambios de permisos obsoletos
// durante más de 3 segundos.
const AUTH_CACHE_TTL_MS = 3000;
const authValidationCache = new Map<string, { expiresAt: number; value: any }>();
const authValidationPending = new Map<string, Promise<any>>();
async function getCachedAuthValue(key: string, loader: () => Promise<any>) {
    const now = Date.now();
    const cached = authValidationCache.get(key);
    if (cached && cached.expiresAt > now) return cached.value;
    if (cached) authValidationCache.delete(key);
    const pending = authValidationPending.get(key);
    if (pending) return pending;
    const promise = loader().then(value => {
        authValidationCache.set(key, { expiresAt: Date.now() + AUTH_CACHE_TTL_MS, value });
        if (authValidationCache.size > 2000) {
            const current = Date.now();
            for (const [cacheKey, entry] of authValidationCache) {
                if (entry.expiresAt <= current) authValidationCache.delete(cacheKey);
            }
        }
        return value;
    }).finally(() => authValidationPending.delete(key));
    authValidationPending.set(key, promise);
    return promise;
}
async function auth(req, reply) {
    try {
        await req.jwtVerify();
    } catch {
        return reply.code(401).send({ error: 'NO_AUTORIZADO' });
    }

    const tokenUser = req.user as any;

    if (!tokenUser?.id || !tokenUser?.authSource) {
        return reply.code(401).send({ error: 'SESION_NO_VALIDA' });
    }

    let account;

    if (tokenUser.authSource === 'USUARIOS_PANEL') {
        if (tokenUser.scope !== 'PANEL') {
            return reply.code(401).send({ error: 'SESION_NO_VALIDA' });
        }

        account = await getCachedAuthValue(`panel:${tokenUser.id}`, async () => (await q(
            `SELECT u.id,u.usuario,u.rol,u.sede_id,u.activo,
                    s.activa AS sede_activa
             FROM asistencias.usuarios_panel u
             LEFT JOIN asistencias.sedes s ON s.id=u.sede_id
             WHERE u.id=$1 LIMIT 1`,
            [tokenUser.id]
        ))[0] ?? null);

        if (!account || !account.activo ||
            String(account.rol).toUpperCase() !== String(tokenUser.rol).toUpperCase() ||
            String(account.usuario).toLowerCase() !== String(tokenUser.username || tokenUser.cedula).toLowerCase() ||
            String(account.sede_id ?? '') !== String(tokenUser.sedeId ?? '') ||
            (account.sede_id != null && account.sede_activa !== true)) {
            return reply.code(401).send({ error: 'CUENTA_INACTIVA_O_MODIFICADA' });
        }

    } else if (tokenUser.authSource === 'USUARIOS') {
        account = await getCachedAuthValue(`user:${tokenUser.id}`, async () => (await q(
            `SELECT u.id,u.cedula,u.activo,u.debe_cambiar_password,r.codigo AS rol,u.sede_id
             FROM asistencias.usuarios u
             JOIN asistencias.roles r ON r.id=u.rol_id AND r.activo=TRUE
             JOIN asistencias.sedes s ON s.id=u.sede_id AND s.activa=TRUE
             WHERE u.id=$1 LIMIT 1`,
            [tokenUser.id]
        ))[0] ?? null);

        if (!account || !account.activo ||
            String(account.rol).toUpperCase() !== String(tokenUser.rol).toUpperCase() ||
            String(account.cedula).toLowerCase() !== String(tokenUser.cedula).toLowerCase() ||
            String(account.sede_id ?? '') !== String(tokenUser.sedeId ?? '') ||
            (tokenUser.scope === 'PANEL' && account.rol !== 'ADMIN')) {
            return reply.code(401).send({ error: 'CUENTA_INACTIVA_O_MODIFICADA' });
        }

        if (account.debe_cambiar_password === true &&
            req.routeOptions?.url !== '/api/auth/change-password') {
            return reply.code(403).send({ error: 'CAMBIO_DE_PASSWORD_OBLIGATORIO' });
        }

    } else {
        return reply.code(401).send({ error: 'ORIGEN_DE_SESION_INVALIDO' });
    }
}
function roles(req, a) { return a.includes(req.user.rol); }
async function q(sql, v = []) { return (await pool.query(sql, v)).rows; }
// Inicializa o completa el inventario inicial del conductor.
// Conserva las unidades existentes y registra ÃƒÂºnicamente las nuevas.
async function ensureConductorKitInicial(client, conductorId) {
    const catalogo = [
        ['Escalera de extensión', 2],
        ['Escalera de tijera', 1],
        ['Auxiliar SENA', 1],
        ['Portátil', 1],
        ['Taladro', 1]
    ];

    await client.query(`
        INSERT INTO asistencias.conductor_kit_items
            (conductor_id, nombre)
        SELECT $1, catalogo.nombre
        FROM (VALUES
            ('Escalera de extensión', 2),
            ('Escalera de tijera', 1),
            ('Auxiliar SENA', 1),
            ('Portátil', 1),
            ('Taladro', 1)
        ) AS catalogo(nombre, cantidad)
        ON CONFLICT (conductor_id, nombre) DO NOTHING
    `, [conductorId]);

    await client.query(`
        WITH catalogo(nombre, cantidad) AS (
            VALUES
                ('Escalera de extensión', 2),
                ('Escalera de tijera', 1),
                ('Auxiliar SENA', 1),
                ('Portátil', 1),
                ('Taladro', 1)
        ),
        nuevas_unidades AS (
            INSERT INTO asistencias.conductor_kit_unidades
                (item_id, numero_unidad)
            SELECT i.id, serie.numero
            FROM asistencias.conductor_kit_items i
            JOIN catalogo cat ON cat.nombre = i.nombre
            CROSS JOIN LATERAL generate_series(1, cat.cantidad)
                AS serie(numero)
            WHERE i.conductor_id = $1
            ON CONFLICT (item_id, numero_unidad) DO NOTHING
            RETURNING id, item_id
        )
        INSERT INTO asistencias.conductor_kit_historial
            (conductor_id, unidad_id, accion, detalle)
        SELECT
            i.conductor_id,
            nu.id,
            'INVENTARIO_INICIAL',
            jsonb_build_object(
                'herramienta', i.nombre,
                'origen', 'alta_conductor'
            )
        FROM nuevas_unidades nu
        JOIN asistencias.conductor_kit_items i
            ON i.id = nu.item_id
    `, [conductorId]);
}
// CANAL SSE: notifica cambios confirmados a clientes autenticados de la misma sede.

async function liberarPrestamosKitAsistencia(
    client: any,
    assistanceId: string,
    reason: string = 'FINALIZACION_ASISTENCIA',
    actorPanelId: number | null = null,
    actorAppId: number | null = null,
    closeRequests: boolean = false
) {
    if (actorPanelId != null && actorAppId != null) {
        throw new Error('Solo se puede registrar un tipo de actor en el historial KIT.');
    }

    const liberados = await client.query(`
        UPDATE asistencias.conductor_kit_prestamos
        SET estado = 'LIBERADO',
            liberado_at = COALESCE(liberado_at, now()),
            actualizado_at = now()
        WHERE asistencia_id = $1
          AND estado = 'ACTIVO'
          AND (
              $2::text IN ('COMPLETADA', 'CANCELADA', 'CANCELACION_AUTOMATICA_CAMBIO_DIA')
              OR NOT EXISTS (
                  SELECT 1
                  FROM asistencias.conductor_kit_recogidas r
                  WHERE r.prestamo_id = asistencias.conductor_kit_prestamos.id
                    AND r.estado <> 'RECOGIDA'
              )
          )
        RETURNING id, unidad_id
    `, [assistanceId, reason]);

    for (const prestamo of liberados.rows) {
        const unidad = await client.query(`
            SELECT
                u.id,
                u.item_id,
                i.conductor_id
            FROM asistencias.conductor_kit_unidades u
            INNER JOIN asistencias.conductor_kit_items i
                ON i.id = u.item_id
            WHERE u.id = $1
            FOR UPDATE OF u
        `, [prestamo.unidad_id]);

        if (unidad.rows.length === 0) {
            throw new Error('No se encontró la unidad KIT asociada al préstamo.');
        }

        const ocupacion = await client.query(`
            SELECT 1
            FROM asistencias.conductor_kit_prestamos
            WHERE unidad_id = $1
              AND estado = 'ACTIVO'
            LIMIT 1
        `, [prestamo.unidad_id]);

        await client.query(`
            UPDATE asistencias.conductor_kit_unidades
            SET estado = $2,
                actualizado_at = now()
            WHERE id = $1
        `, [
            prestamo.unidad_id,
            ocupacion.rows.length > 0 ? 'OCUPADA' : 'DISPONIBLE'
        ]);

        await client.query(`
            INSERT INTO asistencias.conductor_kit_historial (
                conductor_id,
                unidad_id,
                prestamo_id,
                asistencia_id,
                actor_usuario_panel_id,
                actor_usuario_app_id,
                accion,
                detalle
            )
            VALUES ($1, $2, $3, $4, $5, $6, 'PRESTAMO_LIBERADO', $7::jsonb)
        `, [
            unidad.rows[0].conductor_id,
            prestamo.unidad_id,
            prestamo.id,
            assistanceId,
            actorPanelId,
            actorAppId,
            JSON.stringify({ motivo: reason || 'FINALIZACION_ASISTENCIA' })
        ]);
    }

    // Regla terminal: completar o cancelar libera tambien unidades cuyo prestamo
    // ya estaba LIBERADO pero cuya unidad quedo erroneamente OCUPADA.
    // No liberar una unidad si aun existe cualquier prestamo ACTIVO asociado.
    if (
        reason === 'COMPLETADA' ||
        reason === 'CANCELADA' ||
        reason === 'CANCELACION_AUTOMATICA_CAMBIO_DIA'
    ) {
        await client.query(`
            UPDATE asistencias.conductor_kit_unidades u
            SET estado = 'DISPONIBLE',
                actualizado_at = now()
            WHERE u.id IN (
                SELECT p.unidad_id
                FROM asistencias.conductor_kit_prestamos p
                WHERE p.asistencia_id = $1
            )
            AND NOT EXISTS (
                SELECT 1
                FROM asistencias.conductor_kit_prestamos p_activo
                WHERE p_activo.unidad_id = u.id
                  AND p_activo.estado = 'ACTIVO'
            )
        `, [assistanceId]);
    }

    if (closeRequests) {
        await client.query(`
            UPDATE asistencias.conductor_kit_recursos_adicionales
            SET estado = 'CERRADO',
                cerrado_at = COALESCE(cerrado_at, now()),
                actualizado_at = now()
            WHERE asistencia_id = $1
              AND estado = 'REGISTRADO'
        `, [assistanceId]);
    }

    if (closeRequests) {
        // Los recursos adicionales no representan unidades físicas del KIT.
        // Al finalizar/cancelar la asistencia se cierran sus asignaciones activas.
        await client.query(`
            UPDATE asistencias.conductor_kit_recursos_adicionales_asignaciones
            SET estado = 'DEVUELTO',
                devuelto_at = COALESCE(devuelto_at, now()),
                motivo_devolucion = COALESCE(motivo_devolucion, $2),
                actualizado_at = now()
            WHERE asistencia_id = $1 AND estado = 'ACTIVO'
        `, [assistanceId, reason || 'FINALIZACION_ASISTENCIA']);
    }

    return liberados.rows.length;
}
const realtimeClients = new Set<any>();
let lastRealtimeGpsAt = 0;
function publishRealtime(kind: string, sedeId: unknown) {
    const payload = `event: refresh\ndata: ${JSON.stringify({ kind, at: Date.now() })}\n\n`;
    for (const client of realtimeClients) {
        if (client.sedeId != null && String(client.sedeId) !== String(sedeId ?? '')) continue;
        try { client.raw.write(payload); } catch { realtimeClients.delete(client); }
    }
}
app.get('/api/realtime/events', { preHandler: auth }, async (req: any, reply: any) => {
    reply.hijack();
    const raw = reply.raw;
    raw.writeHead(200, {
        'Content-Type': 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-cache, no-transform',
        'Connection': 'keep-alive',
        'X-Accel-Buffering': 'no'
    });
    raw.write('retry: 3000\n: connected\n\n');
    const connectedAt = Date.now();
    const client = { raw, sedeId: req.user?.sedeId ?? null, connectedAt };
    realtimeClients.add(client);
    app.log.info({
        activeSseConnections: realtimeClients.size
    }, 'SSE realtime connection opened');

    const heartbeat = setInterval(() => {
        try {
            raw.write(`: ping ${Date.now()}\n\n`);
        } catch {
            clearInterval(heartbeat);
            realtimeClients.delete(client);
        }
    }, 60000);

    raw.on('close', () => {
        clearInterval(heartbeat);
        realtimeClients.delete(client);
        app.log.info({
            connectionDurationMs: Date.now() - connectedAt,
            activeSseConnections: realtimeClients.size
        }, 'SSE realtime connection closed');
    });
});
app.addHook('onResponse', async (req: any, reply: any) => {
    if (reply.statusCode >= 400 || !['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) return;
    const path = String(req.routeOptions?.url || req.url || '').split('?')[0];
    let kind = '';
    if (/^\/api\/(assistances|driver\/assistances)/.test(path)) kind = 'assistances';
    else if (/^\/api\/(driver\/location|technician\/location|locations)/.test(path)) kind = 'gps';
    else if (/^\/api\/(driver\/status|driver\/route|lunch\/|activities\/)/.test(path)) kind = 'drivers';
    else if (/^\/api\/usuarios/.test(path)) kind = 'users';
    else if (/^\/api\/(sedes|assistance-locations|resources)/.test(path)) kind = 'config';
    if (!kind) return;
    if (kind === 'gps') {
        const now = Date.now();
        if (now - lastRealtimeGpsAt < 1200) return;
        lastRealtimeGpsAt = now;
    }
    publishRealtime(kind, (req as any).user?.sedeId ?? null);
});
async function isGlobalPanelAdmin(user) {
    if (!user || user.scope !== 'PANEL' || !user.id) return false;
    return !!(await getCachedAuthValue(`global-admin:${user.id}`, async () => {
        const rows = await q(`
          SELECT 1
          FROM asistencias.usuarios_panel u
          JOIN asistencias.administradores_globales ag ON ag.usuario_panel_id = u.id
          WHERE u.id = $1 AND u.activo = TRUE AND u.rol = 'ADMIN' AND ag.activo = TRUE
          LIMIT 1
        `, [user.id]);
        return rows.length > 0;
    }));
}
async function blockGlobalPanelAdmin(req, reply) {
    if (await isGlobalPanelAdmin(req.user)) {
        return reply.code(403).send({
            error: 'ACCESO_NO_DISPONIBLE_PARA_ADMIN_GLOBAL'
        });
    }
}
async function expireLunches() {
    await q(`
    WITH expired AS (
      UPDATE asistencias.almuerzos
      SET fin_at=inicio_at + interval '60 minutes'
      WHERE fin_at IS NULL
        AND inicio_at <= now() - interval '60 minutes'
      RETURNING conductor_id
    )
    UPDATE asistencias.estado_conductores ec
    SET estado='DISPONIBLE',
        actividad_id=NULL,
        actualizado_at=now(),
        finalizado_at=NULL,
        updated_at=now()
    WHERE ec.estado='EN_ALMUERZO'
      AND ec.conductor_id IN (SELECT DISTINCT conductor_id FROM expired)
  `);
}
// Programa el vencimiento del próximo almuerzo pendiente, sin consultar la base de datos
// repetidamente cuando no hay almuerzos activos.
let lunchExpiryTimer: ReturnType<typeof setTimeout> | null = null;
async function scheduleLunchExpiryCheck() {
    if (lunchExpiryTimer) clearTimeout(lunchExpiryTimer);
    lunchExpiryTimer = null;
    try {
        const rows = await q(`
            SELECT MIN(inicio_at + interval '60 minutes') AS next_expiry
            FROM asistencias.almuerzos
            WHERE fin_at IS NULL
        `);
        const nextExpiry = rows[0]?.next_expiry
            ? new Date(rows[0].next_expiry).getTime()
            : NaN;
        if (!Number.isFinite(nextExpiry)) return;
        const delay = Math.max(1000, nextExpiry - Date.now() + 250);
        lunchExpiryTimer = setTimeout(async () => {
            lunchExpiryTimer = null;
            try {
                await expireLunches();
            } catch (err: any) {
                app.log.error({ code: err?.code }, 'Error al cerrar almuerzos vencidos');
            } finally {
                scheduleLunchExpiryCheck().catch((err: any) =>
                    app.log.error({ code: err?.code }, 'Error al programar vencimiento de almuerzos')
                );
            }
        }, delay);
    } catch (err: any) {
        app.log.error({ code: err?.code }, 'Error al consultar el próximo vencimiento de almuerzo');
    }
}
scheduleLunchExpiryCheck().catch((err: any) =>
    app.log.error({ code: err?.code }, 'Error al iniciar programación de vencimiento de almuerzos')
);

let previousDayAssistancesRunning = false;

async function cancelPreviousDayAssistances() {
    if (previousDayAssistancesRunning) return;
    previousDayAssistancesRunning = true;

    let client;
    try {
        client = await pool.connect();
        await client.query('BEGIN');

        const result = await client.query(`
            WITH vencidas AS (
                SELECT id, estado
                FROM asistencias.asistencias
                WHERE estado IS DISTINCT FROM 'COMPLETADA'
                  AND estado IS DISTINCT FROM 'CANCELADA'
                  AND (
                    COALESCE(solicitada_at, created_at)
                    AT TIME ZONE 'America/Bogota'
                  )::date < (
                    now() AT TIME ZONE 'America/Bogota'
                  )::date
                FOR UPDATE SKIP LOCKED
            ),
            canceladas AS (
                UPDATE asistencias.asistencias a
                SET estado = 'CANCELADA',
                    cancelada_at = COALESCE(a.cancelada_at, now()),
                    motivo_cancelacion = COALESCE(
                        NULLIF(a.motivo_cancelacion, ''),
                        'Cancelación automática por cambio de día'
                    ),
                    updated_at = now()
                FROM vencidas v
                WHERE a.id = v.id
                RETURNING a.id, v.estado AS estado_anterior
            ),
            asignaciones_cerradas AS (
                UPDATE asistencias.asistencia_asignaciones aa
                SET activo = false,
                    finalizado_at = COALESCE(aa.finalizado_at, now()),
                    updated_at = now()
                WHERE aa.activo = true
                  AND aa.asistencia_id IN (
                    SELECT id FROM canceladas
                  )
                RETURNING aa.asistencia_id
            ),
            historial_insertado AS (
                INSERT INTO asistencias.historial_asistencias (
                    asistencia_id,
                    usuario_id,
                    accion,
                    estado_anterior,
                    estado_nuevo,
                    detalle
                )
                SELECT
                    c.id,
                    NULL,
                    'CANCELACION_AUTOMATICA_CAMBIO_DIA',
                    c.estado_anterior,
                    'CANCELADA',
                    jsonb_build_object(
                        'source', 'backend-auto',
                        'reason', 'Cancelación automática por cambio de día',
                        'timezone', 'America/Bogota'
                    )
                FROM canceladas c
                RETURNING asistencia_id
            )
            SELECT asistencia_id
            FROM historial_insertado
        `);

        for (const row of result.rows) {
            await liberarPrestamosKitAsistencia(
                client,
                row.asistencia_id,
                'CANCELACION_AUTOMATICA_CAMBIO_DIA',
                null,
                null,
                true
            );
        }

        await client.query('COMMIT');

        const total = result.rows.length;
        if (total > 0) {
            app.log.info(
                { total },
                'Asistencias de dÃƒÂ­as anteriores canceladas automÃƒÂ¡ticamente'
            );
        }
    } catch (err) {
        if (client) {
            try {
                await client.query('ROLLBACK');
            } catch (rollbackError) {
                app.log.error(
                    { code: rollbackError?.code },
                    'Error al revertir cancelaciÃƒÂ³n automÃƒÂ¡tica'
                );
            }
        }
        throw err;
    } finally {
        if (client) client.release();
        previousDayAssistancesRunning = false;
    }
}

// La cancelación diaria se ejecuta exclusivamente desde Railway Cron.
// Evita competir con el cron cuando el backend se reinicia.

app.post('/internal/jobs/cancel-previous-day-assistances', async (req, reply) => {
    const expected = process.env.JWT_SECRET || '';
    const supplied = String(req.headers['x-daily-job-token'] || '');
    const expectedBuffer = Buffer.from(expected);
    const suppliedBuffer = Buffer.from(supplied);
    if (!expected || expectedBuffer.length !== suppliedBuffer.length ||
        !timingSafeEqual(expectedBuffer, suppliedBuffer)) {
        return reply.code(404).send({ error: 'NOT_FOUND' });
    }
    if (previousDayAssistancesRunning) {
        return reply.code(409).send({ ok: false, skipped: true, reason: 'JOB_ALREADY_RUNNING' });
    }
    try {
        await cancelPreviousDayAssistances();
        return { ok: true, job: 'cancel-previous-day-assistances' };
    } catch (err: any) {
        app.log.error({ code: err?.code }, 'Falló la tarea programada de cancelación diaria');
        return reply.code(500).send({ ok: false, error: 'DAILY_JOB_FAILED' });
    }
});

const STATUS_FLOW = { NUEVA: ['ASIGNADA', 'ACCEPTED', 'CANCELADA'], ASIGNADA: ['EN_CAMINO', 'CANCELADA', 'ACCEPTED'], ACCEPTED: ['EN_CAMINO', 'CANCELADA', 'ASIGNADA'], EN_CAMINO: ['EN_ASISTENCIA', 'CANCELADA'], EN_ASISTENCIA: ['COMPLETADA', 'CANCELADA'], COMPLETADA: [], CANCELADA: [] };
function sameId(a, b) { return Number(a) === Number(b); }
app.get('/health', async () => ({ ok: true, service: 'backend-asistencias' }));
// Login separado para el panel; usa asistencias.usuarios_panel, no las cuentas de las APK.
async function verifyPanelPassword(password, stored) {
    try {
        const parts = stored.split('$');
        if (parts.length !== 6 || parts[0] !== 'scrypt')
            return false;
        const N = Number(parts[1]), r = Number(parts[2]), p = Number(parts[3]);
        const salt = Buffer.from(parts[4], 'base64'), expected = Buffer.from(parts[5], 'base64');
        if (!N || !r || !p || !salt.length || !expected.length)
            return false;
        const actual = await scryptAsync(password, salt, expected.length, { N, r, p, maxmem: 64 * 1024 * 1024 }) as Buffer;
        return actual.length === expected.length && timingSafeEqual(actual, expected);
    }
    catch {
        return false;
    }
}
app.post('/api/panel/auth/login', {
    config: {
        rateLimit: { max: 20, timeWindow: '15 minutes' }
    }
}, async (req, reply) => {
    const b = req.body || {};
    const username = String(b.username || '').trim().toLowerCase();
    const password = String(b.password || '');
    if (!username || !password)
        return reply.code(400).send({ error: 'USUARIO_Y_PASSWORD_REQUERIDOS' });
    const rows = await q(`SELECT id,usuario,nombre_completo,password_hash,rol,sede_id,activo
    FROM asistencias.usuarios_panel WHERE usuario=$1 LIMIT 1`, [username]);
    const u = rows[0];
    if (!u) {
        const generalRows = await q(`SELECT u.id,u.cedula,u.nombre_completo,u.password_hash,u.activo,u.debe_cambiar_password,r.codigo AS rol,u.sede_id
          FROM asistencias.usuarios u
          JOIN asistencias.roles r ON r.id=u.rol_id
          JOIN asistencias.sedes s ON s.id=u.sede_id AND s.activa=true
          WHERE LOWER(u.cedula)=LOWER($1) LIMIT 1`, [username]);
        const gu = generalRows[0];
        if (!gu || !gu.activo || gu.rol !== 'ADMIN' || !gu.sede_id ||
            !gu.password_hash || !(await bcrypt.compare(password, gu.password_hash)))
            return reply.code(401).send({ error: 'CREDENCIALES_INVALIDAS' });
        const panelUser = { id: gu.id, cedula: gu.cedula, nombre: gu.nombre_completo, rol: 'ADMIN', sedeId: gu.sede_id, scope: 'PANEL', username: gu.cedula, authSource: 'USUARIOS', debeCambiarPassword: !!gu.debe_cambiar_password, esAdminGlobal: false };
        return { token: app.jwt.sign(panelUser, { expiresIn: '12h' }), user: panelUser };
    }
    if (!u || !u.activo || !u.password_hash || !(await verifyPanelPassword(password, u.password_hash)))
        return reply.code(401).send({ error: 'CREDENCIALES_INVALIDAS' });
    await q(`UPDATE asistencias.usuarios_panel SET ultimo_acceso_at=NOW(),actualizado_at=NOW() WHERE id=$1`, [u.id]);
    const user = { id: u.id, cedula: u.usuario, nombre: u.nombre_completo, rol: u.rol, sedeId: u.sede_id, scope: 'PANEL', username: u.usuario, authSource: 'USUARIOS_PANEL' };
    const esAdminGlobal = await isGlobalPanelAdmin(user);
    const panelUser = { ...user, esAdminGlobal };
    return { token: app.jwt.sign(panelUser, { expiresIn: '12h' }), user: panelUser };
});
app.get('/api/panel/auth/me', { preHandler: auth }, async (req, reply) => {
    if (req.user.scope !== 'PANEL')
        return reply.code(403).send({ error: 'TOKEN_PANEL_REQUERIDO' });
    return { user: req.user };
});
app.post('/api/auth/login', {
    config: {
        rateLimit: { max: 20, timeWindow: '15 minutes' }
    }
}, async (req, reply) => {
    const b = req.body || {};
    if (!b.cedula || !b.password)
        return reply.code(400).send({ error: 'CEDULA_Y_PASSWORD_REQUERIDOS' });
    const r = await q(`SELECT u.id,u.cedula,u.nombre_completo,u.password_hash,u.activo,u.debe_cambiar_password,r.codigo rol,u.sede_id
    FROM asistencias.usuarios u JOIN asistencias.roles r ON r.id=u.rol_id WHERE u.cedula=$1`, [String(b.cedula).trim()]);
    const u = r[0];
    if (!u || !u.activo || !u.password_hash || !(await bcrypt.compare(String(b.password), u.password_hash)))
        return reply.code(401).send({ error: 'CREDENCIALES_INVALIDAS' });
    const user = { id: u.id, cedula: u.cedula, nombre: u.nombre_completo, rol: u.rol, sedeId: u.sede_id, authSource: 'USUARIOS', debeCambiarPassword: !!u.debe_cambiar_password };

    return { token: app.jwt.sign(user, { expiresIn: '30d' }), user };
});
app.post('/api/auth/change-password', { preHandler: auth }, async (req: any, reply) => {
    const tokenUser = req.user as any;

    if (tokenUser?.authSource !== 'USUARIOS') {
        return reply.code(403).send({ error: 'SOLO_USUARIOS_APK' });
    }

    const body = req.body || {};
    const currentPassword = String(body.currentPassword || body.passwordActual || '');
    const newPassword = String(body.newPassword || body.nuevaPassword || '');

    if (!currentPassword || !newPassword) {
        return reply.code(400).send({ error: 'PASSWORD_ACTUAL_Y_NUEVA_REQUERIDAS' });
    }

    if (newPassword.length < 8 || newPassword.length > 128) {
        return reply.code(400).send({ error: 'PASSWORD_NUEVA_INVALIDA_MINIMO_8_CARACTERES' });
    }

    if (currentPassword === newPassword) {
        return reply.code(400).send({ error: 'PASSWORD_NUEVA_DEBE_SER_DISTINTA' });
    }

    const rows = await q(
        `SELECT id,password_hash,activo
         FROM asistencias.usuarios
         WHERE id=$1 LIMIT 1`,
        [tokenUser.id]
    );

    const account = rows[0];

    if (!account || !account.activo || !account.password_hash ||
        !(await bcrypt.compare(currentPassword, account.password_hash))) {
        return reply.code(401).send({ error: 'PASSWORD_ACTUAL_INCORRECTA' });
    }

    const passwordHash = await bcrypt.hash(newPassword, 10);

    const updated = await q(
        `UPDATE asistencias.usuarios
         SET password_hash=$1,
             debe_cambiar_password=FALSE,
             updated_at=NOW()
         WHERE id=$2 AND activo=TRUE
         RETURNING id`,
        [passwordHash, tokenUser.id]
    );

    if (!updated.length) {
        return reply.code(409).send({ error: 'NO_SE_PUDO_ACTUALIZAR_PASSWORD' });
    }

    authValidationCache.delete(`user:${tokenUser.id}`);
    return { ok: true, debeCambiarPassword: false };
});

app.get('/api/me', { preHandler: auth }, async (req) => ({ user: req.user }));
// Segunda clave exclusiva para la secciÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¾ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â³n ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â¦ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â«API y permisosÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â¦ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â».
// No modifica ni intercepta ninguna ruta operativa existente.
const apiPermissionsPassword = process.env.API_PERMISSIONS_PASSWORD;
const apiPermissionAttempts = new Map();
app.post('/api/panel/auth/api-permissions', { preHandler: auth }, async (req, reply) => {
    const user = req.user;
    if (user?.scope !== 'PANEL' || String(user?.rol || '').toUpperCase() !== 'ADMIN')
        return reply.code(403).send({ error: 'SOLO_ADMINISTRADORES_DEL_PANEL' });
    if (!apiPermissionsPassword)
        return reply.code(503).send({ error: 'API_PERMISSIONS_PASSWORD_NO_CONFIGURADA' });
    const key = String(user.id || user.cedula || 'admin');
    const now = Date.now();
    const prior = apiPermissionAttempts.get(key);
    if (prior && prior.until > now && prior.count >= 5)
        return reply.code(429).send({ error: 'DEMASIADOS_INTENTOS' });
    const supplied = String((req.body || {}).password || '');
    const expected = Buffer.from(apiPermissionsPassword, 'utf8');
    const actual = Buffer.from(supplied, 'utf8');
    const valid = actual.length === expected.length && timingSafeEqual(actual, expected);
    if (!valid) {
        const next = prior && prior.until > now ? { count: prior.count + 1, until: prior.until } : { count: 1, until: now + 15 * 60 * 1000 };
        apiPermissionAttempts.set(key, next);
        return reply.code(401).send({ error: 'SEGUNDA_CLAVE_INVALIDA' });
    }
    apiPermissionAttempts.delete(key);
    const accessToken = app.jwt.sign({ id: user.id, rol: user.rol, scope: 'PANEL_API_PERMISSIONS' }, { expiresIn: '10m' });
    return { accessToken, expiresIn: 600 };
});
app.get('/api/sedes', { preHandler: auth }, async (req) => {
    if (await isGlobalPanelAdmin(req.user)) {
        return { sedes: await q(`SELECT * FROM asistencias.sedes ORDER BY nombre`) };
    }
    return { sedes: req.user.sedeId ? await q(`SELECT * FROM asistencias.sedes WHERE id=$1`, [req.user.sedeId]) : [] };
});
app.post('/api/sedes', { preHandler: auth }, async (req, reply) => {
    if (!(await isGlobalPanelAdmin(req.user)))
        return reply.code(403).send({ error: 'SOLO_ADMINISTRADOR_GLOBAL' });const body = req.body || {};
    const codigo = String(body.codigo || '').trim();
    const nombre = String(body.nombre || '').trim();
    const ciudad = String(body.ciudad || '').trim();
    const departamento = String(body.departamento || 'AtlÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ntico').trim();
    if (!codigo || !nombre || !ciudad || !departamento)
        return reply.code(400).send({ error: 'CÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â³digo, nombre, ciudad y departamento son obligatorios' });
    try {
        const rows = await q(`INSERT INTO asistencias.sedes (codigo,nombre,ciudad,departamento,activa)
       VALUES ($1,$2,$3,$4,TRUE) RETURNING *`, [codigo, nombre, ciudad, departamento]);
        return reply.code(201).send({ sede: rows[0] });
    }
    catch (e) {
        if (e && e.code === '23505')
            return reply.code(409).send({ error: 'Ya existe una sede con ese cÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â³digo' });
        throw e;
    }
});
app.patch('/api/sedes/:id/estado', { preHandler: auth }, async (req, reply) => {
    if (!(await isGlobalPanelAdmin(req.user)))
        return reply.code(403).send({ error: 'SOLO_ADMINISTRADOR_GLOBAL' });const activa = req.body?.activa;
    if (typeof activa !== 'boolean')
        return reply.code(400).send({ error: 'El campo activa debe ser verdadero o falso' });
    const rows = await q(`UPDATE asistencias.sedes SET activa=$1,updated_at=now()
     WHERE id=$2 RETURNING *`, [activa, req.params.id]);
    if (!rows.length)
        return reply.code(404).send({ error: 'Sede no encontrada' });
    return { sede: rows[0] };
});
app.delete('/api/sedes/:id', { preHandler: auth }, async (req, reply) => {
    if (!(await isGlobalPanelAdmin(req.user)))
        return reply.code(403).send({ error: 'SOLO_ADMINISTRADOR_GLOBAL' });
    const id = String(req.params.id || '').trim();
    if (!/^\d+$/.test(id))
        return reply.code(400).send({ error: 'ID de sede invÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡lido' });
    try {
        const rows = await q(`DELETE FROM asistencias.sedes WHERE id=$1 RETURNING id,codigo,nombre`, [id]);
        if (!rows.length)
            return reply.code(404).send({ error: 'Sede no encontrada' });
        return { ok: true, sede: rows[0] };
    }
    catch (e) {
        if (e?.code === '23503')
            return reply.code(409).send({ error: 'No se puede eliminar esta sede porque tiene registros relacionados. Puedes desactivarla.' });
        throw e;
    }
});
// Ubicaciones de atenciÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â³n configurables por sede. La sede administrativa no cambia.
app.get('/api/assistance-locations', { preHandler: auth }, async (req, reply) => {
    const user = req.user || {};
    const globalAdmin = await isGlobalPanelAdmin(user);

    if (globalAdmin) {
        return {
            locations: await q(`SELECT id,sede_id,nombre,activa
              FROM asistencias.ubicaciones_atencion
              ORDER BY nombre`)
        };
    }

    if (user.scope === 'PANEL' && String(user.rol || '').toUpperCase() === 'ADMIN' && !user.sedeId)
        return reply.code(403).send({ error: 'SEDE_NO_ASIGNADA' });

    if (!user.sedeId) return { locations: [] };

    if (user.scope === 'PANEL' && String(user.rol || '').toUpperCase() === 'ADMIN') {
        return {
            locations: await q(`SELECT id,sede_id,nombre,activa
              FROM asistencias.ubicaciones_atencion
              WHERE sede_id=$1
              ORDER BY nombre`, [user.sedeId])
        };
    }

    return {
        locations: await q(`SELECT id,sede_id,nombre,activa
          FROM asistencias.ubicaciones_atencion
          WHERE sede_id=$1 AND activa=true
          ORDER BY nombre`, [user.sedeId])
    };
});
app.post('/api/assistance-locations', { preHandler: auth }, async (req, reply) => {
    if (req.user.scope !== 'PANEL' ||
        String(req.user.rol || '').toUpperCase() !== 'ADMIN')
        return reply.code(403).send({ error: 'SOLO_ADMINISTRADORES_DEL_PANEL' });

    const b = req.body || {};
    const sedeId = Number(b.sedeId ?? b.sede_id);
    const nombre = String(b.nombre || '').trim();

    if (!Number.isSafeInteger(sedeId) || sedeId <= 0 || !nombre)
        return reply.code(400).send({ error: 'SEDE_Y_NOMBRE_REQUERIDOS' });

    if (Number(req.user.sedeId) !== sedeId)
        return reply.code(403).send({ error: 'SEDE_NO_AUTORIZADA' });

    if (nombre.length > 120)
        return reply.code(400).send({ error: 'NOMBRE_DEMASIADO_LARGO' });

    const sede = await q(`SELECT id FROM asistencias.sedes WHERE id=$1 AND activa=true`, [sedeId]);
    if (!sede.length)
        return reply.code(400).send({ error: 'SEDE_NO_ENCONTRADA_O_INACTIVA' });

    const existentes = await q(`SELECT id,sede_id,nombre,activa
      FROM asistencias.ubicaciones_atencion
      WHERE sede_id=$1 AND LOWER(BTRIM(nombre))=LOWER(BTRIM($2))
      ORDER BY id LIMIT 1`, [sedeId,nombre]);

    if (existentes.length) {
        if (existentes[0].activa === true) {
            return reply.code(409).send({ error: 'UBICACION_YA_EXISTE_EN_ESTA_SEDE' });
        }

        const reactivadas = await q(`UPDATE asistencias.ubicaciones_atencion
          SET activa=TRUE,updated_at=NOW()
          WHERE id=$1 AND sede_id=$2
          RETURNING id,sede_id,nombre,activa,updated_at`, [existentes[0].id,sedeId]);

        return reply.send({ location: reactivadas[0], reactivada: true });
    }

    try {
        const rows = await q(`INSERT INTO asistencias.ubicaciones_atencion(sede_id,nombre,activa)
          VALUES($1,$2,TRUE) RETURNING id,sede_id,nombre,activa,created_at,updated_at`, [sedeId,nombre]);
        return reply.code(201).send({ location: rows[0] });
    } catch (e) {
        if (e && e.code === '23505')
            return reply.code(409).send({ error: 'UBICACION_YA_EXISTE_EN_ESTA_SEDE' });
        throw e;
    }
});
app.patch('/api/assistance-locations/:id/estado', { preHandler: auth }, async (req, reply) => {
    if (req.user.scope !== 'PANEL' || String(req.user.rol || '').toUpperCase() !== 'ADMIN')
        return reply.code(403).send({ error: 'SOLO_ADMINISTRADORES_DEL_PANEL' });
    const id = Number(req.params.id);
    if (!Number.isSafeInteger(id) || id <= 0)
        return reply.code(400).send({ error: 'ID_DE_UBICACION_INVALIDO' });

    if (typeof req.body?.activa !== 'boolean') return reply.code(400).send({ error: 'EL_CAMPO_ACTIVA_ES_REQUERIDO' });

    const globalAdmin = await isGlobalPanelAdmin(req.user);
    if (!globalAdmin && !req.user.sedeId)
        return reply.code(403).send({ error: 'SEDE_NO_ASIGNADA' });

    const rows = await q(`UPDATE asistencias.ubicaciones_atencion SET activa=$1,updated_at=NOW()
      WHERE id=$2 AND ($3::bigint IS NULL OR sede_id=$3) RETURNING id,sede_id,nombre,activa,updated_at`,
      [req.body.activa, id, globalAdmin ? null : req.user.sedeId]);
    if (!rows.length) return reply.code(404).send({ error: 'UBICACION_NO_ENCONTRADA' });
    return { location: rows[0] };
});

app.delete('/api/assistance-locations/:id', { preHandler: auth }, async (req, reply) => {
    if (req.user?.scope !== 'PANEL' || String(req.user?.rol || '').toUpperCase() !== 'ADMIN')
        return reply.code(403).send({ error: 'SOLO_ADMINISTRADORES_DEL_PANEL' });

    const id = Number(req.params.id);
    if (!Number.isSafeInteger(id) || id <= 0)
        return reply.code(400).send({ error: 'ID_DE_UBICACION_INVALIDO' });

    const globalAdmin = await isGlobalPanelAdmin(req.user);
    if (!globalAdmin && !req.user.sedeId)
        return reply.code(403).send({ error: 'SEDE_NO_ASIGNADA' });

    const rows = await q(
        `UPDATE asistencias.ubicaciones_atencion
         SET activa = FALSE, updated_at = NOW()
         WHERE id = $1 AND ($2::bigint IS NULL OR sede_id = $2)
         RETURNING id, sede_id, nombre, activa, updated_at`,
        [id, globalAdmin ? null : req.user.sedeId]
    );

    if (!rows.length)
        return reply.code(404).send({ error: 'UBICACION_NO_ENCONTRADA' });

    return { ok: true, accion: 'DESACTIVADA', location: rows[0] };
});
app.get('/api/resources', { preHandler: auth }, async (req) => {
    if (await isGlobalPanelAdmin(req.user)) return { resources: [] }; // GLOBAL_ADMIN_EMPTY_RESOURCES
    return { resources: await q(`SELECT id,codigo,nombre,activo FROM asistencias.recursos WHERE activo=true ORDER BY id`) };
});
app.post('/api/assistances', { preHandler: [auth, blockGlobalPanelAdmin] }, async (req, reply) => {
    if (!roles(req, ['TECNICO']))
        return reply.code(403).send({ error: 'PERMISO_DENEGADO' });
    const b = req.body || {};
    if (!b.requestedResourceId && !b.customResourceText)
        return reply.code(400).send({ error: 'RECURSO_REQUERIDO' });
    const locationIdRaw = b.assistanceLocationId ?? b.ubicacion_atencion_id ?? null;
    const activeLocations = await q(`SELECT id FROM asistencias.ubicaciones_atencion WHERE sede_id=$1 AND activa=true`, [req.user.sedeId]);
    let locationId = null;
    if (locationIdRaw !== null && locationIdRaw !== '') {
        if (!Number.isSafeInteger(Number(locationIdRaw)) || Number(locationIdRaw) <= 0)
            return reply.code(400).send({ error: 'UBICACION_NO_VALIDA_PARA_ESTA_SEDE' });
        const validLocation = await q(`SELECT id FROM asistencias.ubicaciones_atencion WHERE id=$1 AND sede_id=$2 AND activa=true`, [Number(locationIdRaw), req.user.sedeId]);
        if (!validLocation.length) return reply.code(400).send({ error: 'UBICACION_NO_VALIDA_PARA_ESTA_SEDE' });
        locationId = Number(locationIdRaw);
    } else if (activeLocations.length > 0) {
        return reply.code(400).send({ error: 'UBICACION_ATENCION_REQUERIDA' });
    }

    // Serializa las solicitudes de un mismo técnico para evitar duplicados concurrentes.
    const client = await pool.connect();
    try {
        await client.query('BEGIN');
        await client.query(
            'SELECT id FROM asistencias.usuarios WHERE id=$1 FOR UPDATE',
            [req.user.id]
        );

        const pendiente = await client.query(`
            SELECT id, estado
            FROM asistencias.asistencias
            WHERE tecnico_id=$1
              AND estado NOT IN ('COMPLETADA', 'CANCELADA')
            ORDER BY created_at ASC
            LIMIT 1
        `, [req.user.id]);

        if (pendiente.rows.length > 0) {
            await client.query('ROLLBACK');
            return reply.code(409).send({
                error: 'TECNICO_TIENE_ASISTENCIA_PENDIENTE',
                message: 'No puedes solicitar otra asistencia hasta completar o cancelar la asistencia que tienes pendiente.',
                asistenciaPendiente: {
                    id: pendiente.rows[0].id,
                    estado: pendiente.rows[0].estado
                }
            });
        }

        const r = await client.query(`INSERT INTO asistencias.asistencias
        (tecnico_id,recurso_id,recurso_otro,observacion,direccion_tecnico,latitud,longitud,estado,sede_id,ubicacion_atencion_id)
        VALUES($1,$2,$3,$4,$5,$6,$7,'NUEVA',$8,$9) RETURNING *`, [
            req.user.id, b.requestedResourceId || null, b.customResourceText || null, null,
            b.technicianAddress || null, b.latitude ?? null, b.longitude ?? null, req.user.sedeId, locationId
        ]);
        await client.query('COMMIT');
        return reply.code(201).send({ assistance: r.rows[0] });
    } catch (error) {
        await client.query('ROLLBACK');
        throw error;
    } finally {
        client.release();
    }
});
app.get('/api/assistances/mine', { preHandler: auth }, async (req) => {
    if (await isGlobalPanelAdmin(req.user)) return { assistances: [] }; // GLOBAL_ADMIN_EMPTY_ASSISTANCES
    let where = 'a.sede_id=$1', p = [req.user.sedeId];
    if (req.user.rol === 'TECNICO') {
        where = 'a.tecnico_id=$1';
        p = [req.user.id];
    }
    else if (req.user.rol === 'CONDUCTOR') {
        where = 'a.conductor_id=$1';
        p = [req.user.id];
    }
    else if (req.user.rol === 'GESTOR') {
        where = 'a.sede_id=$1';
        p = [req.user.sedeId];
    }
    return { assistances: await q(`SELECT a.*,r.nombre recurso_nombre,r.nombre resource,t.nombre_completo tecnico_nombre,t.nombre_completo technician_name,
    t.telefono tecnico_telefono,t.telefono technician_phone,c.nombre_completo conductor_nombre,c.telefono conductor_telefono,
    c.nombre_completo driver_name,c.telefono driver_phone,a.direccion_tecnico technician_address,
    a.latitud latitude,a.longitud longitude,a.solicitada_at requested_at,a.estado status,ua.nombre AS ubicacion_atencion_nombre
    FROM asistencias.asistencias a LEFT JOIN asistencias.recursos r ON r.id=a.recurso_id
    LEFT JOIN asistencias.ubicaciones_atencion ua ON ua.id=a.ubicacion_atencion_id
    LEFT JOIN asistencias.usuarios t ON t.id=a.tecnico_id LEFT JOIN asistencias.usuarios c ON c.id=a.conductor_id
    WHERE ${where} ORDER BY a.created_at DESC`, p) };
});
app.get('/api/assistances/available', { preHandler: [auth, blockGlobalPanelAdmin] }, async (req, reply) => {
    if (!roles(req, ['CONDUCTOR', 'GESTOR', 'ADMIN']))
        return reply.code(403).send({ error: 'PERMISO_DENEGADO' });
    const sede = req.user.sedeId;
    if (!sede) return reply.code(403).send({ error: 'SEDE_NO_ASIGNADA' });
    return { assistances: await q(`SELECT a.*,r.nombre recurso_nombre,t.nombre_completo tecnico_nombre,t.telefono tecnico_telefono
    FROM asistencias.asistencias a LEFT JOIN asistencias.recursos r ON r.id=a.recurso_id
    LEFT JOIN asistencias.usuarios t ON t.id=a.tecnico_id
    WHERE a.estado='NUEVA' AND ($1::bigint IS NULL OR a.sede_id=$1)
    AND (COALESCE(a.solicitada_at,a.created_at) AT TIME ZONE 'America/Bogota')::date =
        (now() AT TIME ZONE 'America/Bogota')::date
    AND NOT EXISTS(SELECT 1 FROM asistencias.asistencia_asignaciones x WHERE x.asistencia_id=a.id AND x.activo=true)
    AND EXISTS (
        SELECT 1 FROM asistencias.estado_conductores ec
        WHERE ec.conductor_id=$2
          AND ec.ruta_activa=true
          AND ec.ruta_fecha=(now() AT TIME ZONE 'America/Bogota')::date
    )
    ORDER BY a.created_at`, [sede, req.user.id]) };
});
app.post('/api/assistances/:id/accept', { preHandler: [auth, blockGlobalPanelAdmin] }, async (req, reply) => {
    if (!roles(req, ['CONDUCTOR']))
        return reply.code(403).send({ error: 'PERMISO_DENEGADO' });
    const id = req.params.id, c = await pool.connect();
    try {
        await c.query('BEGIN');
        const a = await c.query('SELECT * FROM asistencias.asistencias WHERE id=$1 FOR UPDATE', [id]);
        if (!a.rows[0] || a.rows[0].estado !== 'NUEVA' || Number(a.rows[0].sede_id) !== Number(req.user.sedeId)) {
            await c.query('ROLLBACK');
            return reply.code(409).send({ error: 'ASISTENCIA_NO_DISPONIBLE' });
        }
        const route = await c.query(`
  SELECT 1
  FROM asistencias.estado_conductores
  WHERE conductor_id=$1
    AND ruta_activa=true
    AND ruta_fecha=(now() AT TIME ZONE 'America/Bogota')::date
    AND COALESCE(estado,'DISPONIBLE') <> 'VEHICULO_VARADO'
`, [req.user.id]);

if (!route.rows[0]) {
  await c.query('ROLLBACK');
  return reply.code(409).send({ error: 'RUTA_NO_ACTIVA' });
}
// Un conductor puede gestionar varias asistencias en paralelo, vinculadas
        // a los recursos que tiene disponibles en su inventario. El límite operativo
        // es de seis asistencias activas; no se bloquea por tener una en curso.
        // Sin limite fijo de asistencias activas. Se conservan las validaciones de asignacion e inventario.
        const r = await c.query(`INSERT INTO asistencias.asistencia_asignaciones
      (asistencia_id,conductor_id,aceptado_at) VALUES($1,$2,now()) RETURNING *`, [id, req.user.id]);
        await c.query(`UPDATE asistencias.asistencias SET conductor_id=$2,estado='ACCEPTED',aceptada_at=now(),updated_at=now() WHERE id=$1`, [id, req.user.id]);
        await c.query('COMMIT');
        return { assignment: r.rows[0] };
    }
    catch (e) {
        await c.query('ROLLBACK');
        if (e.code === '23505')
            return reply.code(409).send({ error: 'YA_TOMADA_POR_OTRO_CONDUCTOR' });
        throw e;
    }
    finally {
        c.release();
    }
});
app.post('/api/assistances/:id/assign', { preHandler: [auth, blockGlobalPanelAdmin] }, async (req, reply) => {
    if (!roles(req, ['GESTOR', 'ADMIN']))
        return reply.code(403).send({ error: 'PERMISO_DENEGADO' });

    const id = req.params.id, b = req.body || {}, cid = Number(b.conductorId);

    if (!cid)
        return reply.code(400).send({ error: 'CONDUCTOR_REQUERIDO' });

    const c = await pool.connect();

    try {
        await c.query('BEGIN');

        const a = await c.query(
            'SELECT * FROM asistencias.asistencias WHERE id=$1 FOR UPDATE',
            [id]
        );

        if (!a.rows[0]) {
            await c.query('ROLLBACK');
            return reply.code(404).send({ error: 'ASISTENCIA_NO_ENCONTRADA' });
        }

        const assistance = a.rows[0];

        // Las asistencias finalizadas no admiten nuevas asignaciones.
        if (['COMPLETADA', 'CANCELADA'].includes(
            String(assistance.estado || '').toUpperCase()
        )) {
            await c.query('ROLLBACK');
            return reply.code(409).send({
                error: 'ASISTENCIA_NO_REASIGNABLE',
                estadoActual: assistance.estado,
                message: 'No se puede asignar un conductor a una asistencia finalizada.'
            });
        }

        if (Number(assistance.sede_id) !== Number(req.user.sedeId)) {
            await c.query('ROLLBACK');
            return reply.code(403).send({ error: 'SEDE_NO_AUTORIZADA' });
        }

        const cv = await c.query(`
            SELECT u.id
            FROM asistencias.usuarios u
            JOIN asistencias.roles r ON r.id=u.rol_id
            WHERE u.id=$1
              AND u.activo=true
              AND r.codigo='CONDUCTOR'
              AND ($2::bigint IS NULL OR u.sede_id=$2)
        `, [cid, assistance.sede_id]);

        if (!cv.rows[0]) {
            await c.query('ROLLBACK');
            return reply.code(400).send({ error: 'CONDUCTOR_NO_VALIDO' });
        }

        const route = await c.query(`
            SELECT 1
            FROM asistencias.estado_conductores
            WHERE conductor_id=$1
              AND ruta_activa=true
              AND ruta_fecha=(now() AT TIME ZONE 'America/Bogota')::date
    AND COALESCE(estado,'DISPONIBLE') <> 'VEHICULO_VARADO'
        `, [cid]);

        if (!route.rows[0]) {
            await c.query('ROLLBACK');
            return reply.code(409).send({ error: 'RUTA_CONDUCTOR_NO_ACTIVA' });
        }

        // La actividad operativa puede estar registrada en actividades_conductores
        // o directamente en estado_conductores. Consultar ambas fuentes evita que
        // cualquier estado elegido desde el panel se salte la advertencia.
        const actividad = await c.query(`
            SELECT tipo
            FROM (
                SELECT ac.tipo, 1 AS prioridad
                FROM asistencias.actividades_conductores ac
                WHERE ac.conductor_id=$1
                  AND ac.fin_at IS NULL
                  AND UPPER(TRIM(COALESCE(ac.tipo, ''))) NOT IN ('DISPONIBLE', 'ALMUERZO')
                UNION ALL
                SELECT ec.estado AS tipo, 2 AS prioridad
                FROM asistencias.estado_conductores ec
                WHERE ec.conductor_id=$1
                  AND UPPER(TRIM(COALESCE(ec.estado, ''))) NOT IN ('', 'DISPONIBLE', 'ALMUERZO')
            ) actividades_activas
            ORDER BY prioridad
            LIMIT 1
        `, [cid]);

        if (actividad.rows[0] &&
            !['DISPONIBLE', 'ALMUERZO'].includes(actividad.rows[0].tipo)) {
            const tipoActividadOriginal = String(actividad.rows[0].tipo || '')
                .trim()
                .toUpperCase()
                .normalize('NFD')
                .replace(/[\\u0300-\\u036f]/g, '')
                .replace(/[\\s-]+/g, '_');
            // Normalizar variantes históricas para que la regla sea igual para todos los conductores.
            const tipoActividad = ['OTRA_ACTIVIDAD', 'OTRA'].includes(tipoActividadOriginal)
                ? 'OTRA'
                : ['MANTENIMIENTO', 'MANTENIMIENTO_VEHICULO', 'MANTENIMIENTO_DE_VEHICULO'].includes(tipoActividadOriginal)
                    ? 'MANTENIMIENTO_VEHICULO'
                    : tipoActividadOriginal;
            // OTRA puede autorizarse excepcionalmente desde el panel, con confirmación explícita del gestor.
            const autorizaOtraActividad =
                ['OTRA', 'MANTENIMIENTO_VEHICULO'].includes(tipoActividad) &&
                req.body?.confirmOtherActivity === true &&
                req.user.authSource === 'USUARIOS_PANEL' &&
                roles(req, ['GESTOR', 'ADMIN']);
            if (!autorizaOtraActividad) {
                await c.query('ROLLBACK');
                return reply.code(409).send({
                    error: 'CONDUCTOR_EN_ACTIVIDAD',
                    actividad: tipoActividad,
                    requiereConfirmacion: ['OTRA', 'MANTENIMIENTO_VEHICULO'].includes(tipoActividad)
                });
            }
        }

        // Verificar si la escalera ya estÃƒÂ¡ asignada a otro conductor.
        const currentConductorId = assistance.conductor_id == null
            ? null
            : Number(assistance.conductor_id);

        const hasAssignedResource =
            assistance.recurso_id != null &&
            currentConductorId != null &&
            currentConductorId !== cid;

        if (hasAssignedResource) {
            const currentDriver = await c.query(`
                SELECT nombre_completo
                FROM asistencias.usuarios
                WHERE id=$1
                LIMIT 1
            `, [currentConductorId]);

            const currentDriverName =
                currentDriver.rows[0]?.nombre_completo || 'Conductor actual';

            if (b.confirmReassignment !== true) {
                await c.query('ROLLBACK');

                return reply.code(409).send({
                    error: 'REASIGNACION_REQUERIDA',
                    conductorActual: currentDriverName,
                    conductorActualId: currentConductorId
                });
            }

            // Evitar confirmar una reasignaciÃƒÂ³n si cambiÃƒÂ³ el conductor
            // mientras el gestor tenÃƒÂ­a abierto el aviso.
            if (Number(b.expectedCurrentConductorId) !== currentConductorId) {
                await c.query('ROLLBACK');

                return reply.code(409).send({
                    error: 'REASIGNACION_CAMBIO',
                    message: 'La asignaciÃƒÂ³n cambiÃƒÂ³. Actualiza la informaciÃƒÂ³n e intenta nuevamente.'
                });
            }
        }

        // Mantener las solicitudes vinculadas al nuevo conductor sin ocupar unidades al reasignar.
        if (currentConductorId !== cid) {
            const actorPanelId = req.user.authSource === 'USUARIOS_PANEL'
                ? req.user.id
                : null;
            const actorAppId = req.user.authSource === 'USUARIOS'
                ? req.user.id
                : null;

            await liberarPrestamosKitAsistencia(
                c,
                id,
                'REASIGNACION_CONDUCTOR',
                actorPanelId,
                actorAppId,
                false
            );

            await c.query(`
                UPDATE asistencias.conductor_kit_recursos_adicionales
                SET conductor_id = $2,
                    cantidad_reservada = 0,
                    actualizado_at = now()
                WHERE asistencia_id = $1
                  AND estado = 'REGISTRADO'
            `, [id, cid]);
        }
// Cerrar el registro anterior conservando su historial.
        await c.query(`
            UPDATE asistencias.asistencia_asignaciones
            SET activo=false,
                finalizado_at=COALESCE(finalizado_at,now()),
                updated_at=now()
            WHERE asistencia_id=$1 AND activo=true
        `, [id]);

        // Crear el registro de la nueva asignaciÃƒÂ³n.
        const r = await c.query(`
            INSERT INTO asistencias.asistencia_asignaciones
                (asistencia_id,conductor_id,asignado_por,observacion)
            VALUES($1,$2,$3,$4)
            RETURNING *
        `, [id, cid, req.user.id, b.observation || null]);

        // Conservar el estado operativo actual.
        // NUEVA pasa a ASIGNADA; EN_CAMINO también al cambiar de conductor.
        await c.query(`
            UPDATE asistencias.asistencias
            SET conductor_id=$2,
                estado=CASE WHEN estado='NUEVA' THEN 'ASIGNADA' WHEN estado='EN_CAMINO' AND $3::boolean THEN 'ASIGNADA' ELSE estado END,
                asignada_at=COALESCE(asignada_at,now()),
                updated_at=now()
            WHERE id=$1
        `, [id, cid, currentConductorId !== cid]);

        // Registrar la asignaciÃƒÂ³n o reasignaciÃƒÂ³n de la escalera
        // dentro de la misma transacciÃƒÂ³n.
        if (assistance.recurso_id != null && currentConductorId !== cid) {
            const recursoInfo = await c.query(`
                SELECT nombre
                FROM asistencias.recursos
                WHERE id=$1
            `, [assistance.recurso_id]);

            const conductorNuevo = await c.query(`
                SELECT nombre_completo
                FROM asistencias.usuarios
                WHERE id=$1
            `, [cid]);

            let conductorAnteriorNombre = null;

            if (currentConductorId != null) {
                const conductorAnterior = await c.query(`
                    SELECT nombre_completo
                    FROM asistencias.usuarios
                    WHERE id=$1
                `, [currentConductorId]);

                conductorAnteriorNombre =
                    conductorAnterior.rows[0]?.nombre_completo || null;
            }

            const esReasignacion = currentConductorId != null;

            const detalleAuditoria = {
                recurso_id: assistance.recurso_id,
                recurso_nombre: recursoInfo.rows[0]?.nombre || 'Escalera',
                conductor_anterior_id: currentConductorId,
                conductor_anterior_nombre: conductorAnteriorNombre,
                conductor_nuevo_id: cid,
                conductor_nuevo_nombre:
                    conductorNuevo.rows[0]?.nombre_completo || 'No identificado'
            };

            await c.query(`
                INSERT INTO asistencias.historial_asistencias
                    (asistencia_id,usuario_id,accion,estado_anterior,estado_nuevo,detalle)
                VALUES($1,$2,$3,NULL,NULL,$4::jsonb)
            `, [
                id,
                req.user.id,
                esReasignacion ? 'ESCALERA_REASIGNADA' : 'ESCALERA_ASIGNADA',
                JSON.stringify(detalleAuditoria)
            ]);
        }

        await c.query('COMMIT');

        return { assignment: r.rows[0] };
    }
    catch (e) {
        await c.query('ROLLBACK');
        throw e;
    }
    finally {
        c.release();
    }
});
/* KIT_RECURSOS_ADICIONALES_SEPARADOS_SIN_UNIDAD_FISICA_V2 */
async function reservarKitAdicionalAlEntrarEnCamino(client, asistenciaId, conductorId, actorPanelId, actorAppId) {
    if (conductorId == null) return { ok: true };

    const asistenciaResult = await client.query(`
        SELECT tecnico_id, recurso_otro
        FROM asistencias.asistencias
        WHERE id = $1
        LIMIT 1
    `, [asistenciaId]);

    if (asistenciaResult.rows.length === 0) return { ok: true };

    const asistencia = asistenciaResult.rows[0];
    const nombre = String(asistencia.recurso_otro || '').trim();

    // Conservar la asociación de solicitudes adicionales existentes.
    await client.query(`
        UPDATE asistencias.conductor_kit_recursos_adicionales
        SET conductor_id = COALESCE(conductor_id, $2),
            actualizado_at = now()
        WHERE asistencia_id = $1
          AND estado = 'REGISTRADO'
    `, [asistenciaId, conductorId]);

    await client.query(`
        UPDATE asistencias.conductor_kit_recursos_adicionales_asignaciones
        SET conductor_id = COALESCE(conductor_id, $2),
            actualizado_at = now()
        WHERE asistencia_id = $1
          AND estado = 'ACTIVO'
    `, [asistenciaId, conductorId]);

    // El recurso escrito en OTRAS se gestiona sin unidad física.
    if (!nombre) return { ok: true };

    let recurso = (await client.query(`
        SELECT id, nombre_recurso
        FROM asistencias.conductor_kit_recursos_adicionales
        WHERE asistencia_id = $1
          AND conductor_id = $2
          AND upper(btrim(nombre_recurso)) = upper(btrim($3))
          AND estado IN ('REGISTRADO', 'ACTIVO')
        ORDER BY id DESC
        LIMIT 1
        FOR UPDATE
    `, [asistenciaId, conductorId, nombre])).rows[0];

    if (!recurso) {
        recurso = (await client.query(`
            INSERT INTO asistencias.conductor_kit_recursos_adicionales (
                asistencia_id,
                conductor_id,
                tecnico_id,
                nombre_recurso,
                cantidad_solicitada,
                cantidad_reservada,
                estado
            )
            VALUES ($1, $2, $3, $4, 1, 1, 'REGISTRADO')
            RETURNING id, nombre_recurso
        `, [
            asistenciaId,
            conductorId,
            asistencia.tecnico_id,
            nombre
        ])).rows[0];
    }

    const asignacion = await client.query(`
        SELECT id
        FROM asistencias.conductor_kit_recursos_adicionales_asignaciones
        WHERE asistencia_id = $1
          AND recurso_adicional_id = $2
          AND conductor_id = $3
          AND upper(btrim(nombre_recurso)) = upper(btrim($4))
          AND estado = 'ACTIVO'
        LIMIT 1
        FOR UPDATE
    `, [asistenciaId, recurso.id, conductorId, nombre]);

    if (asignacion.rows.length === 0) {
        await client.query(`
            INSERT INTO asistencias.conductor_kit_recursos_adicionales_asignaciones (
                recurso_adicional_id,
                asistencia_id,
                conductor_id,
                tecnico_id,
                nombre_recurso,
                cantidad,
                estado
            )
            VALUES ($1, $2, $3, $4, $5, 1, 'ACTIVO')
        `, [
            recurso.id,
            asistenciaId,
            conductorId,
            asistencia.tecnico_id,
            recurso.nombre_recurso
        ]);
    }

    return { ok: true, recurso_adicional_id: recurso.id };
}
/* KIT_RECURSO_PRINCIPAL_EN_CAMINO_V6 */
async function reservarKitRecursoPrincipalAlEntrarEnCamino(client, asistenciaId, conductorId, actorPanelId, actorAppId) {
    if (conductorId == null) return { ok: true, reservadas: 0 };

    const principal = await client.query(`
        SELECT a.id, a.tecnico_id, a.recurso_otro, r.nombre AS recurso_nombre
        FROM asistencias.asistencias a
        LEFT JOIN asistencias.recursos r ON r.id = a.recurso_id
        WHERE a.id = $1
        LIMIT 1
    `, [asistenciaId]);

    if (principal.rows.length === 0) return { ok: true, reservadas: 0 };

    const row = principal.rows[0];

    // OTRAS se registra mediante una asignación independiente.
    // Nunca debe ocupar una unidad física del inventario.
    if (String(row.recurso_otro || '').trim()) {
        return { ok: true, reservadas: 0, recursoAdicional: true };
    }

    const nombre = String(row.recurso_nombre || '').trim();
    if (!nombre) return { ok: true, reservadas: 0 };

    const normalizar = value => String(value || '')
        .normalize('NFD')
        .replace(/[\u0300-\u036f]/g, '')
        .trim()
        .toLowerCase();

    const nombreNormalizado = normalizar(nombre);
    const esAmbas = nombreNormalizado === 'ambas' ||
        nombreNormalizado === 'ambas escaleras';

    const recursos = esAmbas
        ? [
            { clave: 'escalera de extension' },
            { clave: 'escalera de tijera' }
        ]
        : [{ clave: nombreNormalizado }];

    let totalReservadas = 0;

    for (const recurso of recursos) {
        const existentes = await client.query(`
            SELECT COUNT(*)::int AS total
            FROM asistencias.conductor_kit_prestamos p
            INNER JOIN asistencias.conductor_kit_unidades u ON u.id = p.unidad_id
            INNER JOIN asistencias.conductor_kit_items i ON i.id = u.item_id
            WHERE p.asistencia_id = $1
              AND p.estado = 'ACTIVO'
              AND p.recurso_adicional_id IS NULL
              AND p.solicitud_id IS NULL
              AND lower(translate(
                    btrim(i.nombre), 'áéíóúÁÉÍÓÚ', 'aeiouAEIOU'
                  )) = $2
        `, [asistenciaId, recurso.clave]);

        const yaReservadas = Number(existentes.rows[0]?.total || 0);
        const faltantes = Math.max(0, 1 - yaReservadas);
        if (faltantes === 0) continue;

        const unidades = await client.query(`
            SELECT u.id, i.nombre
            FROM asistencias.conductor_kit_unidades u
            INNER JOIN asistencias.conductor_kit_items i ON i.id = u.item_id
            WHERE i.conductor_id = $1
              AND lower(translate(
                    btrim(i.nombre), 'áéíóúÁÉÍÓÚ', 'aeiouAEIOU'
                  )) = $2
              AND u.estado = 'DISPONIBLE'
              AND NOT EXISTS (
                  SELECT 1
                  FROM asistencias.conductor_kit_prestamos p
                  WHERE p.unidad_id = u.id
                    AND p.estado = 'ACTIVO'
              )
            ORDER BY u.numero_unidad, u.id
            LIMIT $3
            FOR UPDATE OF u SKIP LOCKED
        `, [conductorId, recurso.clave, faltantes]);

        for (const unidad of unidades.rows) {
            const prestamo = await client.query(`
                INSERT INTO asistencias.conductor_kit_prestamos (
                    unidad_id, asistencia_id, tecnico_id, estado
                )
                VALUES ($1, $2, $3, 'ACTIVO')
                RETURNING id
            `, [unidad.id, asistenciaId, row.tecnico_id]);

            await client.query(`
                UPDATE asistencias.conductor_kit_unidades
                SET estado = 'OCUPADA', actualizado_at = now()
                WHERE id = $1
            `, [unidad.id]);

            await client.query(`
                INSERT INTO asistencias.conductor_kit_historial (
                    conductor_id, unidad_id, prestamo_id, asistencia_id,
                    actor_usuario_panel_id, actor_usuario_app_id, accion, detalle
                )
                VALUES ($1, $2, $3, $4, $5, $6,
                        'RECURSO_PRINCIPAL_RESERVADO_EN_CAMINO', $7::jsonb)
            `, [
                conductorId,
                unidad.id,
                prestamo.rows[0].id,
                asistenciaId,
                actorPanelId,
                actorAppId,
                JSON.stringify({
                    nombre_recurso: unidad.nombre,
                    origen: 'RECURSO_PRINCIPAL',
                    estado: 'EN_CAMINO'
                })
            ]);

            totalReservadas++;
        }
    }

    return { ok: true, reservadas: totalReservadas };
}
/* KIT_ADICIONAL_OCUPA_UNIDAD_EXISTENTE_RECHAZA_SIN_STOCK_V1 */
app.post('/api/assistances/:id/kit/resources', { preHandler: [auth, blockGlobalPanelAdmin] }, async (req, reply) => {
    if (req.user.rol !== 'TECNICO')
        return reply.code(403).send({ error: 'PERMISO_DENEGADO' });

    const id = req.params.id;
    const body = req.body || {};
    const resourceName = normalizarNombreKit(body.resourceName);
    const quantity = Number(body.quantity ?? 1);

    if (!resourceName || resourceName.length > 160)
        return reply.code(400).send({ error: 'NOMBRE_RECURSO_INVALIDO' });

    if (!Number.isSafeInteger(quantity) || quantity < 1 || quantity > 50)
        return reply.code(400).send({ error: 'CANTIDAD_INVALIDA' });

    const client = await pool.connect();

    try {
        await client.query('BEGIN');

        const assistanceResult = await client.query(`
            SELECT id, tecnico_id, conductor_id, estado
            FROM asistencias.asistencias
            WHERE id = $1
            FOR UPDATE
        `, [id]);

        const assistance = assistanceResult.rows[0];

        if (!assistance) {
            await client.query('ROLLBACK');
            return reply.code(404).send({ error: 'ASISTENCIA_NO_ENCONTRADA' });
        }

        if (!sameId(assistance.tecnico_id, req.user.id)) {
            await client.query('ROLLBACK');
            return reply.code(403).send({ error: 'NO_AUTORIZADO' });
        }

        const activeStatuses = ['ASIGNADA', 'ACCEPTED', 'EN_CAMINO', 'EN_ASISTENCIA'];
        if (!activeStatuses.includes(String(assistance.estado || '').toUpperCase())) {
            await client.query('ROLLBACK');
            return reply.code(409).send({
                error: 'ASISTENCIA_NO_ACTIVA',
                estadoActual: assistance.estado
            });
        }

        if (assistance.conductor_id == null) {
            await client.query('ROLLBACK');
            return reply.code(409).send({
                error: 'ASISTENCIA_SIN_CONDUCTOR',
                message: 'La asistencia todavÃ­a no tiene un conductor asignado.'
            });
        }

        // Bloquea únicamente unidades físicas existentes y disponibles del KIT
        // del conductor asignado. SKIP LOCKED evita que dos solicitudes ocupen
        // simultÃ¡neamente la misma unidad.
        // Nombre dinámico solicitado: se asocia a una unidad física disponible
        // del KIT del conductor, priorizando coincidencias de nombre cuando existan.
        const unitsResult = await client.query(`
            SELECT u.id, u.item_id, u.numero_unidad, i.nombre
            FROM asistencias.conductor_kit_unidades u
            INNER JOIN asistencias.conductor_kit_items i ON i.id = u.item_id
            WHERE i.conductor_id = $1
              AND u.estado = 'DISPONIBLE'
              AND NOT EXISTS (
                  SELECT 1 FROM asistencias.conductor_kit_prestamos p
                  WHERE p.unidad_id = u.id AND p.estado = 'ACTIVO'
              )
            ORDER BY CASE WHEN lower(btrim(i.nombre)) = lower(btrim($2)) THEN 0 ELSE 1 END,
                     u.numero_unidad, u.id
            LIMIT $3
            FOR UPDATE OF u SKIP LOCKED
        `, [assistance.conductor_id, resourceName, quantity]);

        if (unitsResult.rows.length < quantity) {
            // Registrar la petición aunque no exista stock suficiente; no reservar parcialmente.
            const pendingResult = await client.query(`
                INSERT INTO asistencias.conductor_kit_recursos_adicionales
                    (asistencia_id, conductor_id, tecnico_id,
                     nombre_recurso, cantidad_solicitada, cantidad_reservada, estado)
                VALUES ($1, $2, $3, $4, $5, 0, 'REGISTRADO')
                RETURNING id, nombre_recurso, cantidad_solicitada
            `, [id, assistance.conductor_id, req.user.id, resourceName, quantity]);

            const pending = pendingResult.rows[0];
            await client.query(`
                INSERT INTO asistencias.conductor_kit_recursos_adicionales_asignaciones
                    (recurso_adicional_id, asistencia_id, conductor_id, tecnico_id,
                     nombre_recurso, cantidad, estado)
                VALUES ($1, $2, $3, $4, $5, $6, 'PENDIENTE')
            `, [pending.id, id, assistance.conductor_id, req.user.id,
                pending.nombre_recurso, quantity]);

            await client.query('COMMIT');
            publishRealtime('kit', null);
            return reply.code(201).send({
                resourceRequest: {
                    id: pending.id,
                    resourceName: pending.nombre_recurso,
                    status: 'PENDIENTE_DE_ASIGNACION',
                    quantityRequested: quantity,
                    quantityReserved: 0,
                    quantityAvailable: unitsResult.rows.length,
                    units: []
                }
            });
        }

        // Este registro representa la solicitud/asociaciÃ³n a la asistencia;
        // NO crea una unidad ni modifica la cantidad del inventario.
        const requestResult = await client.query(`
            INSERT INTO asistencias.conductor_kit_recursos_adicionales
                (asistencia_id, conductor_id, tecnico_id,
                 nombre_recurso, cantidad_solicitada, cantidad_reservada, estado)
            VALUES ($1, $2, $3, $4, $5, $5, 'REGISTRADO')
            RETURNING id, nombre_recurso, cantidad_solicitada
        `, [
            id,
            assistance.conductor_id,
            req.user.id,
            resourceName,
            quantity
        ]);

        const resourceRequest = requestResult.rows[0];

        // El panel consulta esta tabla para mostrar recursos adicionales activos.
        // Se registra una asignación por solicitud con la cantidad total reservada.
        await client.query(`
            INSERT INTO asistencias.conductor_kit_recursos_adicionales_asignaciones
                (recurso_adicional_id, asistencia_id, conductor_id, tecnico_id,
                 nombre_recurso, cantidad, estado)
            VALUES ($1, $2, $3, $4, $5, $6, 'ACTIVO')
        `, [
            resourceRequest.id,
            id,
            assistance.conductor_id,
            req.user.id,
            resourceRequest.nombre_recurso,
            unitsResult.rows.length
        ]);

        // El prÃ©stamo se vincula a la unidad_id que ya existÃ­a en el inventario.
        for (const unit of unitsResult.rows) {
            const loanResult = await client.query(`
                INSERT INTO asistencias.conductor_kit_prestamos (
                    unidad_id,
                    asistencia_id,
                    tecnico_id,
                    recurso_adicional_id,
                    estado
                )
                VALUES ($1, $2, $3, $4, 'ACTIVO')
                RETURNING id
            `, [unit.id, id, req.user.id, resourceRequest.id]);

            await client.query(`
                UPDATE asistencias.conductor_kit_unidades
                SET estado = 'OCUPADA',
                    actualizado_at = now()
                WHERE id = $1
            `, [unit.id]);

            await client.query(`
                INSERT INTO asistencias.conductor_kit_historial (
                    conductor_id,
                    unidad_id,
                    prestamo_id,
                    asistencia_id,
                    actor_usuario_app_id,
                    accion,
                    detalle
                )
                VALUES ($1, $2, $3, $4, $5,
                        'RECURSO_ADICIONAL_OCUPADO', $6::jsonb)
            `, [
                assistance.conductor_id,
                unit.id,
                loanResult.rows[0].id,
                id,
                req.user.id,
                JSON.stringify({
                    recurso_adicional_id: resourceRequest.id,
                    nombre_recurso: resourceRequest.nombre_recurso,
                    numero_unidad: unit.numero_unidad,
                    origen: 'SOLICITUD_TECNICO'
                })
            ]);
        }

        await client.query('COMMIT');

        return reply.code(201).send({
            resourceRequest: {
                id: resourceRequest.id,
                resourceName: resourceRequest.nombre_recurso,
                status: 'OCUPADO',
                quantityRequested: quantity,
                quantityReserved: unitsResult.rows.length,
                units: unitsResult.rows.map(unit => ({
                    unitId: unit.id,
                    unitNumber: unit.numero_unidad
                }))
            }
        });
    }
    catch (error) {
        await client.query('ROLLBACK');
        req.log.error(error);
        throw error;
    }
    finally {
        client.release();
    }
});
/* KIT_CANCELAR_SOLICITUD_ADICIONAL_SIN_CANCELAR_ASISTENCIA_V1 */
app.post('/api/assistances/:id/kit/resources/cancel', { preHandler: [auth, blockGlobalPanelAdmin] }, async (req, reply) => {
    if (req.user.rol !== 'TECNICO') return reply.code(403).send({ error: 'PERMISO_DENEGADO' });
    const id = req.params.id;
    const client = await pool.connect();
    try {
        await client.query('BEGIN');
        const assistance = (await client.query(`SELECT id, tecnico_id, estado FROM asistencias.asistencias WHERE id=$1 FOR UPDATE`, [id])).rows[0];
        if (!assistance) { await client.query('ROLLBACK'); return reply.code(404).send({ error: 'ASISTENCIA_NO_ENCONTRADA' }); }
        if (!sameId(assistance.tecnico_id, req.user.id)) { await client.query('ROLLBACK'); return reply.code(403).send({ error: 'NO_AUTORIZADO' }); }
        if (!['NUEVA', 'ASIGNADA', 'ACCEPTED', 'EN_CAMINO', 'EN_ASISTENCIA'].includes(String(assistance.estado || '').toUpperCase())) {
            await client.query('ROLLBACK'); return reply.code(409).send({ error: 'ASISTENCIA_NO_ACTIVA' });
        }
        const request = (await client.query(`
            SELECT r.id, r.nombre_recurso
            FROM asistencias.conductor_kit_recursos_adicionales r
            INNER JOIN asistencias.conductor_kit_recursos_adicionales_asignaciones a ON a.recurso_adicional_id=r.id
            WHERE r.asistencia_id=$1
              AND r.tecnico_id=$2
              AND upper(r.nombre_recurso) LIKE '%ESCALERA%'
              AND COALESCE(upper(r.estado),'') NOT IN ('CANCELADO','CANCELADA','DEVUELTO','DEVUELTA')
              AND COALESCE(upper(a.estado),'') NOT IN ('CANCELADO','CANCELADA','DEVUELTO','DEVUELTA')
            ORDER BY r.id DESC LIMIT 1 FOR UPDATE OF r
        `, [id, req.user.id])).rows[0];
        if (!request) {
            // La escalera puede ser el recurso PRINCIPAL de la asistencia y no existir
            // como recurso adicional del KIT. En ese caso se cancela esa asistencia,
            // que representa únicamente la solicitud de escalera.
            const primary = (await client.query(`
                SELECT a.id, a.estado, r.nombre AS recurso_nombre
                FROM asistencias.asistencias a
                LEFT JOIN asistencias.recursos r ON r.id=a.recurso_id
                WHERE a.id=$1 AND a.tecnico_id=$2
                FOR UPDATE OF a
            `, [id, req.user.id])).rows[0];

            if (!primary || !String(primary.recurso_nombre || '').toUpperCase().includes('ESCALERA')) {
                await client.query('ROLLBACK');
                return reply.code(404).send({ error: 'SOLICITUD_ESCALERA_ACTIVA_NO_ENCONTRADA' });
            }
            if (!['NUEVA','ASIGNADA','ACCEPTED','EN_CAMINO','EN_ASISTENCIA'].includes(String(primary.estado || '').toUpperCase())) {
                await client.query('ROLLBACK');
                return reply.code(409).send({ error: 'ASISTENCIA_NO_CANCELABLE', estadoActual: primary.estado });
            }

            const cancelled = await client.query(`
                UPDATE asistencias.asistencias
                SET estado='CANCELADA',
                    cancelada_at=COALESCE(cancelada_at,now()),
                    cancelada_por=$2,
                    motivo_cancelacion='Solicitud de escalera cancelada por el técnico',
                    updated_at=now()
                WHERE id=$1
                RETURNING id, estado
            `, [id, req.user.id]);

            await client.query(`
                UPDATE asistencias.asistencia_asignaciones
                SET activo=false, finalizado_at=COALESCE(finalizado_at,now()), updated_at=now()
                WHERE asistencia_id=$1 AND activo=true
            `, [id]);

            await client.query(`
                INSERT INTO asistencias.historial_asistencias
                    (asistencia_id,usuario_id,accion,estado_anterior,estado_nuevo,detalle)
                VALUES ($1,$2,'CANCELACION_ESCALERA_PRINCIPAL',$3,'CANCELADA',$4::jsonb)
            `, [id, req.user.id, primary.estado, JSON.stringify({source:'kit_resource_cancel_fallback'})]);

            await liberarPrestamosKitAsistencia(
                client, id, 'CANCELADA',
                req.user.authSource === 'USUARIOS_PANEL' ? req.user.id : null,
                req.user.authSource === 'USUARIOS' ? req.user.id : null,
                true
            );

            await client.query('COMMIT');
            publishRealtime('kit', null);
            return reply.send({ ok:true, cancelledAssistance:true, status:'CANCELADA' });
        }
        const loans = await client.query(`
            UPDATE asistencias.conductor_kit_prestamos
            SET estado='LIBERADO', liberado_at=COALESCE(liberado_at,now()), actualizado_at=now()
            WHERE asistencia_id=$1 AND recurso_adicional_id=$2 AND estado='ACTIVO'
            RETURNING unidad_id
        `, [id, request.id]);
        for (const loan of loans.rows) {
            await client.query(`
                UPDATE asistencias.conductor_kit_unidades u SET estado='DISPONIBLE', actualizado_at=now()
                WHERE u.id=$1 AND NOT EXISTS (SELECT 1 FROM asistencias.conductor_kit_prestamos p WHERE p.unidad_id=u.id AND p.estado='ACTIVO')
            `, [loan.unidad_id]);
        }
        await client.query(`
            UPDATE asistencias.conductor_kit_recursos_adicionales_asignaciones
            SET estado='DEVUELTO', devuelto_at=COALESCE(devuelto_at,now()),
                motivo_devolucion='CANCELADA_POR_TECNICO', actualizado_at=now()
            WHERE recurso_adicional_id=$1 AND asistencia_id=$2
              AND COALESCE(upper(estado),'') NOT IN ('CANCELADO','CANCELADA','DEVUELTO','DEVUELTA')
        `, [request.id,id]);
        await client.query(`
            UPDATE asistencias.conductor_kit_recursos_adicionales
            SET estado='CERRADO', cantidad_reservada=0, cerrado_at=COALESCE(cerrado_at,now()), actualizado_at=now()
            WHERE id=$1
        `, [request.id]);
        await client.query('COMMIT');
        publishRealtime('kit', null);
        return reply.send({ ok:true, cancelledResource:request.nombre_recurso, releasedUnits:loans.rows.length });
    } catch(error) { await client.query('ROLLBACK'); req.log.error(error); throw error; }
    finally { client.release(); }
});
/* BLOQUEO_EN_CAMINO_DISPONIBILIDAD_CUALQUIER_RECURSO_V2 */
async function validarKitPendienteAntesDeEnCamino(client, asistenciaId, conductorId) {
    if (conductorId == null) return { ok: true };

    const principal = await client.query(`
        SELECT a.recurso_otro, r.nombre AS recurso_nombre
        FROM asistencias.asistencias a
        LEFT JOIN asistencias.recursos r ON r.id = a.recurso_id
        WHERE a.id = $1
        LIMIT 1
    `, [asistenciaId]);

    if (principal.rows.length === 0) return { ok: true };
    const row = principal.rows[0];

    const normalizar = value => String(value || '')
        .normalize('NFD')
        .replace(/[\u0300-\u036f]/g, '')
        .trim()
        .toLowerCase();

    // La solicitud puede usar un recurso del catálogo o un nombre personalizado.
    const nombreSolicitado = String(row.recurso_otro || row.recurso_nombre || '').trim();
    if (!nombreSolicitado) return { ok: true };

    const nombre = normalizar(nombreSolicitado);
    const recursos = nombre === 'ambas' || nombre === 'ambas escaleras'
        ? ['escalera de extension', 'escalera de tijera']
        : [nombre];

    const recursosSinDisponibilidad = [];
    const asistenciasPendientes = [];

    for (const recurso of recursos) {
        const yaReservadas = await client.query(`
            SELECT COUNT(*)::int AS total
            FROM asistencias.conductor_kit_prestamos p
            JOIN asistencias.conductor_kit_unidades u ON u.id = p.unidad_id
            JOIN asistencias.conductor_kit_items i ON i.id = u.item_id
            WHERE p.asistencia_id = $1
              AND p.estado = 'ACTIVO'
              AND lower(translate(btrim(i.nombre), 'áéíóúÁÉÍÓÚ', 'aeiouAEIOU')) = $2
        `, [asistenciaId, recurso]);

        // Si esta asistencia ya tiene el recurso reservado, cuenta como disponible para ella.
        if (Number(yaReservadas.rows[0]?.total || 0) > 0) return { ok: true };

        const disponibles = await client.query(`
            SELECT COUNT(*)::int AS total
            FROM asistencias.conductor_kit_unidades u
            JOIN asistencias.conductor_kit_items i ON i.id = u.item_id
            WHERE i.conductor_id = $1
              AND lower(translate(btrim(i.nombre), 'áéíóúÁÉÍÓÚ', 'aeiouAEIOU')) = $2
              AND u.estado = 'DISPONIBLE'
              AND NOT EXISTS (
                  SELECT 1 FROM asistencias.conductor_kit_prestamos p
                  WHERE p.unidad_id = u.id AND p.estado = 'ACTIVO'
              )
        `, [conductorId, recurso]);

        if (Number(disponibles.rows[0]?.total || 0) > 0) {
            // Regla OR: basta con que uno de los recursos solicitados tenga unidades libres.
            return { ok: true };
        }

        recursosSinDisponibilidad.push(recurso);

        const pendientes = await client.query(`
            SELECT DISTINCT a.id, a.estado, a.solicitada_at
            FROM asistencias.conductor_kit_prestamos p
            JOIN asistencias.conductor_kit_unidades u ON u.id = p.unidad_id
            JOIN asistencias.conductor_kit_items i ON i.id = u.item_id
            JOIN asistencias.asistencias a ON a.id = p.asistencia_id
            WHERE i.conductor_id = $1
              AND lower(translate(btrim(i.nombre), 'áéíóúÁÉÍÓÚ', 'aeiouAEIOU')) = $2
              AND p.estado = 'ACTIVO'
              AND a.id <> $3
              AND a.estado NOT IN ('COMPLETADA', 'CANCELADA')
            ORDER BY a.solicitada_at, a.id
        `, [conductorId, recurso, asistenciaId]);

        asistenciasPendientes.push(...pendientes.rows);
    }

    return {
        ok: false,
        recurso: recursosSinDisponibilidad.join(' / ') || nombreSolicitado,
        asistenciasPendientes: [...new Map(asistenciasPendientes.map(item => [String(item.id), {
            id: item.id,
            estado: item.estado
        }])).values()]
    };
}
app.post('/api/assistances/:id/status', { preHandler: [auth, blockGlobalPanelAdmin] }, async (req, reply) => {
    const id = req.params.id, n = String(req.body?.status || '');
    const allowed = ['ASIGNADA', 'ACCEPTED', 'EN_CAMINO', 'EN_ASISTENCIA', 'COMPLETADA', 'CANCELADA'];
    if (!allowed.includes(n))
        return reply.code(400).send({ error: 'ESTADO_INVALIDO' });
    const c = await pool.connect();
    try {
        await c.query('BEGIN');
        const a = (await c.query('SELECT * FROM asistencias.asistencias WHERE id=$1 FOR UPDATE', [id])).rows[0];
        if (!a) {
            await c.query('ROLLBACK');
            return reply.code(404).send({ error: 'ASISTENCIA_NO_ENCONTRADA' });
        }
        const ok = (req.user.rol === 'ADMIN' && sameId(a.sede_id, req.user.sedeId)) ||
            (req.user.rol === 'CONDUCTOR' && sameId(a.conductor_id, req.user.id)) ||
            (req.user.rol === 'TECNICO' && sameId(a.tecnico_id, req.user.id)) ||
            (req.user.rol === 'GESTOR' && sameId(a.sede_id, req.user.sedeId));
        if (!ok) {
            await c.query('ROLLBACK');
            return reply.code(403).send({ error: 'NO_AUTORIZADO' });
        }
        const puedeReabrirCompletada = a.estado === 'COMPLETADA' && ['GESTOR', 'ADMIN'].includes(String(req.user.rol || '').toUpperCase());
        if (!puedeReabrirCompletada && !STATUS_FLOW[a.estado]?.includes(n)) {
            await c.query('ROLLBACK');
            return reply.code(409).send({ error: 'TRANSICION_ESTADO_NO_PERMITIDA', estadoActual: a.estado, estadoSolicitado: n });
        }
        if (req.user.rol === 'TECNICO' && !['CANCELADA', 'COMPLETADA'].includes(n)) {
            await c.query('ROLLBACK');
            return reply.code(403).send({ error: 'TECNICO_SOLO_PUEDE_CANCELAR_O_COMPLETAR' });
        }
        if (req.user.rol === 'CONDUCTOR' && !['ACCEPTED', 'EN_CAMINO', 'EN_ASISTENCIA', 'COMPLETADA', 'CANCELADA'].includes(n)) {
            await c.query('ROLLBACK');
            return reply.code(403).send({ error: 'ESTADO_NO_PERMITIDO_AL_CONDUCTOR' });
        }
        if (n === 'EN_CAMINO' && a.estado !== 'EN_CAMINO') {
            if (req.user.rol === 'CONDUCTOR') {
                const validacionKit = await validarKitPendienteAntesDeEnCamino(c, id, a.conductor_id);
                if (!validacionKit.ok) {
                    await c.query('ROLLBACK');
                    return reply.code(409).send({
                        error: 'KIT_PENDIENTE_POR_COMPLETAR',
                        message: `No puedes iniciar esta asistencia porque no tienes disponible ${validacionKit.recurso}. Primero completa las asistencias anteriores que mantienen ese recurso ocupado.`,
                        recurso: validacionKit.recurso,
                        asistenciasPendientes: validacionKit.asistenciasPendientes
                    });
                }
            }
            const actorPanelId = req.user.authSource === 'USUARIOS_PANEL' ? req.user.id : null;
            const actorAppId = req.user.authSource === 'USUARIOS' ? req.user.id : null;
            await reservarKitRecursoPrincipalAlEntrarEnCamino(
                c, id, a.conductor_id, actorPanelId, actorAppId
            );
            await reservarKitAdicionalAlEntrarEnCamino(
                c, id, a.conductor_id, actorPanelId, actorAppId
            );
        }
        const r = await c.query(`UPDATE asistencias.asistencias SET estado=$2::varchar,
      aceptada_at=CASE WHEN $2::varchar IN('ACCEPTED','ASIGNADA') AND aceptada_at IS NULL THEN now() ELSE aceptada_at END,
      en_camino_at=CASE WHEN $2::varchar='EN_CAMINO' AND en_camino_at IS NULL THEN now() ELSE en_camino_at END,
      en_asistencia_at=CASE WHEN $2::varchar='EN_ASISTENCIA' AND en_asistencia_at IS NULL THEN now() ELSE en_asistencia_at END,
      completada_at=CASE WHEN $2::varchar='COMPLETADA' AND completada_at IS NULL THEN now() ELSE completada_at END,
      cancelada_at=CASE WHEN $2::varchar='CANCELADA' AND cancelada_at IS NULL THEN now() ELSE cancelada_at END,
      updated_at=now() WHERE id=$1 RETURNING *`, [id, n]);
        if (n === 'COMPLETADA' || n === 'CANCELADA') {
            await c.query(`UPDATE asistencias.asistencia_asignaciones SET activo=false,finalizado_at=now(),updated_at=now()
        WHERE asistencia_id=$1 AND activo=true`, [id]);
        }
        await c.query(`INSERT INTO asistencias.historial_asistencias
      (asistencia_id,usuario_id,accion,estado_anterior,estado_nuevo,detalle)
      VALUES($1,$2,$3,$4,$5,$6::jsonb)`, [id, req.user.id, `CAMBIO_ESTADO_${n}`, a.estado, n, JSON.stringify({ source: 'api' })]);

        if (n === 'COMPLETADA' || n === 'CANCELADA') {
            await liberarPrestamosKitAsistencia(
                c,
                id,
                n,
                req.user.authSource === 'USUARIOS_PANEL' ? req.user.id : null,
                req.user.authSource === 'USUARIOS' ? req.user.id : null,
                true
            );
        }

        // GPS_MARCADOR_RETIRADO_AL_CANCELAR
        if (n === 'CANCELADA') {
            await c.query(`
            UPDATE asistencias.marcadores_escalera_no_localizada
            SET activo=false, updated_at=now()
            WHERE asistencia_id=$1 AND activo=true
        `, [id]);
        }

        await c.query('COMMIT');
        return { assistance: r.rows[0] };
    }
    catch (e) {
        await c.query('ROLLBACK');
        throw e;
    }
    finally {
        c.release();
    }
});
app.post('/api/assistances/:id/cancel', { preHandler: [auth, blockGlobalPanelAdmin] }, async (req, reply) => {
    const id = req.params.id;
    const c = await pool.connect();

    try {
        await c.query('BEGIN');

        const a = (await c.query(
            'SELECT id, tecnico_id, conductor_id, sede_id, estado FROM asistencias.asistencias WHERE id=$1 FOR UPDATE',
            [id]
        )).rows[0];

        if (!a) {
            await c.query('ROLLBACK');
            return reply.code(404).send({ error: 'ASISTENCIA_NO_ENCONTRADA' });
        }

        const allowed = (req.user.rol === 'ADMIN' && sameId(a.sede_id, req.user.sedeId)) ||
            (req.user.rol === 'TECNICO' && sameId(a.tecnico_id, req.user.id)) ||
            (req.user.rol === 'CONDUCTOR' && sameId(a.conductor_id, req.user.id)) ||
            (req.user.rol === 'GESTOR' && sameId(a.sede_id, req.user.sedeId));

        if (!allowed) {
            await c.query('ROLLBACK');
            return reply.code(403).send({ error: 'NO_AUTORIZADO' });
        }

        if (!['NUEVA', 'ASIGNADA', 'ACCEPTED', 'EN_CAMINO', 'EN_ASISTENCIA'].includes(a.estado)) {
            await c.query('ROLLBACK');
            return reply.code(409).send({
                error: 'ASISTENCIA_NO_CANCELABLE',
                estadoActual: a.estado
            });
        }

        const reason = req.body?.reason || null;

        const r = await c.query(`
            UPDATE asistencias.asistencias
            SET estado = 'CANCELADA',
                cancelada_at = COALESCE(cancelada_at, now()),
                cancelada_por = $2,
                motivo_cancelacion = $3,
                updated_at = now()
            WHERE id = $1
            RETURNING *
        `, [id, req.user.id, reason]);

        await c.query(`
            UPDATE asistencias.asistencia_asignaciones
            SET activo = false,
                finalizado_at = COALESCE(finalizado_at, now()),
                updated_at = now()
            WHERE asistencia_id = $1
              AND activo = true
        `, [id]);

        await c.query(`
            INSERT INTO asistencias.historial_asistencias (
                asistencia_id,
                usuario_id,
                accion,
                estado_anterior,
                estado_nuevo,
                detalle
            )
            VALUES ($1, $2, 'CANCELACION', $3, 'CANCELADA', $4::jsonb)
        `, [
            id,
            req.user.id,
            a.estado,
            JSON.stringify({ reason })
        ]);

        await liberarPrestamosKitAsistencia(
            c,
            id,
            'CANCELADA',
            req.user.authSource === 'USUARIOS_PANEL' ? req.user.id : null,
            req.user.authSource === 'USUARIOS' ? req.user.id : null,
            true
        );

        // GPS_MARCADOR_RETIRADO_AL_CANCELAR
        await c.query(`
            UPDATE asistencias.marcadores_escalera_no_localizada
            SET activo=false, updated_at=now()
            WHERE activo=true
              AND (
                    asistencia_id=$1
                    OR (
                        asistencia_id IS NULL
                        AND tecnico_id=$2
                        AND (created_at AT TIME ZONE 'America/Bogota')::date =
                            (now() AT TIME ZONE 'America/Bogota')::date
                    )
              )
        `, [id, a.tecnico_id]);

        await c.query('COMMIT');

        return { assistance: r.rows[0], status: 'CANCELADA' };
    }
    catch (e) {
        await c.query('ROLLBACK');
        throw e;
    }
    finally {
        c.release();
    }
});
app.post('/api/driver/route', { preHandler: auth }, async (req, reply) => {
    if (req.user.rol !== 'CONDUCTOR')
        return reply.code(403).send({ error: 'PERMISO_DENEGADO' });

    const active = req.body?.active;
    if (typeof active !== 'boolean')
        return reply.code(400).send({ error: 'DISPONIBILIDAD_INVALIDA' });

    let result;

    if (active) {
        result = await q(`
            INSERT INTO asistencias.estado_conductores
                (conductor_id, ruta_activa, ruta_fecha)
            VALUES (
                $1,
                true,
                (now() AT TIME ZONE 'America/Bogota')::date
            )
            ON CONFLICT (conductor_id) DO UPDATE SET
                ruta_activa = true,
                ruta_fecha = (now() AT TIME ZONE 'America/Bogota')::date,
                updated_at = now()
            RETURNING ruta_activa AS route_active, ruta_fecha::text AS route_date
        `, [req.user.id]);
    } else {
        result = await q(`
            UPDATE asistencias.estado_conductores
            SET ruta_activa = false,
                ruta_fecha = NULL,
                updated_at = now()
            WHERE conductor_id = $1
            RETURNING ruta_activa AS route_active, ruta_fecha::text AS route_date
        `, [req.user.id]);
    }

    return result[0] || { route_active: false, route_date: null };
});
app.post('/api/driver/status', { preHandler: auth }, async (req, reply) => {
    if (req.user.rol !== 'CONDUCTOR')
        return reply.code(403).send({ error: 'PERMISO_DENEGADO' });
    const status = String(req.body?.status || '').trim().toUpperCase();
    // Estos son los cinco estados operativos que utiliza la APK actual.
    const allowed = ['DISPONIBLE', 'EN_ALMUERZO', 'VEHICULO_VARADO', 'OTRA_ACTIVIDAD', 'FINALIZADO'];
    if (!allowed.includes(status))
        return reply.code(400).send({ error: 'ESTADO_CONDUCTOR_INVALIDO', allowed });
    const client = await pool.connect();
    try {
        await client.query('BEGIN');
        if (status === 'EN_ALMUERZO') {
            const active = (await client.query(`SELECT id FROM asistencias.almuerzos
         WHERE conductor_id=$1 AND fin_at IS NULL
         ORDER BY inicio_at DESC LIMIT 1`, [req.user.id])).rows[0];
            if (!active) {
                // El lÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â­mite de 60 minutos se calcula por dÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â­a local de Colombia.
                await client.query(`INSERT INTO asistencias.almuerzos(conductor_id,inicio_at)
           VALUES($1,now())`, [req.user.id]);
            }
        }
        else {
            // Al salir de almuerzo se cierra el registro activo sin duplicarlo.
            await client.query(`UPDATE asistencias.almuerzos
         SET fin_at=now()
         WHERE conductor_id=$1 AND fin_at IS NULL`, [req.user.id]);
        }
        if (status === 'FINALIZADO') {
            // Finalizar jornada cierra cualquier actividad abierta y detiene el seguimiento
            // desde la APK. No modifica asistencias ni borra ubicaciones histÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â³ricas.
            await client.query(`UPDATE asistencias.actividades_conductores
         SET fin_at=now(),updated_at=now()
         WHERE conductor_id=$1 AND fin_at IS NULL`, [req.user.id]);
            await client.query(`INSERT INTO asistencias.estado_conductores
           (conductor_id,estado,actividad_id,actualizado_at,finalizado_at,updated_at)
         VALUES($1,'FINALIZADO',NULL,now(),now(),now())
         ON CONFLICT (conductor_id) DO UPDATE SET
           estado='FINALIZADO',actividad_id=NULL,actualizado_at=now(),
           finalizado_at=now(),updated_at=now()`, [req.user.id]);
        }
        else {
            // Al volver a DISPONIBLE, cerrar cualquier actividad operativa anterior.
            // De lo contrario, el endpoint del panel prioriza esa actividad abierta
            // sobre estado_conductores y sigue mostrando el estado anterior.
            if (status === 'DISPONIBLE') {
                await client.query(`UPDATE asistencias.actividades_conductores
             SET fin_at=now(),updated_at=now()
             WHERE conductor_id=$1 AND fin_at IS NULL`, [req.user.id]);
            }
            const activeActivity = status === 'DISPONIBLE' ? null : (await client.query(`SELECT id FROM asistencias.actividades_conductores
         WHERE conductor_id=$1 AND fin_at IS NULL
         ORDER BY inicio_at DESC LIMIT 1`, [req.user.id])).rows[0];
            await client.query(`INSERT INTO asistencias.estado_conductores
           (conductor_id,estado,actividad_id,actualizado_at,finalizado_at,updated_at)
         VALUES($1,$2,$3,now(),NULL,now())
         ON CONFLICT (conductor_id) DO UPDATE SET
           estado=EXCLUDED.estado,actividad_id=EXCLUDED.actividad_id,
           actualizado_at=now(),finalizado_at=NULL,updated_at=now()`, [req.user.id, status, activeActivity?.id || null]);
        }
        await client.query('COMMIT');
        scheduleLunchExpiryCheck().catch((err: any) =>
            app.log.error({ code: err?.code }, 'Error al actualizar programación de almuerzos')
        );
        return { status, finalizado: status === 'FINALIZADO' };
    }
    catch (e) {
        await client.query('ROLLBACK');
        throw e;
    }
    finally {
        client.release();
    }
});
app.post('/api/driver/assistances/:id/status', { preHandler: [auth, blockGlobalPanelAdmin] }, async (req, reply) => {
    if (req.user.rol !== 'CONDUCTOR')
        return reply.code(403).send({ error: 'PERMISO_DENEGADO' });

    const id = req.params.id;
    const n = String(req.body?.status || '');
    const allowed = ['ASIGNADA', 'ACCEPTED', 'EN_CAMINO', 'EN_ASISTENCIA', 'COMPLETADA', 'CANCELADA'];

    if (!allowed.includes(n))
        return reply.code(400).send({ error: 'ESTADO_INVALIDO' });

    if (n === 'ASIGNADA' || n === 'ACCEPTED')
        return reply.code(409).send({ error: 'ESTADO_INICIAL_NO_APLICA_AL_CONDUCTOR' });

    const arrivalGps = n === 'EN_ASISTENCIA' ? {
        lat: Number(req.body?.latitude),
        lon: Number(req.body?.longitude),
        accuracy: req.body?.accuracy_m ?? req.body?.accuracy ?? null
    } : null;

    if (arrivalGps && (
        !Number.isFinite(arrivalGps.lat) ||
        !Number.isFinite(arrivalGps.lon) ||
        arrivalGps.lat < -90 || arrivalGps.lat > 90 ||
        arrivalGps.lon < -180 || arrivalGps.lon > 180
    )) {
        return reply.code(400).send({ error: 'GPS_LLEGADA_INVALIDO' });
    }

    const c = await pool.connect();

    try {
        await c.query('BEGIN');

        const old = (await c.query(
            'SELECT * FROM asistencias.asistencias WHERE id=$1 FOR UPDATE',
            [id]
        )).rows[0];

        if (!old || !sameId(old.conductor_id, req.user.id)) {
            await c.query('ROLLBACK');
            return reply.code(403).send({ error: 'NO_AUTORIZADO' });
        }

        if (!STATUS_FLOW[old.estado]?.includes(n)) {
            await c.query('ROLLBACK');
            return reply.code(409).send({
                error: 'TRANSICION_ESTADO_NO_PERMITIDA',
                estadoActual: old.estado,
                estadoSolicitado: n
            });
        }

        if (n === 'EN_CAMINO' && old.estado !== 'EN_CAMINO') {
            const validacionKit = await validarKitPendienteAntesDeEnCamino(c, id, old.conductor_id);
            if (!validacionKit.ok) {
                await c.query('ROLLBACK');
                return reply.code(409).send({
                    error: 'KIT_PENDIENTE_POR_COMPLETAR',
                    message: `No puedes iniciar esta asistencia porque no tienes disponible ${validacionKit.recurso}. Primero completa las asistencias anteriores que mantienen ese recurso ocupado.`,
                    recurso: validacionKit.recurso,
                    asistenciasPendientes: validacionKit.asistenciasPendientes
                });
            }
            await reservarKitRecursoPrincipalAlEntrarEnCamino(
                c, id, old.conductor_id, null, req.user.id
            );
            await reservarKitAdicionalAlEntrarEnCamino(
                c, id, old.conductor_id, null, req.user.id
            );
        }
        const r = await c.query(`
            UPDATE asistencias.asistencias
            SET estado = $2::varchar,
                aceptada_at = CASE
                    WHEN $2::varchar IN ('ACCEPTED', 'ASIGNADA') AND aceptada_at IS NULL
                    THEN now() ELSE aceptada_at END,
                en_camino_at = CASE
                    WHEN $2::varchar = 'EN_CAMINO' AND en_camino_at IS NULL
                    THEN now() ELSE en_camino_at END,
                en_asistencia_at = CASE
                    WHEN $2::varchar = 'EN_ASISTENCIA' AND en_asistencia_at IS NULL
                    THEN now() ELSE en_asistencia_at END,
                completada_at = CASE
                    WHEN $2::varchar = 'COMPLETADA' AND completada_at IS NULL
                    THEN now() ELSE completada_at END,
                cancelada_at = CASE
                    WHEN $2::varchar = 'CANCELADA' AND cancelada_at IS NULL
                    THEN now() ELSE cancelada_at END,
                updated_at = now()
            WHERE id = $1
            RETURNING *
        `, [id, n]);

        if (n === 'EN_ASISTENCIA' && old.estado !== 'EN_ASISTENCIA') {
            await c.query(`
                INSERT INTO asistencias.gps_posiciones
                    (usuario_id, asistencia_id, latitud, longitud,
                     precision_metros, velocidad_kmh, rumbo_grados, registrado_at)
                VALUES ($1, $2, $3, $4, $5, NULL, NULL, now())
            `, [
                req.user.id,
                id,
                arrivalGps.lat,
                arrivalGps.lon,
                arrivalGps.accuracy
            ]);
        }

        if (n === 'COMPLETADA' || n === 'CANCELADA') {
            await c.query(`
                UPDATE asistencias.asistencia_asignaciones
                SET activo = false,
                    finalizado_at = COALESCE(finalizado_at, now()),
                    updated_at = now()
                WHERE asistencia_id = $1
                  AND activo = true
            `, [id]);
        }

        await c.query(`
            INSERT INTO asistencias.historial_asistencias (
                asistencia_id,
                usuario_id,
                accion,
                estado_anterior,
                estado_nuevo,
                detalle
            )
            VALUES ($1, $2, $3, $4, $5, $6::jsonb)
        `, [
            id,
            req.user.id,
            `CONDUCTOR_CAMBIO_ESTADO_${n}`,
            old.estado,
            n,
            JSON.stringify({
                source: 'driver-api',
                reason: req.body?.reason || null
            })
        ]);

        if (n === 'COMPLETADA' || n === 'CANCELADA') {
            await liberarPrestamosKitAsistencia(
                c,
                id,
                n,
                null,
                req.user.id,
                true
            );
        }

        await c.query('COMMIT');

        return { assistance: r.rows[0], status: n };
    }
    catch (e) {
        await c.query('ROLLBACK');
        throw e;
    }
    finally {
        c.release();
    }
});
// Throttle local de escrituras GPS: evita consultar PostgreSQL en cada ping
// repetido dentro de la ventana de 30 s. PostgreSQL sigue siendo la autoridad
// para concurrencia entre réplicas y para el primer registro de cada conductor.
const recentGpsAcceptedAt = new Map<string, number>();
const GPS_WRITE_INTERVAL_MS = 30_000;

app.post('/api/driver/location', { preHandler: [auth, blockGlobalPanelAdmin] }, async (req, reply) => {
    if (req.user.rol !== 'CONDUCTOR')
        return reply.code(403).send({ error: 'PERMISO_DENEGADO' });
    const b = req.body, lat = Number(b?.latitude), lon = Number(b?.longitude);
    if (!Number.isFinite(lat) || !Number.isFinite(lon))
        return reply.code(400).send({ error: 'COORDENADAS_INVALIDAS' });

    const driverKey = String(req.user.id);
    const nowMs = Date.now();
    const lastAcceptedAt = recentGpsAcceptedAt.get(driverKey);
    if (lastAcceptedAt != null && nowMs - lastAcceptedAt < GPS_WRITE_INTERVAL_MS) {
        return { location: null, ignored: true, reason: 'INTERVALO_MINIMO_30S' };
    }

    const r = await q(`
        WITH driver_lock AS MATERIALIZED (
            SELECT pg_advisory_xact_lock(
                hashtext('gps-driver:' || $1::text)::bigint
            )
        ),
        active_route AS MATERIALIZED (
            SELECT 1
            FROM asistencias.estado_conductores ec
            CROSS JOIN driver_lock
            WHERE ec.conductor_id = $1::bigint
              AND ec.ruta_activa = TRUE
              AND ec.ruta_fecha = (now() AT TIME ZONE 'America/Bogota')::date
        ),
        recent_position AS MATERIALIZED (
            SELECT 1
            FROM asistencias.gps_posiciones gp
            CROSS JOIN driver_lock
            WHERE gp.usuario_id = $1::bigint
              AND gp.registrado_at >= now() - interval '30 seconds'
            LIMIT 1
        )
        INSERT INTO asistencias.gps_posiciones
            (usuario_id,asistencia_id,latitud,longitud,precision_metros,velocidad_kmh,rumbo_grados,registrado_at)
        SELECT $1::bigint,$2,$3,$4,$5,$6,$7,now()
        WHERE EXISTS (SELECT 1 FROM active_route)
          AND NOT EXISTS (SELECT 1 FROM recent_position)
        RETURNING *
    `, [req.user.id, b.assistance_id || b.assistanceId || null, lat, lon, (b.accuracy_m ?? b.accuracy ?? null), (b.speed_kmh ?? b.speed ?? null), b.heading || null]);
    if (!r.length) return { location: null, ignored: true, reason: 'RUTA_NO_ACTIVA_O_INTERVALO_MINIMO_30S' };

    recentGpsAcceptedAt.set(driverKey, nowMs);
    if (recentGpsAcceptedAt.size > 5000) {
        for (const [key, acceptedAt] of recentGpsAcceptedAt) {
            if (nowMs - acceptedAt >= GPS_WRITE_INTERVAL_MS) recentGpsAcceptedAt.delete(key);
        }
    }
    return { location: r[0] };
});
// Ruta adicional para la APK tÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¾ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©cnica. Se agrega sin alterar las rutas existentes.
// Los técnicos permanecen en el punto de solicitud; no requieren rastreo GPS continuo.
// La coordenada de la solicitud se conserva mediante /api/technician/unlocated-ladder-marker.
app.post('/api/technician/location', { preHandler: [auth, blockGlobalPanelAdmin] }, async (req, reply) => {
    if (req.user.rol !== 'TECNICO')
        return reply.code(403).send({ error: 'PERMISO_DENEGADO' });
    return { location: null, ignored: true, reason: 'GPS_TECNICO_CONTINUO_DESACTIVADO' };
});
app.post('/api/technician/unlocated-ladder-marker', { preHandler: [auth, blockGlobalPanelAdmin] }, async (req, reply) => {
    if (req.user.rol !== 'TECNICO')
        return reply.code(403).send({ error: 'PERMISO_DENEGADO' });
    if (!req.user.sedeId)
        return reply.code(403).send({ error: 'SEDE_NO_ASIGNADA' });
    const b = req.body || {};
    const lat = Number(b.latitude ?? b.latitud ?? b.lat);
    const lon = Number(b.longitude ?? b.longitud ?? b.lon ?? b.lng);
    if (!Number.isFinite(lat) || !Number.isFinite(lon) || lat < -90 || lat > 90 || lon < -180 || lon > 180)
        return reply.code(400).send({ error: 'COORDENADAS_INVALIDAS' });
    const assistanceIdRaw = b.assistanceId ?? b.assistance_id ?? null;
    const assistanceId = assistanceIdRaw == null || String(assistanceIdRaw).trim() === '' ? null : assistanceIdRaw;
    if (assistanceId != null) {
        const a = (await q(`SELECT tecnico_id FROM asistencias.asistencias WHERE id=$1`, [assistanceId]))[0];
        if (!a)
            return reply.code(404).send({ error: 'ASISTENCIA_NO_ENCONTRADA' });
        if (!sameId(a.tecnico_id, req.user.id))
            return reply.code(403).send({ error: 'ASISTENCIA_NO_AUTORIZADA' });
    }
    const accuracyRaw = b.accuracy ?? b.accuracy_m ?? b.precision_metros;
    const accuracyValue = accuracyRaw == null ? null : Number(accuracyRaw);
    const accuracy = accuracyValue != null && Number.isFinite(accuracyValue) && accuracyValue >= 0 ? accuracyValue : null;
    const address = typeof b.technicianAddress === 'string' ? b.technicianAddress.trim().slice(0, 500) : null;
    const rows = await q(`INSERT INTO asistencias.marcadores_escalera_no_localizada AS current_marker
        (tecnico_id,asistencia_id,sede_id,latitud,longitud,precision_metros,direccion_tecnico,activo,created_at,updated_at)
        VALUES($1,$2,$3,$4,$5,$6,$7,true,now(),now())
        ON CONFLICT (tecnico_id) WHERE activo=true DO UPDATE SET
            asistencia_id=COALESCE(EXCLUDED.asistencia_id,current_marker.asistencia_id),
            sede_id=EXCLUDED.sede_id,
            latitud=EXCLUDED.latitud,
            longitud=EXCLUDED.longitud,
            precision_metros=EXCLUDED.precision_metros,
            direccion_tecnico=EXCLUDED.direccion_tecnico,
            created_at=now(),updated_at=now(),activo=true
        RETURNING id,tecnico_id,asistencia_id AS assistance_id,sede_id,latitud AS latitude,longitud AS longitude,
                  precision_metros,direccion_tecnico AS technician_address,created_at,updated_at`,
        [req.user.id, assistanceId, req.user.sedeId, lat, lon, Number.isFinite(accuracy) ? accuracy : null, address]);
    return reply.code(201).send({ marker: rows[0] });
});app.get('/api/technician/unlocated-ladder-markers', { preHandler: auth }, async (req, reply) => {
    if (await isGlobalPanelAdmin(req.user)) return { markers: [] };
    if (req.user.rol !== 'GESTOR' && req.user.rol !== 'ADMIN')
        return reply.code(403).send({ error: 'NO_AUTORIZADO' });
    const params = [];
    let scope = '';
    if (req.user.rol === 'GESTOR' || (req.user.scope === 'PANEL' && !await isGlobalPanelAdmin(req.user))) {
        if (!req.user.sedeId)
            return reply.code(403).send({ error: 'SEDE_NO_ASIGNADA' });
        params.push(req.user.sedeId);
        scope = 'AND m.sede_id=$1';
    }
    const markers = await q(`SELECT m.id,m.tecnico_id,
        COALESCE(m.asistencia_id,linked.id) AS assistance_id,m.sede_id,
        m.latitud AS latitude,m.longitud AS longitude,m.precision_metros,
        m.direccion_tecnico AS technician_address,m.created_at,m.updated_at,
        t.nombre_completo AS technician_name,
        COALESCE(r.nombre,a.recurso_otro) AS resource_name,
        ua.nombre AS ubicacion_atencion_nombre,
        a.estado AS assistance_status
        FROM asistencias.marcadores_escalera_no_localizada m
        JOIN asistencias.usuarios t ON t.id=m.tecnico_id
        LEFT JOIN LATERAL (
            SELECT candidate.id
            FROM asistencias.asistencias candidate
            WHERE m.asistencia_id IS NULL
              AND candidate.tecnico_id=m.tecnico_id
              AND candidate.sede_id=m.sede_id
              AND candidate.estado='NUEVA'
              AND candidate.conductor_id IS NULL
              AND (COALESCE(candidate.solicitada_at,candidate.created_at) AT TIME ZONE 'America/Bogota')::date=(now() AT TIME ZONE 'America/Bogota')::date
              AND 1=(SELECT COUNT(*) FROM asistencias.asistencias unique_candidate
                WHERE unique_candidate.tecnico_id=m.tecnico_id
                  AND unique_candidate.sede_id=m.sede_id
                  AND unique_candidate.estado='NUEVA'
                  AND unique_candidate.conductor_id IS NULL
                  AND (COALESCE(unique_candidate.solicitada_at,unique_candidate.created_at) AT TIME ZONE 'America/Bogota')::date=(now() AT TIME ZONE 'America/Bogota')::date)
            ORDER BY COALESCE(candidate.solicitada_at,candidate.created_at),candidate.created_at,candidate.id
            LIMIT 1
        ) linked ON true
        LEFT JOIN asistencias.asistencias a ON a.id=COALESCE(m.asistencia_id,linked.id)
        LEFT JOIN asistencias.recursos r ON r.id=a.recurso_id
        LEFT JOIN asistencias.ubicaciones_atencion ua ON ua.id=a.ubicacion_atencion_id
        WHERE m.activo=true
          AND (m.created_at AT TIME ZONE 'America/Bogota')::date=(now() AT TIME ZONE 'America/Bogota')::date
          AND (m.asistencia_id IS NULL OR a.id IS NULL OR (a.conductor_id IS NULL AND a.estado NOT IN ('COMPLETADA','CANCELADA')))
          ${scope}
        ORDER BY m.created_at DESC`, params);;
    return { markers };
});
app.get('/api/driver/dashboard', { preHandler: auth }, async (req, reply) => {
    if (req.user.rol !== 'CONDUCTOR')
        return reply.code(403).send({ error: 'PERMISO_DENEGADO' });
    const mine = await q(`SELECT a.*,ua.nombre AS ubicacion_atencion_nombre,r.nombre recurso_nombre,r.nombre resource,t.nombre_completo tecnico_nombre,t.nombre_completo technician_name,
    t.telefono tecnico_telefono,t.telefono technician_phone,a.direccion_tecnico technician_address,
    a.latitud latitude,a.longitud longitude,a.solicitada_at requested_at,a.estado status
    FROM asistencias.asistencias a LEFT JOIN asistencias.recursos r ON r.id=a.recurso_id LEFT JOIN asistencias.ubicaciones_atencion ua ON ua.id=a.ubicacion_atencion_id
    LEFT JOIN asistencias.usuarios t ON t.id=a.tecnico_id
    WHERE a.conductor_id=$1 AND (COALESCE(a.solicitada_at,a.created_at) AT TIME ZONE 'America/Bogota')::date = (now() AT TIME ZONE 'America/Bogota')::date ORDER BY a.created_at DESC`, [req.user.id]);
    const driverState = (await q(`
        SELECT estado, COALESCE(ruta_activa AND ruta_fecha=(now() AT TIME ZONE 'America/Bogota')::date,false) AS route_active
        FROM asistencias.estado_conductores WHERE conductor_id=$1 LIMIT 1
    `, [req.user.id]))[0];
    const routeActive = driverState?.route_active === true;
    const available = routeActive ? await q(`SELECT a.*,ua.nombre AS ubicacion_atencion_nombre,r.nombre recurso_nombre,r.nombre resource,t.nombre_completo tecnico_nombre,t.nombre_completo technician_name,
    t.telefono tecnico_telefono,t.telefono technician_phone,a.direccion_tecnico technician_address,
    a.latitud latitude,a.longitud longitude,a.solicitada_at requested_at,a.estado status
    FROM asistencias.asistencias a LEFT JOIN asistencias.recursos r ON r.id=a.recurso_id LEFT JOIN asistencias.ubicaciones_atencion ua ON ua.id=a.ubicacion_atencion_id
    LEFT JOIN asistencias.usuarios t ON t.id=a.tecnico_id
    WHERE a.estado='NUEVA' AND a.sede_id=$1 AND (COALESCE(a.solicitada_at,a.created_at) AT TIME ZONE 'America/Bogota')::date = (now() AT TIME ZONE 'America/Bogota')::date
    AND NOT EXISTS(SELECT 1 FROM asistencias.asistencia_asignaciones x WHERE x.asistencia_id=a.id AND x.activo=true)
    ORDER BY a.created_at`, [req.user.sedeId]) : [];
    const lunch = (await q(`SELECT *,EXTRACT(EPOCH FROM (COALESCE(fin_at,now())-inicio_at))/60 AS minutos_transcurridos
    FROM asistencias.almuerzos WHERE conductor_id=$1 AND (inicio_at AT TIME ZONE 'America/Bogota')::date = (now() AT TIME ZONE 'America/Bogota')::date ORDER BY (fin_at IS NULL) DESC, inicio_at DESC LIMIT 1`, [req.user.id]))[0] || null;
    const driverStatus = driverState?.estado || 'NO_INICIADO';
    return { assignments: mine, assistances: mine, available, lunch, driver_status: driverStatus, route_active: routeActive };
});
app.get('/api/locations/drivers/technician', { preHandler: auth }, async (req, reply) => {
    if (req.user.rol !== 'TECNICO')
        return reply.code(403).send({ error: 'NO_AUTORIZADO' });
    // Conductores asignados a asistencias activas del tÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©cnico autenticado,
    // incluyendo estado operativo, actividad actual y ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Âºltima ubicaciÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â³n GPS.
    return { drivers: await q(`SELECT
      c.id,c.nombre_completo nombre,c.telefono,
      v.placa,
      g.latitud,g.longitud,g.precision_metros,g.velocidad_kmh,
      g.rumbo_grados,g.registrado_at,
      a.id asistencia_id,a.estado asistencia_estado,
      COALESCE(ec.estado,'DISPONIBLE') AS estado,
      (SELECT COUNT(*)::int FROM asistencias.asistencias x
        WHERE x.conductor_id=c.id AND x.estado IN ('ASIGNADA','ACCEPTED') AND (COALESCE(x.solicitada_at,x.created_at) AT TIME ZONE 'America/Bogota')::date = (now() AT TIME ZONE 'America/Bogota')::date) AS asistencias_pendientes,
      (SELECT COUNT(*)::int FROM asistencias.asistencias x
        WHERE x.conductor_id=c.id AND x.estado='EN_CAMINO' AND (COALESCE(x.solicitada_at,x.created_at) AT TIME ZONE 'America/Bogota')::date = (now() AT TIME ZONE 'America/Bogota')::date) AS asistencias_en_camino,
      (SELECT COUNT(*)::int FROM asistencias.asistencias x
        WHERE x.conductor_id=c.id AND x.estado='EN_ASISTENCIA' AND (COALESCE(x.solicitada_at,x.created_at) AT TIME ZONE 'America/Bogota')::date = (now() AT TIME ZONE 'America/Bogota')::date) AS asistencias_en_asistencia,
      (SELECT COUNT(*)::int FROM asistencias.asistencias x
        WHERE x.conductor_id=c.id
          AND x.estado IN ('ASIGNADA','ACCEPTED','EN_CAMINO','EN_ASISTENCIA') AND (COALESCE(x.solicitada_at,x.created_at) AT TIME ZONE 'America/Bogota')::date = (now() AT TIME ZONE 'America/Bogota')::date) AS total_asistencias_activas,
      COALESCE(ec.ruta_activa AND ec.ruta_fecha=(now() AT TIME ZONE 'America/Bogota')::date,false) AS route_active,
      ec.ruta_fecha::text AS route_date,
      ac.tipo AS actividad_tipo,
      ac.descripcion AS actividad_descripcion,
      ac.observacion AS actividad_observacion,
      COALESCE(ac.descripcion,ac.observacion,ac.tipo,
        CASE ec.estado
          WHEN 'EN_ALMUERZO' THEN 'EN_ALMUERZO'
          WHEN 'VEHICULO_VARADO' THEN 'VEHICULO_VARADO'
          WHEN 'OTRA_ACTIVIDAD' THEN 'OTRA_ACTIVIDAD'
          ELSE NULL
        END) AS actividad,
      ec.actualizado_at AS estado_actualizado_at,
      ec.finalizado_at,
      alm.inicio_almuerzo,
      alm.fin_almuerzo,
      alm.minutos_consumidos_almuerzo,
      GREATEST(0,60-COALESCE(alm.minutos_consumidos_almuerzo,0)) AS minutos_restantes_almuerzo,
      COALESCE(alm.almuerzo_activo,false) AS almuerzo_activo
    FROM asistencias.usuarios c
    JOIN asistencias.roles rc ON rc.id=c.rol_id AND rc.codigo='CONDUCTOR'
    LEFT JOIN asistencias.estado_conductores ec ON ec.conductor_id=c.id
    LEFT JOIN LATERAL (
      SELECT aa.*
      FROM asistencias.asistencias aa
      WHERE aa.conductor_id=c.id
        AND aa.tecnico_id=$1
        AND aa.estado IN ('ASIGNADA','ACCEPTED','EN_CAMINO','EN_ASISTENCIA')
         AND (COALESCE(aa.solicitada_at,aa.created_at) AT TIME ZONE 'America/Bogota')::date = (now() AT TIME ZONE 'America/Bogota')::date
      ORDER BY aa.created_at DESC
      LIMIT 1
    ) a ON true
    LEFT JOIN LATERAL (
      SELECT
        (array_agg(x.inicio_at ORDER BY (x.fin_at IS NULL) DESC,x.inicio_at DESC))[1] AS inicio_almuerzo,
        (array_agg(x.fin_at ORDER BY (x.fin_at IS NULL) DESC,x.inicio_at DESC))[1] AS fin_almuerzo,
        COALESCE(SUM(CASE
          WHEN x.fin_at IS NULL THEN GREATEST(0,EXTRACT(EPOCH FROM (now()-x.inicio_at))/60)
          ELSE COALESCE(x.duracion_minutos,0)
          END),0) AS minutos_consumidos_almuerzo,
        COALESCE(BOOL_OR(x.fin_at IS NULL),false) AS almuerzo_activo
      FROM asistencias.almuerzos x
      WHERE x.conductor_id=c.id
        AND x.inicio_at >= ((now() AT TIME ZONE 'America/Bogota')::date::timestamp AT TIME ZONE 'America/Bogota')
        AND x.inicio_at < (((now() AT TIME ZONE 'America/Bogota')::date + 1)::timestamp AT TIME ZONE 'America/Bogota')
    ) alm ON true
    LEFT JOIN asistencias.vehiculo_conductores vc
      ON vc.conductor_id=c.id AND vc.hasta_at IS NULL
    LEFT JOIN asistencias.vehiculos v ON v.id=vc.vehiculo_id
    LEFT JOIN LATERAL (
      SELECT gp.* FROM asistencias.gps_posiciones gp
      WHERE gp.usuario_id=c.id
      ORDER BY gp.registrado_at DESC LIMIT 1
    ) g ON true
    LEFT JOIN LATERAL (
      SELECT ac.tipo,ac.descripcion,ac.observacion
      FROM asistencias.actividades_conductores ac
      WHERE ac.conductor_id=c.id AND ac.fin_at IS NULL
      ORDER BY ac.inicio_at DESC LIMIT 1
    ) ac ON true
    WHERE c.sede_id=$2
      AND c.activo=true
    ORDER BY c.id,g.registrado_at DESC`, [req.user.id, req.user.sedeId]) };
});
app.get('/api/assistances/:id/route-context', { preHandler: [auth, blockGlobalPanelAdmin] }, async (req, reply) => {
    const id = req.params.id;
    const a = (await q(`SELECT a.*,t.nombre_completo tecnico_nombre,c.nombre_completo conductor_nombre,c.telefono conductor_telefono,
      c.id conductor_id,r.nombre recurso_nombre
      FROM asistencias.asistencias a
      LEFT JOIN asistencias.usuarios t ON t.id=a.tecnico_id
      LEFT JOIN asistencias.usuarios c ON c.id=a.conductor_id
      LEFT JOIN asistencias.recursos r ON r.id=a.recurso_id WHERE a.id=$1`, [id]))[0];
    if (!a)
        return reply.code(404).send({ error: 'ASISTENCIA_NO_ENCONTRADA' });
    const visible = (req.user.rol === 'ADMIN' && sameId(a.sede_id, req.user.sedeId)) ||
        (req.user.rol === 'TECNICO' && sameId(a.tecnico_id, req.user.id)) ||
        (req.user.rol === 'CONDUCTOR' && sameId(a.conductor_id, req.user.id)) ||
        (req.user.rol === 'GESTOR' && sameId(a.sede_id, req.user.sedeId));
    if (!visible)
        return reply.code(403).send({ error: 'NO_AUTORIZADO' });
    // La posición debe contar únicamente las asistencias activas que fueron
    // solicitadas antes que la asistencia actual. Las nuevas asignaciones al
    // mismo conductor no deben desplazar a técnicos que ya estaban en la cola.
    // COALESCE evita que solicitada_at NULL se ordene antes que las solicitudes antiguas.
    const prior = await q(`SELECT a.id,a.tecnico_id,t.nombre_completo tecnico_nombre,r.nombre recurso_nombre,a.estado,a.direccion_tecnico
    FROM asistencias.asistencias a JOIN asistencias.usuarios t ON t.id=a.tecnico_id
    LEFT JOIN asistencias.recursos r ON r.id=a.recurso_id
    WHERE a.conductor_id=$1
      AND a.id<>$2
      AND a.estado IN('ASIGNADA','ACCEPTED','EN_CAMINO','EN_ASISTENCIA')
      AND (COALESCE(a.solicitada_at,a.created_at),a.created_at,a.id)
          < (COALESCE($3::timestamptz,$4::timestamptz),$4::timestamptz,$2)
    ORDER BY COALESCE(a.solicitada_at,a.created_at),a.created_at,a.id`,
    [a.conductor_id, id, a.solicitada_at, a.created_at]);
    const driverGps = a.conductor_id ? (await q(`SELECT latitud latitude,longitud longitude,
      precision_metros AS "precision",velocidad_kmh speed,rumbo_grados heading,registrado_at "recordedAt"
    FROM asistencias.gps_posiciones WHERE usuario_id=$1
    ORDER BY registrado_at DESC LIMIT 1`, [a.conductor_id]))[0] || null : null;
    return {
        assistance: a,
        driver: a.conductor_id ? { id: a.conductor_id, name: a.conductor_nombre, phone: a.conductor_telefono, plate: a.placa || null } : null,
        driverLocation: driverGps,
        previous: prior, yourOrder: prior.length + 1, stopsBeforeCount: prior.length, totalPending: prior.length + 1
    };
});
// Consulta de posiciones de conductores para gestor (su sede) y administrador nacional.
// Cache breve y deduplicación concurrente para el snapshot de conductores del panel.
// Reduce lecturas repetidas cuando el sondeo y los eventos SSE coinciden.
const DRIVER_MANAGER_CACHE_TTL_MS = 2000;
const driverManagerCache = new Map<string, { expiresAt: number; value: any }>();
const driverManagerPending = new Map<string, Promise<any>>();
async function getCachedDriverManagerSnapshot(key: string, loader: () => Promise<any>) {
    const now = Date.now();
    const cached = driverManagerCache.get(key);
    if (cached && cached.expiresAt > now) return cached.value;
    if (cached) driverManagerCache.delete(key);
    const pending = driverManagerPending.get(key);
    if (pending) return pending;
    const promise = loader().then(value => {
        driverManagerCache.set(key, { expiresAt: Date.now() + DRIVER_MANAGER_CACHE_TTL_MS, value });
        if (driverManagerCache.size > 500) {
            const current = Date.now();
            for (const [cacheKey, entry] of driverManagerCache) {
                if (entry.expiresAt <= current) driverManagerCache.delete(cacheKey);
            }
        }
        return value;
    }).finally(() => driverManagerPending.delete(key));
    driverManagerPending.set(key, promise);
    return promise;
}
app.get('/api/locations/drivers/manager', { preHandler: auth }, async (req, reply) => {
    if (req.user.rol !== 'GESTOR' && req.user.rol !== 'ADMIN')
        return reply.code(403).send({ error: 'NO_AUTORIZADO' });
    const params = [];
    let scope = '';
    const globalAdmin = await isGlobalPanelAdmin(req.user);
    if (req.user.rol === 'GESTOR' || (req.user.scope === 'PANEL' && !globalAdmin)) {
        if (!req.user.sedeId)
            return reply.code(403).send({ error: 'SEDE_NO_ASIGNADA' });
        params.push(req.user.sedeId);
        scope = 'AND u.sede_id=$1';
    }
    const cacheKey = [req.user.rol, req.user.scope, req.user.sedeId ?? 'all', globalAdmin ? 'global' : 'scoped'].join(':');
    return getCachedDriverManagerSnapshot(cacheKey, async () => ({ drivers: await q(`SELECT u.id,u.cedula,u.nombre_completo nombre,u.telefono,u.sede_id,
      v.placa,g.latitud,g.longitud,g.precision_metros,g.velocidad_kmh,g.rumbo_grados,
      g.registrado_at,CASE WHEN ac.actividad_id IS NOT NULL THEN ac.tipo ELSE COALESCE(ec.estado,'DISPONIBLE') END AS estado,
      ac.actividad_id,ac.actividad_inicio_at,
      ac.tipo AS actividad_tipo,ac.descripcion AS actividad_descripcion,
      COALESCE(ac.descripcion,ac.observacion,ac.tipo,
        CASE ec.estado
          WHEN 'EN_ALMUERZO' THEN 'EN_ALMUERZO'
          WHEN 'VEHICULO_VARADO' THEN 'VEHICULO_VARADO'
          WHEN 'OTRA_ACTIVIDAD' THEN 'OTRA_ACTIVIDAD'
          ELSE NULL
        END) AS actividad,
      COALESCE(ec.ruta_activa AND ec.ruta_fecha=(now() AT TIME ZONE 'America/Bogota')::date,false) AS route_active,
      ec.ruta_fecha::text AS route_date,
      ec.actualizado_at AS estado_actualizado_at,ec.finalizado_at,
      COALESCE((
        SELECT json_agg(json_build_object(
          'id',a.id,
          'estado',a.estado,
          'latitud',a.latitud,
          'longitud',a.longitud
        ) ORDER BY a.solicitada_at)
        FROM asistencias.asistencias a
        WHERE a.conductor_id=u.id
          AND a.estado='EN_CAMINO'
          AND a.latitud IS NOT NULL
          AND a.longitud IS NOT NULL
      ), '[]'::json) AS active_assistances,
      alm.inicio_almuerzo,alm.fin_almuerzo,
      alm.minutos_consumidos_almuerzo,
      GREATEST(0,60-COALESCE(alm.minutos_consumidos_almuerzo,0)) AS minutos_restantes_almuerzo,
      COALESCE(alm.almuerzo_activo,false) AS almuerzo_activo
    FROM asistencias.usuarios u
    JOIN asistencias.roles r ON r.id=u.rol_id AND r.codigo='CONDUCTOR'
    LEFT JOIN asistencias.estado_conductores ec ON ec.conductor_id=u.id
    LEFT JOIN LATERAL (
      SELECT
        (array_agg(x.inicio_at ORDER BY (x.fin_at IS NULL) DESC,x.inicio_at DESC))[1] AS inicio_almuerzo,
        (array_agg(x.fin_at ORDER BY (x.fin_at IS NULL) DESC,x.inicio_at DESC))[1] AS fin_almuerzo,
        COALESCE(SUM(CASE WHEN x.fin_at IS NULL
          THEN GREATEST(0,EXTRACT(EPOCH FROM (now()-x.inicio_at))/60)
          ELSE COALESCE(x.duracion_minutos,0)
          END),0) AS minutos_consumidos_almuerzo,
        COALESCE(BOOL_OR(x.fin_at IS NULL),false) AS almuerzo_activo
      FROM asistencias.almuerzos x
      WHERE x.conductor_id=u.id
        AND x.inicio_at >= ((now() AT TIME ZONE 'America/Bogota')::date::timestamp AT TIME ZONE 'America/Bogota')
        AND x.inicio_at < (((now() AT TIME ZONE 'America/Bogota')::date + 1)::timestamp AT TIME ZONE 'America/Bogota')
    ) alm ON true
    LEFT JOIN LATERAL (SELECT gp.* FROM asistencias.gps_posiciones gp
      WHERE gp.usuario_id=u.id ORDER BY gp.registrado_at DESC LIMIT 1) g ON true
    LEFT JOIN LATERAL (SELECT vh.placa FROM asistencias.vehiculo_conductores vc
      JOIN asistencias.vehiculos vh ON vh.id=vc.vehiculo_id
      WHERE vc.conductor_id=u.id AND vc.hasta_at IS NULL LIMIT 1) v ON true
    LEFT JOIN LATERAL (SELECT a.id AS actividad_id,a.tipo,a.descripcion,a.observacion,a.inicio_at AS actividad_inicio_at FROM asistencias.actividades_conductores a
      WHERE a.conductor_id=u.id AND a.fin_at IS NULL
      ORDER BY a.inicio_at DESC LIMIT 1) ac ON true
    WHERE u.activo=true ${scope}
    ORDER BY u.nombre_completo`, params) }));
});
app.post('/api/driver/status/admin', { preHandler: [auth, blockGlobalPanelAdmin] }, async (req, reply) => {
    const user = req.user;
    const role = String(user.rol || '').toUpperCase();
    if (user.scope !== 'PANEL' || !['ADMIN', 'GESTOR'].includes(role))
        return reply.code(403).send({ error: 'SOLO_GESTORES_Y_ADMINISTRADORES' });
    if (!user.sedeId)
        return reply.code(403).send({ error: 'SEDE_NO_ASIGNADA' });

    const conductorId = String(req.body?.conductorId || '').trim();
    const status = String(req.body?.status || '').trim().toUpperCase();
    const allowed = ['DISPONIBLE', 'ALMUERZO', 'OTRA_ACTIVIDAD', 'VEHICULO_VARADO'];
    if (!/^[1-9]\d*$/.test(conductorId) || !Number.isSafeInteger(Number(conductorId)) || !allowed.includes(status))
        return reply.code(400).send({ error: 'DATOS_DE_ESTADO_INVALIDOS', allowed });

    const client = await pool.connect();
    try {
        await client.query('BEGIN');
        const conductor = (await client.query(`
            SELECT u.id, u.sede_id
            FROM asistencias.usuarios u
            JOIN asistencias.roles r ON r.id=u.rol_id
            WHERE u.id=$1 AND u.activo=TRUE AND u.sede_id=$2 AND r.codigo='CONDUCTOR'
            FOR UPDATE
        `, [conductorId, user.sedeId])).rows[0];
        if (!conductor) {
            await client.query('ROLLBACK');
            return reply.code(404).send({ error: 'CONDUCTOR_NO_ENCONTRADO_O_FUERA_DE_SEDE' });
        }

        await client.query(`
            UPDATE asistencias.actividades_conductores
            SET fin_at=now(), updated_at=now()
            WHERE conductor_id=$1 AND fin_at IS NULL
        `, [conductorId]);

        if (status === 'OTRA_ACTIVIDAD') {
            const actor = (await client.query(
                'SELECT id FROM asistencias.usuarios WHERE cedula=$1 AND activo=TRUE LIMIT 1',
                [String(user.username || user.cedula || '')]
            )).rows[0];
            await client.query(`
                INSERT INTO asistencias.actividades_conductores
                    (conductor_id,sede_id,tipo,descripcion,inicio_at,creado_por)
                VALUES ($1,$2,'OTRA','Estado establecido desde el panel de gestión',now(),$3)
            `, [conductorId, conductor.sede_id, actor?.id || null]);
        }

        // Mantener el registro de almuerzo sincronizado con el estado operativo.
        if (status === 'ALMUERZO') {
            await client.query(`
                INSERT INTO asistencias.almuerzos (conductor_id,inicio_at,observacion)
                SELECT $1,now(),'Almuerzo iniciado desde el panel de gestión'
                WHERE NOT EXISTS (
                    SELECT 1 FROM asistencias.almuerzos
                    WHERE conductor_id=$1 AND fin_at IS NULL
                )
            `, [conductorId]);
        } else {
            await client.query(`
                UPDATE asistencias.almuerzos
                SET fin_at=now()
                WHERE conductor_id=$1 AND fin_at IS NULL
            `, [conductorId]);
        }

        await client.query(`
            INSERT INTO asistencias.estado_conductores
                (conductor_id,estado,actividad_id,actualizado_at,finalizado_at,updated_at)
            VALUES ($1,$2,NULL,now(),NULL,now())
            ON CONFLICT (conductor_id) DO UPDATE SET
                estado=EXCLUDED.estado, actividad_id=NULL,
                actualizado_at=now(), finalizado_at=NULL, updated_at=now()
        `, [conductorId, status === 'ALMUERZO' ? 'EN_ALMUERZO' : status]);

        await client.query('COMMIT');
        return { conductorId: Number(conductorId), status };
    } catch (error) {
        await client.query('ROLLBACK');
        throw error;
    } finally {
        client.release();
    }
});

app.post('/api/driver/route/admin', { preHandler: auth }, async (req, reply) => {
    const user = req.user;
    const globalAdmin = await isGlobalPanelAdmin(user);

    if (user.scope !== 'PANEL' || String(user.rol || '').toUpperCase() !== 'ADMIN')
        return reply.code(403).send({ error: 'SOLO_ADMINISTRADORES_DEL_PANEL' });

    if (globalAdmin)
        return reply.code(403).send({ error: 'OPERACION_NO_DISPONIBLE_PARA_ADMIN_GLOBAL' });

    if (!user.sedeId)
        return reply.code(403).send({ error: 'SEDE_NO_ASIGNADA' });

    const b = req.body || {};
    const conductorId = String(b.conductorId || '').trim();
    const active = b.active;

    if (!/^[1-9]\d*$/.test(conductorId) || !Number.isSafeInteger(Number(conductorId)) || typeof active !== 'boolean')
        return reply.code(400).send({ error: 'DATOS_DE_RUTA_INVALIDOS' });

    const conductorQuery = globalAdmin
        ? await q(`SELECT u.id FROM asistencias.usuarios u
            JOIN asistencias.roles r ON r.id=u.rol_id
            WHERE u.id=$1 AND u.activo=true AND r.codigo='CONDUCTOR'
            LIMIT 1`, [conductorId])
        : await q(`SELECT u.id FROM asistencias.usuarios u
            JOIN asistencias.roles r ON r.id=u.rol_id
            WHERE u.id=$1 AND u.activo=true AND u.sede_id=$2
              AND r.codigo='CONDUCTOR'
            LIMIT 1`, [conductorId, user.sedeId]);

    if (!conductorQuery[0])
        return reply.code(404).send({ error: 'CONDUCTOR_NO_ENCONTRADO_O_NO_AUTORIZADO' });

    let result;

    if (active) {
        result = await q(`
            INSERT INTO asistencias.estado_conductores
                (conductor_id, ruta_activa, ruta_fecha)
            VALUES (
                $1,
                true,
                (now() AT TIME ZONE 'America/Bogota')::date
            )
            ON CONFLICT (conductor_id) DO UPDATE SET
                ruta_activa = true,
                ruta_fecha = (now() AT TIME ZONE 'America/Bogota')::date,
                updated_at = now()
            RETURNING ruta_activa AS route_active, ruta_fecha::text AS route_date
        `, [conductorId]);
    } else {
        result = await q(`
            UPDATE asistencias.estado_conductores
            SET ruta_activa = false,
                ruta_fecha = NULL,
                updated_at = now()
            WHERE conductor_id = $1
            RETURNING ruta_activa AS route_active, ruta_fecha::text AS route_date
        `, [conductorId]);
    }

    return result[0] || { route_active: false, route_date: null };
});
app.post('/api/locations', { preHandler: [auth, blockGlobalPanelAdmin] }, async (req, reply) => {
    const b = req.body, lat = Number(b?.latitude), lon = Number(b?.longitude);
    if (!Number.isFinite(lat) || !Number.isFinite(lon))
        return reply.code(400).send({ error: 'COORDENADAS_INVALIDAS' });
    if (b.assistanceId) {
        const a = (await q(`SELECT tecnico_id,conductor_id,sede_id FROM asistencias.asistencias WHERE id=$1`, [b.assistanceId]))[0];
        const ok = a && ((req.user.rol === 'ADMIN' && sameId(a.sede_id, req.user.sedeId)) || (req.user.rol === 'TECNICO' && sameId(a.tecnico_id, req.user.id)) || (req.user.rol === 'CONDUCTOR' && sameId(a.conductor_id, req.user.id)) || (req.user.rol === 'GESTOR' && sameId(a.sede_id, req.user.sedeId)));
        if (!ok)
            return reply.code(403).send({ error: 'ASISTENCIA_NO_AUTORIZADA' });
    }
    const r = await q(`INSERT INTO asistencias.gps_posiciones
    (usuario_id,asistencia_id,latitud,longitud,precision_metros,velocidad_kmh,rumbo_grados,registrado_at)
    VALUES($1,$2,$3,$4,$5,$6,$7,now()) RETURNING *`, [req.user.id, b.assistanceId || null, lat, lon, b.accuracy ?? null, b.speed ?? null, b.heading ?? null]);
    return { location: r[0] };
});
app.get('/api/locations/assistance/:id', { preHandler: [auth, blockGlobalPanelAdmin] }, async (req, reply) => {
    const id = req.params.id, a = (await q('SELECT * FROM asistencias.asistencias WHERE id=$1', [id]))[0];
    if (!a)
        return reply.code(404).send({ error: 'ASISTENCIA_NO_ENCONTRADA' });
    const ok = (req.user.rol === 'ADMIN' && (req.user.scope !== 'PANEL' || sameId(a.sede_id, req.user.sedeId))) || (req.user.rol === 'TECNICO' && a.tecnico_id === req.user.id) ||
        (req.user.rol === 'CONDUCTOR' && a.conductor_id === req.user.id) || (req.user.rol === 'GESTOR' && a.sede_id === req.user.sedeId);
    if (!ok)
        return reply.code(403).send({ error: 'NO_AUTORIZADO' });
    return { positions: await q('SELECT * FROM asistencias.gps_posiciones WHERE asistencia_id=$1 ORDER BY registrado_at', [id]) };
});
app.post('/api/lunch/start', { preHandler: [auth, blockGlobalPanelAdmin] }, async (req, reply) => {
    if (req.user.rol !== 'CONDUCTOR')
        return reply.code(403).send({ error: 'PERMISO_DENEGADO' });
    const active = (await q(`SELECT id FROM asistencias.almuerzos WHERE conductor_id=$1 AND fin_at IS NULL ORDER BY inicio_at DESC LIMIT 1`, [req.user.id]))[0];
    if (active)
        return reply.code(409).send({ error: 'ALMUERZO_YA_ACTIVO', lunchId: active.id });
    const r = await q(`INSERT INTO asistencias.almuerzos(conductor_id,inicio_at,observacion) VALUES($1,now(),$2) RETURNING *`, [req.user.id, req.body?.observation || null]);
    return { lunch: r[0], maxMinutes: 60 };
});
app.post('/api/lunch/end', { preHandler: [auth, blockGlobalPanelAdmin] }, async (req, reply) => {
    if (req.user.rol !== 'CONDUCTOR')
        return reply.code(403).send({ error: 'PERMISO_DENEGADO' });
    const r = await q(`UPDATE asistencias.almuerzos SET fin_at=now() WHERE conductor_id=$1 AND fin_at IS NULL RETURNING *`, [req.user.id]);
    if (!r[0])
        return reply.code(404).send({ error: 'ALMUERZO_NO_ACTIVO' });
    return { lunch: r[0] };
});
app.post('/api/activities/admin/start', { preHandler: [auth, blockGlobalPanelAdmin] }, async (req, reply) => {
    const user = req.user;
    const globalAdmin = await isGlobalPanelAdmin(user);
    if (user.scope !== 'PANEL' || String(user.rol || '').toUpperCase() !== 'ADMIN')
        return reply.code(403).send({ error: 'SOLO_ADMINISTRADORES_DEL_PANEL' });
    if (!globalAdmin && !user.sedeId)
        return reply.code(403).send({ error: 'SEDE_NO_ASIGNADA' });

    const b = req.body || {};
    const conductorId = Number(b.conductorId);
    const tipos = ['DISPONIBLE','ALMUERZO','EN_TRASLADO','MANTENIMIENTO_VEHICULO',
      'CARGANDO_DESCARGANDO','TRAMITE_DILIGENCIA','ACTIVIDAD_ADMINISTRATIVA',
      'ESPERANDO_INSTRUCCIONES','OTRA'];
    if (!Number.isSafeInteger(conductorId) || conductorId <= 0 || !tipos.includes(b.type))
        return reply.code(400).send({ error: 'DATOS_DE_ACTIVIDAD_INVALIDOS' });

    const conductor = (await q(`
      SELECT u.id,u.sede_id FROM asistencias.usuarios u
      JOIN asistencias.roles r ON r.id=u.rol_id AND r.codigo='CONDUCTOR'
      WHERE u.id=$1 AND u.activo=TRUE
        AND ($2::bigint IS NULL OR u.sede_id=$2) LIMIT 1
    `, [conductorId, globalAdmin ? null : user.sedeId]))[0];
    if (!conductor)
        return reply.code(403).send({ error: 'CONDUCTOR_FUERA_DE_SEDE_O_INACTIVO' });

    const active = (await q(`
      SELECT id FROM asistencias.actividades_conductores
      WHERE conductor_id=$1 AND fin_at IS NULL
      ORDER BY inicio_at DESC LIMIT 1
    `, [conductorId]))[0];
    if (active)
        return reply.code(409).send({ error: 'ACTIVIDAD_YA_ACTIVA', activityId: active.id });

    const actor = (await q(`
      SELECT id FROM asistencias.usuarios
      WHERE cedula=$1 AND activo=TRUE LIMIT 1
    `, [String(user.username || user.cedula || '')]))[0];

    const result = await q(`
      INSERT INTO asistencias.actividades_conductores
        (conductor_id,sede_id,tipo,descripcion,inicio_at,creado_por)
      VALUES ($1,$2,$3,$4,now(),$5) RETURNING *
    `, [conductor.id, conductor.sede_id, b.type, b.description || null, actor?.id || null]);
    return reply.code(201).send({ activity: result[0] });
});

app.post('/api/activities/admin/:id/end', { preHandler: [auth, blockGlobalPanelAdmin] }, async (req, reply) => {
    const user = req.user;
    const globalAdmin = await isGlobalPanelAdmin(user);
    if (user.scope !== 'PANEL' || String(user.rol || '').toUpperCase() !== 'ADMIN')
        return reply.code(403).send({ error: 'SOLO_ADMINISTRADORES_DEL_PANEL' });
    if (!globalAdmin && !user.sedeId)
        return reply.code(403).send({ error: 'SEDE_NO_ASIGNADA' });

    const activityId = Number(req.params.id);
    if (!Number.isSafeInteger(activityId) || activityId <= 0)
        return reply.code(400).send({ error: 'ID_DE_ACTIVIDAD_INVALIDO' });

    const result = await q(`
      UPDATE asistencias.actividades_conductores a
      SET fin_at=now(),updated_at=now()
      WHERE a.id=$1 AND a.fin_at IS NULL
        AND EXISTS (
          SELECT 1 FROM asistencias.usuarios u
          WHERE u.id=a.conductor_id AND u.activo=TRUE
            AND ($2::bigint IS NULL OR u.sede_id=$2)
        )
      RETURNING a.*
    `, [activityId, globalAdmin ? null : user.sedeId]);

    if (!result[0])
        return reply.code(404).send({ error: 'ACTIVIDAD_NO_ACTIVA_O_FUERA_DE_SEDE' });
    return { activity: result[0] };
});
app.post('/api/activities/start', { preHandler: [auth, blockGlobalPanelAdmin] }, async (req, reply) => {
    if (req.user.rol !== 'CONDUCTOR')
        return reply.code(403).send({ error: 'PERMISO_DENEGADO' });
    const b = req.body, types = ['DISPONIBLE', 'ALMUERZO', 'EN_TRASLADO', 'MANTENIMIENTO_VEHICULO', 'CARGANDO_DESCARGANDO', 'TRAMITE_DILIGENCIA', 'ACTIVIDAD_ADMINISTRATIVA', 'ESPERANDO_INSTRUCCIONES', 'OTRA'];
    if (!types.includes(b?.type))
        return reply.code(400).send({ error: 'TIPO_ACTIVIDAD_INVALIDO' });
    const active = (await q(`SELECT id FROM asistencias.actividades_conductores WHERE conductor_id=$1 AND fin_at IS NULL LIMIT 1`, [req.user.id]))[0];
    if (active)
        return reply.code(409).send({ error: 'ACTIVIDAD_YA_ACTIVA', activityId: active.id });
    const r = await q(`INSERT INTO asistencias.actividades_conductores
    (conductor_id,sede_id,asistencia_id,tipo,descripcion,inicio_at,creado_por,observacion)
    VALUES($1,$2,$3,$4,$5,now(),$1,$6) RETURNING *`, [req.user.id, req.user.sedeId, b.assistanceId || null, b.type, b.description || null, b.observation || null]);
    return { activity: r[0] };
});
app.post('/api/activities/:id/end', { preHandler: [auth, blockGlobalPanelAdmin] }, async (req, reply) => {
    if (req.user.rol !== 'CONDUCTOR')
        return reply.code(403).send({ error: 'PERMISO_DENEGADO' });
    const r = await q(`UPDATE asistencias.actividades_conductores SET fin_at=now(),updated_at=now()
    WHERE id=$1 AND conductor_id=$2 AND fin_at IS NULL RETURNING *`, [req.params.id, req.user.id]);
    if (!r[0])
        return reply.code(404).send({ error: 'ACTIVIDAD_NO_ACTIVA' });
    return { activity: r[0] };
});

// El técnico consulta únicamente unidades físicas activas de una asistencia propia.
app.get('/api/technician/assistances/:id/kit/units', { preHandler: [auth, blockGlobalPanelAdmin] }, async (req, reply) => {
    if (String(req.user?.rol || '').toUpperCase() !== 'TECNICO' || req.user?.authSource !== 'USUARIOS')
        return reply.code(403).send({ error: 'SOLO_TECNICO_AUTORIZADO' });
    const assistanceId = String((req.params as any).id || '');
    if (!assistanceId) return reply.code(400).send({ error: 'ASISTENCIA_INVALIDA' });
    const assistance = (await q(`SELECT id FROM asistencias.asistencias WHERE id=$1 AND tecnico_id=$2 LIMIT 1`, [assistanceId, req.user.id]))[0];
    if (!assistance) return reply.code(404).send({ error: 'ASISTENCIA_NO_ENCONTRADA' });
    const units = await q(`
        SELECT u.id AS unidad_id,u.numero_unidad,u.estado AS unidad_estado,
               COALESCE(NULLIF(btrim(ra.nombre_recurso), ''), i.nombre) AS herramienta,
               p.id AS prestamo_id,p.asistencia_id,p.tecnico_id,p.entregado_at,
               p.recurso_adicional_id
        FROM asistencias.conductor_kit_prestamos p
        JOIN asistencias.conductor_kit_unidades u ON u.id=p.unidad_id
        JOIN asistencias.conductor_kit_items i ON i.id=u.item_id
        LEFT JOIN asistencias.conductor_kit_recursos_adicionales ra ON ra.id=p.recurso_adicional_id
        WHERE p.asistencia_id=$1 AND p.tecnico_id=$2 AND p.estado='ACTIVO'
          AND u.estado='OCUPADA'
          AND NOT EXISTS (
              SELECT 1 FROM asistencias.conductor_kit_recogidas r
              WHERE r.prestamo_id=p.id AND r.estado <> 'RECOGIDA'
          )
        ORDER BY herramienta,u.numero_unidad,u.id
    `, [assistanceId, req.user.id]);
    return { asistencia_id: assistanceId, unidades: units };
});

// KIT OPERATIVO: endpoints administrativos. Las rutas existentes no se modifican.
function kitActorUsuarioPanelId(req: any): number | null {
    const usuario = req.user as any;

    if (usuario?.authSource !== 'USUARIOS_PANEL') {
        return null;
    }

    const id = Number(usuario.id);

    return Number.isSafeInteger(id) && id > 0 ? id : null;
}
async function requireKitAdmin(req, reply) {
    const u = req.user as any;
    if (!['USUARIOS_PANEL','USUARIOS'].includes(u?.authSource) || u?.scope !== 'PANEL' || String(u?.rol || '').toUpperCase() !== 'ADMIN') {
        reply.code(403).send({ error: 'SOLO_ADMINISTRADORES_DEL_PANEL' });
        return false;
    }
    return true;
}
async function kitConductorPermitido(req, reply, conductorId) {
    const u = req.user as any;
    const rows = await q(`
        SELECT x.id, x.sede_id
        FROM asistencias.usuarios x
        JOIN asistencias.roles r ON r.id=x.rol_id
        WHERE x.id=$1 AND x.activo=TRUE AND upper(r.codigo)='CONDUCTOR'
          AND ($2::bigint IS NULL OR x.sede_id=$2)
        LIMIT 1
    `, [conductorId, u.sedeId == null ? null : u.sedeId]);
    if (!rows.length) {
        reply.code(404).send({ error: 'CONDUCTOR_NO_ENCONTRADO_O_FUERA_DE_SEDE' });
        return false;
    }
    return true;
}
// RECOGIDA FISICA KIT: flujo separado del cierre normal de préstamos.
// Una unidad permanece OCUPADA hasta que el conductor confirma su recepción.
app.post('/api/technician/kit/units/:unitId/release', { preHandler: [auth, blockGlobalPanelAdmin] }, async (req, reply) => {
    if (String(req.user?.rol || '').toUpperCase() !== 'TECNICO' || req.user?.authSource !== 'USUARIOS')
        return reply.code(403).send({ error: 'SOLO_TECNICO_AUTORIZADO' });

    const unitId = Number((req.params as any).unitId);
    const b = req.body as any;
    const assistanceId = String(b?.assistance_id || b?.assistanceId || '');
    const lat = Number(b?.latitude ?? b?.latitud);
    const lon = Number(b?.longitude ?? b?.longitud);
    const accuracy = b?.accuracy_m == null ? null : Number(b.accuracy_m);
    if (!Number.isSafeInteger(unitId) || unitId <= 0 || !assistanceId ||
        !Number.isFinite(lat) || lat < -90 || lat > 90 ||
        !Number.isFinite(lon) || lon < -180 || lon > 180 ||
        (accuracy != null && (!Number.isFinite(accuracy) || accuracy < 0)))
        return reply.code(400).send({ error: 'DATOS_LIBERACION_KIT_INVALIDOS' });

    const c = await pool.connect();
    try {
        await c.query('BEGIN');
        const assistance = (await c.query(`
            SELECT id, tecnico_id, conductor_id, estado
            FROM asistencias.asistencias
            WHERE id=$1 FOR UPDATE
        `, [assistanceId])).rows[0];
        if (!assistance || !sameId(assistance.tecnico_id, req.user.id)) {
            await c.query('ROLLBACK');
            return reply.code(403).send({ error: 'ASISTENCIA_NO_AUTORIZADA' });
        }
        if (!['EN_CAMINO','EN_ASISTENCIA'].includes(String(assistance.estado).toUpperCase())) {
            await c.query('ROLLBACK');
            return reply.code(409).send({ error: 'ASISTENCIA_NO_ACTIVA_PARA_LIBERAR_RECURSO' });
        }
        const loan = (await c.query(`
            SELECT p.id AS prestamo_id,p.unidad_id,p.asistencia_id,p.tecnico_id,
                   u.estado AS unidad_estado,i.conductor_id,i.nombre AS herramienta,u.numero_unidad
            FROM asistencias.conductor_kit_prestamos p
            JOIN asistencias.conductor_kit_unidades u ON u.id=p.unidad_id
            JOIN asistencias.conductor_kit_items i ON i.id=u.item_id
            WHERE p.unidad_id=$1 AND p.asistencia_id=$2 AND p.tecnico_id=$3 AND p.estado='ACTIVO'
            FOR UPDATE OF p,u
        `, [unitId, assistanceId, req.user.id])).rows[0];
        if (!loan || loan.unidad_estado !== 'OCUPADA') {
            await c.query('ROLLBACK');
            return reply.code(409).send({ error: 'UNIDAD_NO_ASIGNADA_O_NO_OCUPADA' });
        }
        const existing = (await c.query(`
            SELECT id,estado FROM asistencias.conductor_kit_recogidas
            WHERE prestamo_id=$1 AND estado <> 'RECOGIDA' LIMIT 1 FOR UPDATE
        `, [loan.prestamo_id])).rows[0];
        if (existing) {
            await c.query('ROLLBACK');
            return reply.code(409).send({ error: 'RECOGIDA_YA_REGISTRADA', recogida: existing });
        }
        const task = (await c.query(`
            INSERT INTO asistencias.conductor_kit_recogidas
                (prestamo_id,unidad_id,asistencia_id,tecnico_id,conductor_origen_id,
                 conductor_recogida_id,estado,gps_liberacion_lat,gps_liberacion_lon,gps_liberacion_precision_m,
                 liberado_at,asignado_at,asignado_por_app_id,actualizado_at)
            VALUES ($1,$2,$3,$4,$5,$5,'PENDIENTE',$6,$7,$8,now(),now(),$9,now())
            RETURNING id,estado,liberado_at,conductor_recogida_id
        `, [loan.prestamo_id, unitId, assistanceId, req.user.id, loan.conductor_id, lat, lon, accuracy, req.user.id])).rows[0];

        await c.query(`
            INSERT INTO asistencias.conductor_kit_historial
                (conductor_id,unidad_id,prestamo_id,asistencia_id,actor_usuario_app_id,accion,detalle)
            VALUES ($1,$2,$3,$4,$5,'LIBERACION_PENDIENTE_RECOGIDA',$6::jsonb)
        `, [loan.conductor_id, unitId, loan.prestamo_id, assistanceId, req.user.id,
            JSON.stringify({ recogida_id: task.id, herramienta: loan.herramienta,
                numero_unidad: loan.numero_unidad, latitude: lat, longitude: lon,
                accuracy_m: accuracy })]);
        await c.query('COMMIT');
        publishRealtime('kit-pickup', req.user.sedeId);
        return { ok: true, recogida: task, unidad: { id: unitId, herramienta: loan.herramienta, numero_unidad: loan.numero_unidad }, unidad_sigue_ocupada: true };
    } catch (e) {
        await c.query('ROLLBACK');
        throw e;
    } finally { c.release(); }
});

app.get('/api/admin/kit/recogidas', { preHandler: auth }, async (req, reply) => {
    if (!await requireKitAdmin(req, reply)) return;
    const rows = await q(`
        SELECT r.id,r.estado,r.liberado_at,r.asignado_at,r.en_camino_at,r.recogido_at,
               r.gps_liberacion_lat,r.gps_liberacion_lon,r.gps_recogida_lat,r.gps_recogida_lon,
               r.asistencia_id,r.prestamo_id,r.unidad_id,r.conductor_origen_id,u.numero_unidad,
               i.nombre AS herramienta,
               t.nombre_completo AS tecnico_nombre,
               co.nombre_completo AS conductor_origen_nombre,
               cr.id AS conductor_recogida_id,cr.nombre_completo AS conductor_recogida_nombre,
               a.direccion_tecnico AS punto_recogida,a.estado AS asistencia_estado
        FROM asistencias.conductor_kit_recogidas r
        JOIN asistencias.conductor_kit_unidades u ON u.id=r.unidad_id
        JOIN asistencias.conductor_kit_items i ON i.id=u.item_id
        JOIN asistencias.usuarios t ON t.id=r.tecnico_id
        LEFT JOIN asistencias.usuarios co ON co.id=r.conductor_origen_id
        LEFT JOIN asistencias.usuarios cr ON cr.id=r.conductor_recogida_id
        LEFT JOIN asistencias.asistencias a ON a.id=r.asistencia_id
        WHERE ($1::bigint IS NULL OR t.sede_id=$1)
          AND COALESCE(a.estado, '') NOT IN ('COMPLETADA', 'CANCELADA')
        ORDER BY CASE r.estado WHEN 'PENDIENTE' THEN 0 WHEN 'EN_CAMINO' THEN 1 ELSE 2 END,
                 r.liberado_at DESC LIMIT 500
    `, [req.user.sedeId == null ? null : req.user.sedeId]);
    return { recogidas: rows };
});

// La recogida se asigna automáticamente al conductor de la asistencia original.
// No existe asignación ni reasignación manual desde el panel.

app.get('/api/driver/kit/recogidas', { preHandler: [auth, blockGlobalPanelAdmin] }, async (req, reply) => {
    if (String(req.user?.rol || '').toUpperCase() !== 'CONDUCTOR' || req.user?.authSource !== 'USUARIOS')
        return reply.code(403).send({ error: 'SOLO_CONDUCTOR_AUTORIZADO' });
    const rows = await q(`
        SELECT r.id,r.estado,r.liberado_at,r.asignado_at,r.en_camino_at,
               r.asistencia_id,r.gps_liberacion_lat,r.gps_liberacion_lon,
               u.id AS unidad_id,u.numero_unidad,i.nombre AS herramienta,
               t.nombre_completo AS tecnico_nombre,a.direccion_tecnico AS punto_recogida
        FROM asistencias.conductor_kit_recogidas r
        JOIN asistencias.conductor_kit_unidades u ON u.id=r.unidad_id
        JOIN asistencias.conductor_kit_items i ON i.id=u.item_id
        JOIN asistencias.usuarios t ON t.id=r.tecnico_id
        LEFT JOIN asistencias.asistencias a ON a.id=r.asistencia_id
        WHERE r.conductor_recogida_id=$1 AND r.estado IN ('PENDIENTE','EN_CAMINO')
          AND COALESCE(a.estado, '') NOT IN ('COMPLETADA', 'CANCELADA')
        ORDER BY r.liberado_at ASC
    `, [req.user.id]);
    return { recogidas: rows };
});

app.patch('/api/driver/kit/recogidas/:id/estado', { preHandler: [auth, blockGlobalPanelAdmin] }, async (req, reply) => {
    if (String(req.user?.rol || '').toUpperCase() !== 'CONDUCTOR' || req.user?.authSource !== 'USUARIOS')
        return reply.code(403).send({ error: 'SOLO_CONDUCTOR_AUTORIZADO' });
    const id = Number((req.params as any).id);
    const next = String((req.body as any)?.estado || '').toUpperCase();
    const b = req.body as any;
    const lat = Number(b?.latitude ?? b?.latitud);
    const lon = Number(b?.longitude ?? b?.longitud);
    const accuracy = b?.accuracy_m == null ? null : Number(b.accuracy_m);
    if (!Number.isSafeInteger(id) || id <= 0 || !['EN_CAMINO','RECOGIDA'].includes(next))
        return reply.code(400).send({ error: 'ESTADO_RECOGIDA_INVALIDO' });
    if (next === 'RECOGIDA' && (!Number.isFinite(lat) || lat < -90 || lat > 90 || !Number.isFinite(lon) || lon < -180 || lon > 180))
        return reply.code(400).send({ error: 'GPS_RECOGIDA_OBLIGATORIO' });
    const c = await pool.connect();
    try {
        await c.query('BEGIN');
        const task = (await c.query(`SELECT * FROM asistencias.conductor_kit_recogidas WHERE id=$1 FOR UPDATE`, [id])).rows[0];
        if (!task || !sameId(task.conductor_recogida_id, req.user.id)) {
            await c.query('ROLLBACK'); return reply.code(403).send({ error: 'RECOGIDA_NO_ASIGNADA_A_CONDUCTOR' });
        }
        if (next === 'EN_CAMINO') {
            if (task.estado !== 'PENDIENTE') { await c.query('ROLLBACK'); return reply.code(409).send({ error: 'TRANSICION_RECOGIDA_NO_PERMITIDA' }); }
            const updated=(await c.query(`UPDATE asistencias.conductor_kit_recogidas SET estado='EN_CAMINO',en_camino_at=now(),actualizado_at=now() WHERE id=$1 RETURNING id,estado,en_camino_at`,[id])).rows[0];
            await c.query(`INSERT INTO asistencias.conductor_kit_historial(conductor_id,unidad_id,prestamo_id,asistencia_id,actor_usuario_app_id,accion,detalle) VALUES($1,$2,$3,$4,$5,'CONDUCTOR_EN_CAMINO_RECOGIDA',$6::jsonb)`,[task.conductor_origen_id,task.unidad_id,task.prestamo_id,task.asistencia_id,req.user.id,JSON.stringify({recogida_id:id})]);
            await c.query('COMMIT'); publishRealtime('kit-pickup',req.user.sedeId); return {ok:true,recogida:updated};
        }
        if (task.estado !== 'EN_CAMINO') { await c.query('ROLLBACK'); return reply.code(409).send({ error: 'DEBE_MARCAR_EN_CAMINO_ANTES_DE_RECOGER' }); }
        const loan=(await c.query(`SELECT id,unidad_id,estado FROM asistencias.conductor_kit_prestamos WHERE id=$1 FOR UPDATE`,[task.prestamo_id])).rows[0];
        if (!loan || loan.estado !== 'ACTIVO') { await c.query('ROLLBACK'); return reply.code(409).send({ error: 'PRESTAMO_NO_ACTIVO' }); }
        await c.query(`UPDATE asistencias.conductor_kit_prestamos SET estado='LIBERADO',liberado_at=COALESCE(liberado_at,now()),actualizado_at=now() WHERE id=$1`,[loan.id]);
        const occupied=(await c.query(`SELECT 1 FROM asistencias.conductor_kit_prestamos WHERE unidad_id=$1 AND estado='ACTIVO' LIMIT 1`,[loan.unidad_id])).rows.length>0;
        await c.query(`UPDATE asistencias.conductor_kit_unidades SET estado=$2,actualizado_at=now() WHERE id=$1`,[loan.unidad_id,occupied?'OCUPADA':'DISPONIBLE']);
        const updated=(await c.query(`UPDATE asistencias.conductor_kit_recogidas SET estado='RECOGIDA',recogido_at=now(),gps_recogida_lat=$2,gps_recogida_lon=$3,gps_recogida_precision_m=$4,actualizado_at=now() WHERE id=$1 RETURNING id,estado,recogido_at`,[id,lat,lon,accuracy])).rows[0];
        await c.query(`INSERT INTO asistencias.conductor_kit_historial(conductor_id,unidad_id,prestamo_id,asistencia_id,actor_usuario_app_id,accion,detalle) VALUES($1,$2,$3,$4,$5,'RECURSO_RECOGIDO_FISICAMENTE',$6::jsonb)`,[task.conductor_origen_id,task.unidad_id,task.prestamo_id,task.asistencia_id,req.user.id,JSON.stringify({recogida_id:id,latitude:lat,longitude:lon,accuracy_m:accuracy,unidad_estado_final:occupied?'OCUPADA':'DISPONIBLE'})]);
        await c.query('COMMIT'); publishRealtime('kit-pickup',req.user.sedeId); return {ok:true,recogida:updated,unidad_disponible:!occupied};
    } catch(e) { await c.query('ROLLBACK'); throw e; }
    finally { c.release(); }
});

app.get('/api/admin/kit/estandar', { preHandler: auth }, async (req, reply) => {
    if (!await requireKitAdmin(req, reply)) return;
    const elementos = await q(`SELECT id,nombre,cantidad,activo FROM asistencias.conductor_kit_estandar ORDER BY id`);
    return { elementos };
});
app.put('/api/admin/kit/estandar/:id', { preHandler: auth }, async (req, reply) => {
    if (!await requireKitAdmin(req, reply)) return;
    const id = Number((req.params as any).id);
    const cantidad = Number((req.body as any)?.cantidad);
    const activo = (req.body as any)?.activo;
    if (!Number.isSafeInteger(id) || id <= 0 || !Number.isSafeInteger(cantidad) || cantidad < 1 || cantidad > 100 || typeof activo !== 'boolean')
        return reply.code(400).send({ error: 'DATOS_KIT_ESTANDAR_INVALIDOS' });
    const rows = await q(`UPDATE asistencias.conductor_kit_estandar SET cantidad=$2,activo=$3,actualizado_at=now() WHERE id=$1 RETURNING id,nombre,cantidad,activo`, [id,cantidad,activo]);
    if (!rows.length) return reply.code(404).send({ error: 'ELEMENTO_NO_ENCONTRADO' });
    return { elemento: rows[0] };
});
app.get('/api/admin/kit/conductores/:id', { preHandler: auth }, async (req, reply) => {
    if (!await requireKitAdmin(req, reply)) return;
    const conductorId = Number((req.params as any).id);
    if (!Number.isSafeInteger(conductorId) || conductorId <= 0 || !await kitConductorPermitido(req, reply, conductorId)) return;
    try {
        const resultPromise = pool.query(`
            SELECT i.id AS item_id,i.nombre,
                   COUNT(u.id) FILTER (WHERE u.estado <> 'INACTIVA')::int AS cantidad,
                   COUNT(u.id) FILTER (WHERE u.estado = 'DISPONIBLE')::int AS disponibles,
                   COUNT(u.id) FILTER (WHERE u.estado = 'OCUPADA')::int AS ocupadas
            FROM asistencias.conductor_kit_items i
            LEFT JOIN asistencias.conductor_kit_unidades u ON u.item_id=i.id
            WHERE i.conductor_id=$1
            GROUP BY i.id,i.nombre
            HAVING COUNT(u.id) FILTER (WHERE u.estado <> 'INACTIVA') > 0
            ORDER BY i.id
        `, [conductorId]);

        // Detalle individual de cada unidad y su préstamo activo, sin mezclar KIT de conductores.
        const unidadesPromise = pool.query(`
            SELECT
                u.id AS unidad_id,
                u.numero_unidad,
                u.estado AS unidad_estado,
                i.id AS item_id,
                i.nombre AS herramienta,
                i.conductor_id,
                c.nombre_completo AS conductor_nombre,
                p.id AS prestamo_id,
                p.asistencia_id,
                p.tecnico_id,
                t.nombre_completo AS tecnico_nombre,
                a.estado AS asistencia_estado,
                a.direccion_tecnico AS asistencia_direccion
            FROM asistencias.conductor_kit_items i
            INNER JOIN asistencias.conductor_kit_unidades u ON u.item_id=i.id
            LEFT JOIN asistencias.usuarios c ON c.id=i.conductor_id
            LEFT JOIN LATERAL (
                SELECT pr.id, pr.asistencia_id, pr.tecnico_id
                FROM asistencias.conductor_kit_prestamos pr
                WHERE pr.unidad_id=u.id AND pr.estado='ACTIVO'
                ORDER BY pr.id DESC
                LIMIT 1
            ) p ON true
            LEFT JOIN asistencias.usuarios t ON t.id=p.tecnico_id
            LEFT JOIN asistencias.asistencias a ON a.id=p.asistencia_id
            WHERE i.conductor_id=$1
              AND u.estado <> 'INACTIVA'
            ORDER BY i.nombre, u.numero_unidad, u.id
        `, [conductorId]);

        // Recursos adicionales solicitados desde la APK + recursos de texto libre
        // escritos en la asistencia principal. Esta consulta es de solo lectura:
        // no modifica estados ni participa en el flujo de EN_CAMINO.
        const adicionalesPromise = pool.query(`
            SELECT
                x.id AS asignacion_id,
                x.recurso_adicional_id,
                x.asistencia_id,
                x.nombre_recurso AS herramienta,
                x.cantidad,
                x.estado AS asignacion_estado,
                x.tecnico_id,
                t.nombre_completo AS tecnico_nombre,
                a.estado AS asistencia_estado,
                a.direccion_tecnico AS asistencia_direccion,
                x.creado_at
            FROM asistencias.conductor_kit_recursos_adicionales_asignaciones x
            LEFT JOIN asistencias.usuarios t ON t.id = x.tecnico_id
            LEFT JOIN asistencias.asistencias a ON a.id = x.asistencia_id
            WHERE x.conductor_id = $1
              AND x.estado = 'ACTIVO'
              AND a.estado IN ('ASIGNADA', 'ACCEPTED', 'EN_CAMINO', 'EN_ASISTENCIA')

            UNION ALL

            SELECT
                NULL::bigint AS asignacion_id,
                NULL::bigint AS recurso_adicional_id,
                a.id AS asistencia_id,
                btrim(a.recurso_otro) AS herramienta,
                1::integer AS cantidad,
                'ACTIVO'::varchar AS asignacion_estado,
                a.tecnico_id,
                t.nombre_completo AS tecnico_nombre,
                a.estado AS asistencia_estado,
                a.direccion_tecnico AS asistencia_direccion,
                a.created_at AS creado_at
            FROM asistencias.asistencias a
            LEFT JOIN asistencias.usuarios t ON t.id = a.tecnico_id
            WHERE a.conductor_id = $1
              AND a.estado IN ('EN_CAMINO', 'EN_ASISTENCIA')
              AND a.recurso_otro IS NOT NULL
              AND btrim(a.recurso_otro) <> ''
              AND NOT EXISTS (
                  SELECT 1
                  FROM asistencias.conductor_kit_recursos_adicionales_asignaciones x
                  WHERE x.asistencia_id = a.id
                    AND x.estado = 'ACTIVO'
                    AND upper(btrim(x.nombre_recurso)) = upper(btrim(a.recurso_otro))
              )
            ORDER BY creado_at, asistencia_id
        `, [conductorId]);
        const [result, unidades, adicionales] = await Promise.all([
            resultPromise,
            unidadesPromise,
            adicionalesPromise
        ]);
        // Agrupar herramientas equivalentes sin alterar el detalle de unidades ni préstamos.
        const elementosAgrupados = new Map<string, any>();

        for (const fila of result.rows as any[]) {
            const nombreNormalizado = normalizarNombreKit(fila.nombre);
            const existente = elementosAgrupados.get(nombreNormalizado);

            if (existente) {
                existente.cantidad += Number(fila.cantidad || 0);
                existente.disponibles += Number(fila.disponibles || 0);
                existente.ocupadas += Number(fila.ocupadas || 0);
            } else {
                elementosAgrupados.set(nombreNormalizado, {
                    ...fila,
                    nombre: nombreNormalizado,
                    cantidad: Number(fila.cantidad || 0),
                    disponibles: Number(fila.disponibles || 0),
                    ocupadas: Number(fila.ocupadas || 0)
                });
            }
        }
        /* KIT_CARGA_PARALELA_V1 */

        return {
            conductor_id: conductorId,
            elementos: Array.from(elementosAgrupados.values()),
            unidades: unidades.rows,
            adicionales: adicionales.rows
        };
    } catch (e) {
        req.log.error(e);
        return reply.code(500).send({ error: 'ERROR_CONSULTANDO_KIT' });
    } finally { /* No se reserva un cliente: las consultas usan pool.query. */ }
});

app.post('/api/admin/kit/recursos-adicionales/:id/devolver', { preHandler: auth }, async (req, reply) => {
    if (!await requireKitAdmin(req, reply)) return;
    const id = Number((req.params as any).id);
    if (!Number.isSafeInteger(id) || id <= 0)
        return reply.code(400).send({ error: 'ASIGNACION_INVALIDA' });

    const client = await pool.connect();
    try {
        await client.query('BEGIN');
        const asignacion = (await client.query(`
            SELECT x.id, x.conductor_id, x.recurso_adicional_id, x.asistencia_id,
                   x.nombre_recurso, x.cantidad
            FROM asistencias.conductor_kit_recursos_adicionales_asignaciones x
            JOIN asistencias.usuarios u ON u.id = x.conductor_id
            WHERE x.id = $1 AND x.estado = 'ACTIVO'
              AND ($2::bigint IS NULL OR u.sede_id = $2)
            FOR UPDATE OF x
        `, [id, req.user.sedeId == null ? null : req.user.sedeId])).rows[0];
        if (!asignacion) {
            await client.query('ROLLBACK');
            return reply.code(404).send({ error: 'RECURSO_ADICIONAL_ACTIVO_NO_ENCONTRADO' });
        }
        await client.query(`
            UPDATE asistencias.conductor_kit_recursos_adicionales_asignaciones
            SET estado = 'DEVUELTO', devuelto_at = now(),
                devuelto_por_panel_id = $2, motivo_devolucion = 'DEVOLUCION_MANUAL',
                actualizado_at = now()
            WHERE id = $1
        `, [id, kitActorUsuarioPanelId(req)]);
        await client.query(`
            UPDATE asistencias.conductor_kit_recursos_adicionales r
            SET estado = CASE WHEN NOT EXISTS (
                    SELECT 1 FROM asistencias.conductor_kit_recursos_adicionales_asignaciones x
                    WHERE x.recurso_adicional_id = r.id AND x.estado = 'ACTIVO'
                ) THEN 'CERRADO' ELSE r.estado END,
                cerrado_at = CASE WHEN NOT EXISTS (
                    SELECT 1 FROM asistencias.conductor_kit_recursos_adicionales_asignaciones x
                    WHERE x.recurso_adicional_id = r.id AND x.estado = 'ACTIVO'
                ) THEN COALESCE(r.cerrado_at, now()) ELSE r.cerrado_at END,
                actualizado_at = now()
            WHERE r.id = $1
        `, [asignacion.recurso_adicional_id]);
        await client.query('COMMIT');
        return { ok: true, asignacion_id: id };
    } catch (e) {
        await client.query('ROLLBACK');
        req.log.error(e);
        return reply.code(500).send({ error: 'ERROR_DEVOLVIENDO_RECURSO_ADICIONAL' });
    } finally { client.release(); }
});

function normalizarNombreKit(valor: unknown): string {
    let nombre = String(valor ?? '').normalize('NFKC').trim().replace(/\s+/g, ' ');

    const equivalencias: Array<[RegExp, string]> = [
        [/escalera de extensiÃƒÂ³n/gi, 'Escalera de extensi\u00F3n'],
        [/escalera de extensiÃ³n/gi, 'Escalera de extensi\u00F3n'],
        [/escalera de extensiÃn/gi, 'Escalera de extensi\u00F3n'],
        [/portÃƒÂ¡til/gi, 'Port\u00E1til'],
        [/portÃ¡til/gi, 'Port\u00E1til']
    ];

    for (const [incorrecto, correcto] of equivalencias) {
        nombre = nombre.replace(incorrecto, correcto);
    }

    const clave = nombre.normalize('NFD')
        .replace(/[\u0300-\u036f]/g, '')
        .toLocaleLowerCase('es-CO');

    const catalogo: Record<string, string> = {
        'escalera de extension': 'Escalera de extensi\u00F3n',
        // Variante persistida históricamente como "EXTENSIÃN": al retirar
        // diacríticos queda "extensian", por lo que se incluye como alias.
        'escalera de extensian': 'Escalera de extensi\u00F3n',
        'escalera de extensia n': 'Escalera de extensi\u00F3n',
        'escalera de tijera': 'Escalera de tijera',
        'auxiliar sena': 'Auxiliar SENA',
        'portatil': 'Port\u00E1til',
        'taladro': 'Taladro'
    };

    return catalogo[clave] || nombre;
}
app.post('/api/admin/kit/conductores/:id/unidades', { preHandler: auth }, async (req, reply) => {
    if (!await requireKitAdmin(req, reply)) return;
    const conductorId = Number((req.params as any).id);
    const body = req.body as any || {};
    const nombre = normalizarNombreKit(body.nombre);
    const accion = String(body.accion || '').toUpperCase();
    const cantidad = Number(body.cantidad);
    if (!Number.isSafeInteger(conductorId) || conductorId <= 0 || !nombre || nombre.length > 160 ||
        !['AGREGAR','RETIRAR'].includes(accion) || !Number.isSafeInteger(cantidad) || cantidad < 1 || cantidad > 100)
        return reply.code(400).send({ error: 'DATOS_AJUSTE_INVALIDOS' });
    if (!await kitConductorPermitido(req, reply, conductorId)) return;
    const client = await pool.connect();
    try {
        await client.query('BEGIN');
        let item = (await client.query(`SELECT id FROM asistencias.conductor_kit_items WHERE conductor_id=$1 AND nombre=$2 FOR UPDATE`,[conductorId,nombre])).rows[0];
        if (!item && accion === 'AGREGAR') {
            item = (await client.query(`
                INSERT INTO asistencias.conductor_kit_items(conductor_id,nombre)
                VALUES($1,$2)
                ON CONFLICT (conductor_id,nombre)
                DO UPDATE SET nombre=EXCLUDED.nombre
                RETURNING id
            `,[conductorId,nombre])).rows[0];
        }
        if (!item) { await client.query('ROLLBACK'); return reply.code(404).send({ error: 'HERRAMIENTA_NO_ASIGNADA' }); }
        if (accion === 'AGREGAR') {
            const max = (await client.query(`SELECT COALESCE(MAX(numero_unidad),0)::int AS n FROM asistencias.conductor_kit_unidades WHERE item_id=$1`,[item.id])).rows[0].n;
            const numerosUnidad = Array.from(
    { length: cantidad },
    (_, indice) => Number(max) + indice + 1
);

const added = await client.query(`
    INSERT INTO asistencias.conductor_kit_unidades(item_id,numero_unidad)
    SELECT $1::bigint, unidad.numero
    FROM unnest($2::integer[]) AS unidad(numero)
    RETURNING id
`, [item.id, numerosUnidad]);
            await client.query(`
                INSERT INTO asistencias.conductor_kit_historial(conductor_id,actor_usuario_panel_id,accion,detalle)
                VALUES($1,$2,'AJUSTE_AGREGA',jsonb_build_object('herramienta',$3::text,'cantidad',$4::integer))
            `,[conductorId,kitActorUsuarioPanelId(req),nombre,added.rowCount]);
        } else {
            const units = await client.query(`
                SELECT id FROM asistencias.conductor_kit_unidades
                WHERE item_id=$1 AND estado='DISPONIBLE'
                ORDER BY numero_unidad DESC LIMIT $2 FOR UPDATE
            `,[item.id,cantidad]);
            if (units.rows.length < cantidad) {
                await client.query('ROLLBACK');
                return reply.code(409).send({ error: 'UNIDADES_DISPONIBLES_INSUFICIENTES', disponibles: units.rows.length });
            }
            const ids = units.rows.map(x=>x.id);
            await client.query(`UPDATE asistencias.conductor_kit_unidades SET estado='INACTIVA',actualizado_at=now() WHERE id=ANY($1::bigint[])`,[ids]);
            await client.query(`
                INSERT INTO asistencias.conductor_kit_historial(conductor_id,actor_usuario_panel_id,accion,detalle)
                VALUES($1,$2,'AJUSTE_RETIRA',jsonb_build_object('herramienta',$3::text,'cantidad',$4::integer,'unidades',$5::bigint[]))
            `,[conductorId,kitActorUsuarioPanelId(req),nombre,cantidad,ids]);
        }
        await client.query('COMMIT');
        return { ok:true };
    } catch (e) {
        await client.query('ROLLBACK'); req.log.error(e);
        return reply.code(500).send({ error:'ERROR_AJUSTANDO_KIT' });
    } finally { client.release(); }
});
app.get('/api/admin/kit/solicitudes', { preHandler: auth }, async (req, reply) => {
    if (!await requireKitAdmin(req, reply)) return;
    const rows = await q(`
        SELECT s.id,s.conductor_id,s.tecnico_id,s.asistencia_id,s.nombre_herramienta,s.estado,
               s.cantidad_autorizada,s.observacion,s.creado_at,
               uc.nombre_completo AS conductor_nombre,ut.nombre_completo AS tecnico_nombre
        FROM asistencias.conductor_kit_solicitudes s
        JOIN asistencias.usuarios uc ON uc.id=s.conductor_id
        JOIN asistencias.usuarios ut ON ut.id=s.tecnico_id
        WHERE ($1::bigint IS NULL OR uc.sede_id=$1)
        ORDER BY CASE WHEN s.estado='PENDIENTE' THEN 0 ELSE 1 END,s.creado_at DESC
        LIMIT 300
    `,[req.user.sedeId == null ? null : req.user.sedeId]);
    return { solicitudes: rows };
});
app.patch('/api/admin/kit/solicitudes/:id', { preHandler: auth }, async (req, reply) => {
    if (!await requireKitAdmin(req, reply)) return;
    const id = Number((req.params as any).id);
    const body = req.body as any || {};
    const estado = String(body.estado || '').toUpperCase();
    const cantidad = Number(body.cantidad);
    if (!Number.isSafeInteger(id) || id<=0 || !['AUTORIZADA','RECHAZADA'].includes(estado) ||
        (estado==='AUTORIZADA' && (!Number.isSafeInteger(cantidad)||cantidad<1||cantidad>100)))
        return reply.code(400).send({error:'DATOS_SOLICITUD_INVALIDOS'});
    const client = await pool.connect();
    try {
        await client.query('BEGIN');
        const s = (await client.query(`
            SELECT s.* FROM asistencias.conductor_kit_solicitudes s
            JOIN asistencias.usuarios u ON u.id=s.conductor_id
            WHERE s.id=$1 AND s.estado='PENDIENTE'
              AND ($2::bigint IS NULL OR u.sede_id=$2)
            FOR UPDATE
        `,[id,req.user.sedeId == null ? null : req.user.sedeId])).rows[0];
        if (!s) { await client.query('ROLLBACK'); return reply.code(404).send({error:'SOLICITUD_PENDIENTE_NO_ENCONTRADA'}); }
        await client.query(`
            UPDATE asistencias.conductor_kit_solicitudes
            SET estado=$2,cantidad_autorizada=$3,autorizado_por_panel_id=$4,
                autorizado_at=now(),actualizado_at=now(),observacion=COALESCE($5,observacion)
            WHERE id=$1
        `,[id,estado,estado==='AUTORIZADA'?cantidad:null,kitActorUsuarioPanelId(req),body.observacion?String(body.observacion).slice(0,1000):null]);
        if (estado==='AUTORIZADA') {
            const nombreHerramienta = normalizarNombreKit(s.nombre_herramienta);
            const item = (await client.query(`
                INSERT INTO asistencias.conductor_kit_items(conductor_id,nombre)
                VALUES($1,$2) ON CONFLICT(conductor_id,nombre) DO UPDATE SET nombre=EXCLUDED.nombre

                RETURNING id
            `,[s.conductor_id,nombreHerramienta])).rows[0];
            const max = (await client.query(`SELECT COALESCE(MAX(numero_unidad),0)::int AS n FROM asistencias.conductor_kit_unidades WHERE item_id=$1`,[item.id])).rows[0].n;
            const units = await client.query(`
                INSERT INTO asistencias.conductor_kit_unidades(item_id,numero_unidad)
                SELECT $1,generate_series($2::int+1,$3::int) RETURNING id
            `,[item.id,max,max+cantidad]);
            await client.query(`
                INSERT INTO asistencias.conductor_kit_historial(conductor_id,solicitud_id,actor_usuario_panel_id,accion,detalle)
                VALUES($1,$2,$3,'SOLICITUD_AUTORIZADA',jsonb_build_object('herramienta',$4::text,'cantidad',$5::integer,'unidades',$6::integer))
            `,[s.conductor_id,id,kitActorUsuarioPanelId(req),nombreHerramienta,cantidad,units.rowCount]);
        } else {
            await client.query(`
                INSERT INTO asistencias.conductor_kit_historial(conductor_id,solicitud_id,actor_usuario_panel_id,accion,detalle)
                VALUES($1,$2,$3,'SOLICITUD_RECHAZADA',jsonb_build_object('herramienta',$4::text))
            `,[s.conductor_id,id,kitActorUsuarioPanelId(req),s.nombre_herramienta]);
        }
        await client.query('COMMIT');
        return {ok:true};
    } catch(e) {
        await client.query('ROLLBACK'); req.log.error(e);
        return reply.code(500).send({error:'ERROR_PROCESANDO_SOLICITUD'});
    } finally { client.release(); }
});
app.get('/api/admin/kit/historial', { preHandler: auth }, async (req, reply) => {
    if (!await requireKitAdmin(req, reply)) return;
    const rows = await q(`
        SELECT h.id,h.conductor_id,u.nombre_completo AS conductor_nombre,h.accion,h.detalle,h.creado_at
        FROM asistencias.conductor_kit_historial h
        JOIN asistencias.usuarios u ON u.id=h.conductor_id
        WHERE ($1::bigint IS NULL OR u.sede_id=$1)
        ORDER BY h.creado_at DESC LIMIT 300
    `,[req.user.sedeId == null ? null : req.user.sedeId]);
    return { historial: rows };
});

app.get('/api/usuarios', { preHandler: auth }, async (req, reply) => {
    const user = req.user;
    const globalAdmin = await isGlobalPanelAdmin(user);
    if (user.scope !== 'PANEL' || String(user.rol || '').toUpperCase() !== 'ADMIN')
        return reply.code(403).send({ error: 'SOLO_ADMINISTRADORES_DEL_PANEL' });
    if (!globalAdmin && !user.sedeId)
        return reply.code(403).send({ error: 'SEDE_NO_ASIGNADA' });
    const usuarios = await q(`
    SELECT u.id,u.cedula,u.nombre_completo,u.telefono,u.rol_id,
           r.codigo AS rol_codigo,r.nombre AS rol_nombre,
           u.sede_id,s.nombre AS sede_nombre,u.activo,u.created_at,u.updated_at
    FROM asistencias.usuarios u
    JOIN asistencias.roles r ON r.id=u.rol_id
    LEFT JOIN asistencias.sedes s ON s.id=u.sede_id
    WHERE ($1::bigint IS NULL OR u.sede_id=$1)
    ORDER BY u.nombre_completo
  `, [globalAdmin ? null : user.sedeId]);
    return { usuarios };
});
app.post('/api/usuarios', { preHandler: auth }, async (req, reply) => {
    const user = req.user;
    const globalAdmin = await isGlobalPanelAdmin(user);

    if (user.scope !== 'PANEL' || String(user.rol || '').toUpperCase() !== 'ADMIN')
        return reply.code(403).send({ error: 'SOLO_ADMINISTRADORES_DEL_PANEL' });

    const body = req.body || {};

    if (!globalAdmin && !user.sedeId)
        return reply.code(403).send({ error: 'SEDE_NO_ASIGNADA' });

    if (globalAdmin && (body.sede_id === undefined || body.sede_id === null || String(body.sede_id).trim() === ''))
        return reply.code(400).send({ error: 'SEDE_REQUERIDA' });

    const cedula = String(body.cedula || '').trim();
    const nombre = String(body.nombre_completo || '').trim();
    const password = cedula;
    const telefono = String(body.telefono || '').trim();
    const rolId = Number(body.rol_id);
    const sedeId = Number(globalAdmin ? body.sede_id : user.sedeId);

    if (!cedula || !nombre || !password)
        return reply.code(400).send({ error: 'CEDULA_NOMBRE_Y_PASSWORD_OBLIGATORIOS' });

    if (![1, 3, 4].includes(rolId))
        return reply.code(400).send({ error: 'ROL_INVALIDO' });

    if (sedeId !== null && (!Number.isSafeInteger(sedeId) || sedeId <= 0))
        return reply.code(400).send({ error: 'SEDE_INVALIDA' });

    const rolesActivos = await q(`
        SELECT id, codigo
        FROM asistencias.roles
        WHERE id = $1
          AND activo = TRUE
          AND codigo IN ('ADMIN', 'TECNICO', 'CONDUCTOR')
    `, [rolId]);

    if (!rolesActivos.length)
        return reply.code(400).send({ error: 'ROL_INACTIVO_O_INVALIDO' });

    const rolCodigo = String(rolesActivos[0].codigo || '').trim().toUpperCase();
    if (['TECNICO', 'CONDUCTOR'].includes(rolCodigo) && !telefono)
        return reply.code(400).send({ error: 'TELEFONO_OBLIGATORIO_PARA_TECNICO_Y_CONDUCTOR' });

    if (sedeId !== null) {
        const sedesActivas = await q(`
            SELECT id
            FROM asistencias.sedes
            WHERE id = $1 AND activa = TRUE
        `, [sedeId]);

        if (!sedesActivas.length)
            return reply.code(400).send({ error: 'SEDE_INACTIVA_O_INEXISTENTE' });
    }

    const client = await pool.connect();
    let transaccionActiva = false;

    try {
        await client.query('BEGIN');
        transaccionActiva = true;

        const existentes = await client.query(`
            SELECT id, activo
            FROM asistencias.usuarios
            WHERE cedula = $1
            LIMIT 1
            FOR UPDATE
        `, [cedula]);

        if (existentes.rows.length) {
            const existente = existentes.rows[0];

            if (existente.activo === true || String(existente.activo).toLowerCase() === 'true') {
                await client.query('ROLLBACK');
                transaccionActiva = false;
                return reply.code(409).send({ error: 'CEDULA_YA_EXISTE' });
            }

            const passwordHash = await bcrypt.hash(password, 10);

            const reactivados = await client.query(`
                UPDATE asistencias.usuarios
                SET nombre_completo = $1,
                    telefono = $2,
                    rol_id = $3,
                    sede_id = $4,
                    password_hash = $5,
                    debe_cambiar_password = TRUE,
                    activo = TRUE,
                    updated_at = NOW()
                WHERE id = $6 AND activo = FALSE
                RETURNING id, cedula, nombre_completo, telefono, rol_id,
                          sede_id, activo, created_at, updated_at
            `, [nombre, telefono, rolId, sedeId, passwordHash, existente.id]);

            if (!reactivados.rows.length) {
                await client.query('ROLLBACK');
                transaccionActiva = false;
                return reply.code(409).send({ error: 'CEDULA_YA_EXISTE' });
            }

            if (rolCodigo === 'CONDUCTOR') {
                await ensureConductorKitInicial(client, reactivados.rows[0].id);
            }

            await client.query('COMMIT');
            transaccionActiva = false;

            return reply.code(200).send({
                ok: true,
                accion: 'REACTIVADO',
                usuario: reactivados.rows[0]
            });
        }

        const passwordHash = await bcrypt.hash(password, 10);

        const nuevos = await client.query(`
            INSERT INTO asistencias.usuarios
                (cedula, nombre_completo, telefono, rol_id, password_hash,
                 activo, created_at, updated_at, sede_id, debe_cambiar_password)
            VALUES ($1, $2, $3, $4, $5, TRUE, NOW(), NOW(), $6, TRUE)
            RETURNING id, cedula, nombre_completo, telefono, rol_id,
                      sede_id, activo, created_at, updated_at
        `, [cedula, nombre, telefono, rolId, passwordHash, sedeId]);

        if (rolCodigo === 'CONDUCTOR') {
            await ensureConductorKitInicial(client, nuevos.rows[0].id);
        }

        await client.query('COMMIT');
        transaccionActiva = false;

        return reply.code(201).send({
            ok: true,
            usuario: nuevos.rows[0]
        });
    } catch (e) {
        if (transaccionActiva) {
            await client.query('ROLLBACK').catch(() => undefined);
        }

        if (e?.code === '23505')
            return reply.code(409).send({ error: 'CEDULA_YA_EXISTE' });

        req.log.error({ code: e?.code }, 'Error al crear o reactivar usuario');
        throw e;
    } finally {
        client.release();
    }
});
app.put('/api/usuarios/:id', { preHandler: auth }, async (req: any, reply: any) => {
    const user = req.user;
    const globalAdmin = await isGlobalPanelAdmin(user);
    if (user.scope !== 'PANEL' || String(user.rol || '').toUpperCase() !== 'ADMIN')
        return reply.code(403).send({ error: 'SOLO_ADMINISTRADORES_DEL_PANEL' });
    if (!globalAdmin && !user.sedeId)
        return reply.code(403).send({ error: 'SEDE_NO_ASIGNADA' });

    const id = String(req.params.id || '').trim();
    if (!/^\d+$/.test(id) || !Number.isSafeInteger(Number(id)) || Number(id) <= 0)
        return reply.code(400).send({ error: 'ID_USUARIO_INVALIDO' });

    const body = req.body || {};
    const cedula = String(body.cedula || '').trim();
    const nombre = String(body.nombre_completo || '').trim();
    const telefono = String(body.telefono || '').trim();
    if (!cedula || !nombre)
        return reply.code(400).send({ error: 'CEDULA_Y_NOMBRE_REQUERIDOS' });
    if (cedula.length > 40 || nombre.length > 160 || telefono.length > 40)
        return reply.code(400).send({ error: 'DATOS_USUARIO_DEMASIADO_LARGOS' });

    const scopeRows = await q(
        `SELECT id FROM asistencias.usuarios
         WHERE id=$1 AND ($2::bigint IS NULL OR sede_id=$2) AND activo=TRUE LIMIT 1`,
        [id, globalAdmin ? null : user.sedeId]
    );
    if (!scopeRows.length)
        return reply.code(404).send({ error: 'USUARIO_NO_ENCONTRADO' });

    const duplicate = await q(
        `SELECT id FROM asistencias.usuarios WHERE cedula=$1 AND id<>$2 LIMIT 1`,
        [cedula, id]
    );
    if (duplicate.length)
        return reply.code(409).send({ error: 'CEDULA_YA_EXISTE' });

    const updated = await q(
        `UPDATE asistencias.usuarios
         SET cedula=$1, nombre_completo=$2, telefono=$3, updated_at=NOW()
         WHERE id=$4 AND activo=TRUE
         RETURNING id,cedula,nombre_completo,telefono,rol_id,sede_id,activo,updated_at`,
        [cedula, nombre, telefono || null, id]
    );
    if (!updated.length)
        return reply.code(404).send({ error: 'USUARIO_NO_ENCONTRADO' });
    authValidationCache.delete(`user:${id}`);
    return { ok: true, usuario: updated[0] };
});

app.post('/api/usuarios/:id/restablecer-password', { preHandler: auth }, async (req: any, reply: any) => {
    const user = req.user;
    const globalAdmin = await isGlobalPanelAdmin(user);
    if (user.scope !== 'PANEL' || String(user.rol || '').toUpperCase() !== 'ADMIN')
        return reply.code(403).send({ error: 'SOLO_ADMINISTRADORES_DEL_PANEL' });
    if (!globalAdmin && !user.sedeId)
        return reply.code(403).send({ error: 'SEDE_NO_ASIGNADA' });

    const id = String(req.params.id || '').trim();
    if (!/^\d+$/.test(id) || !Number.isSafeInteger(Number(id)) || Number(id) <= 0)
        return reply.code(400).send({ error: 'ID_USUARIO_INVALIDO' });

    const password = String(req.body?.password || '');
    if (password.length < 8 || password.length > 128)
        return reply.code(400).send({ error: 'PASSWORD_TEMPORAL_INVALIDA_MINIMO_8_CARACTERES' });

    const scopeRows = await q(
        `SELECT id FROM asistencias.usuarios
         WHERE id=$1 AND ($2::bigint IS NULL OR sede_id=$2) AND activo=TRUE LIMIT 1`,
        [id, globalAdmin ? null : user.sedeId]
    );
    if (!scopeRows.length)
        return reply.code(404).send({ error: 'USUARIO_NO_ENCONTRADO' });

    const passwordHash = await bcrypt.hash(password, 10);
    const updated = await q(
        `UPDATE asistencias.usuarios
         SET password_hash=$1, debe_cambiar_password=TRUE, updated_at=NOW()
         WHERE id=$2 AND activo=TRUE
         RETURNING id`,
        [passwordHash, id]
    );
    if (!updated.length)
        return reply.code(404).send({ error: 'USUARIO_NO_ENCONTRADO' });
    authValidationCache.delete(`user:${id}`);
    return { ok: true, debeCambiarPassword: true };
});

app.delete('/api/usuarios/:id', { preHandler: auth }, async (req, reply) => {
    const user = req.user;

    if (user.scope !== 'PANEL' || !['ADMIN', 'ADMINISTRADOR'].includes(String(user.rol || '').trim().toUpperCase())) {
        return reply.code(403).send({ error: 'SOLO_ADMINISTRADORES_DEL_PANEL' });
    }

    const id = String(req.params.id || '').trim();
    if (!/^\d+$/.test(id) || !Number.isSafeInteger(Number(id)) || Number(id) <= 0) {
        return reply.code(400).send({ error: 'ID_USUARIO_INVALIDO' });
    }

    const client = await pool.connect();

    try {
        await client.query('BEGIN');

        const resultado = await client.query(`
            UPDATE asistencias.usuarios
            SET activo = FALSE,
                updated_at = NOW()
            WHERE id = $1
            RETURNING id, cedula, nombre_completo, sede_id, activo
        `, [id]);

        if (!resultado.rows.length) {
            await client.query('ROLLBACK');
            return reply.code(404).send({ error: 'USUARIO_NO_ENCONTRADO' });
        }

        await client.query('COMMIT');

        return {
            ok: true,
            accion: 'DESACTIVADO',
            usuario: resultado.rows[0]
        };
    } catch (e) {
        await client.query('ROLLBACK').catch(() => undefined);
        req.log.error({ usuarioId: id, code: e?.code }, 'Error al desactivar usuario');
        throw e;
    } finally {
        client.release();
    }
});
app.get('/api/historial', { preHandler: auth }, async (req, reply) => {
    const user = req.user as any;

    if (user?.scope !== 'PANEL' || String(user?.rol || '').toUpperCase() !== 'ADMIN') {
        return reply.code(403).send({ error: 'SOLO_ADMINISTRADORES_DEL_PANEL' });
    }

    const globalAdmin = await isGlobalPanelAdmin(user);

    if (!globalAdmin && !user.sedeId) {
        return reply.code(403).send({ error: 'SEDE_NO_ASIGNADA' });
    }

    const filtros = (req.query || {}) as any;
    const desde = String(filtros.desde || '').trim();
    const hasta = String(filtros.hasta || '').trim();
    const accion = String(filtros.accion || '').trim();
    const usuarioId = String(filtros.usuario_id || '').trim();
    const asistenciaId = String(filtros.asistencia_id || '').trim();
    const busqueda = String(filtros.q || '').trim();

    const fechaValida = (fecha: string) =>
        !fecha || (/^\d{4}-\d{2}-\d{2}$/.test(fecha) &&
        !Number.isNaN(Date.parse(fecha + 'T00:00:00Z')) &&
        new Date(fecha + 'T00:00:00Z').toISOString().slice(0, 10) === fecha);

    if (!fechaValida(desde) || !fechaValida(hasta)) {
        return reply.code(400).send({ error: 'FECHA_INVALIDA', detalle: 'Use el formato AAAA-MM-DD.' });
    }

    if (desde && hasta && desde > hasta) {
        return reply.code(400).send({ error: 'RANGO_DE_FECHAS_INVALIDO' });
    }

    if (usuarioId && !/^\d+$/.test(usuarioId)) {
        return reply.code(400).send({ error: 'USUARIO_ID_INVALIDO' });
    }

    if (asistenciaId && !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(asistenciaId)) {
        return reply.code(400).send({ error: 'ASISTENCIA_ID_INVALIDO' });
    }

    const condiciones: string[] = [];
    const valores: any[] = [];

    const agregar = (condicion: string, valor: any) => {
        valores.push(valor);
        condiciones.push(condicion.replace('?', `$${valores.length}`));
    };

    if (!globalAdmin) {
        agregar('a.sede_id = ?', user.sedeId);
    }

    if (desde) {
        agregar('h.creado_at >= ?::date', desde);
    }

    if (hasta) {
        agregar("h.creado_at < (?::date + INTERVAL '1 day')", hasta);
    }

    if (accion) {
        agregar('h.accion ILIKE ?', `%${accion}%`);
    }

    if (usuarioId) {
        agregar('h.usuario_id = ?::bigint', usuarioId);
    }

    if (asistenciaId) {
        agregar('h.asistencia_id = ?::uuid', asistenciaId);
    }

    if (busqueda) {
        agregar(
            "(h.accion ILIKE ? OR COALESCE(h.estado_anterior, '') ILIKE ? OR COALESCE(h.estado_nuevo, '') ILIKE ? OR COALESCE(h.detalle::text, '') ILIKE ? OR COALESCE(u.nombre_completo, '') ILIKE ? OR COALESCE(up.nombre_completo, '') ILIKE ? OR h.asistencia_id::text ILIKE ?)",
            `%${busqueda}%`
        );
        const p = `$${valores.length}`;
        condiciones[condiciones.length - 1] =
            "(h.accion ILIKE " + p +
            " OR COALESCE(h.estado_anterior, '') ILIKE " + p +
            " OR COALESCE(h.estado_nuevo, '') ILIKE " + p +
            " OR COALESCE(h.detalle::text, '') ILIKE " + p +
            " OR COALESCE(u.nombre_completo, '') ILIKE " + p +
            " OR COALESCE(up.nombre_completo, '') ILIKE " + p +
            " OR h.asistencia_id::text ILIKE " + p + ")";
    }

    const limiteSolicitado = Number(filtros.limit || 200);
    const limite = Number.isFinite(limiteSolicitado)
        ? Math.min(500, Math.max(1, Math.floor(limiteSolicitado)))
        : 200;

    valores.push(limite);

    const sql = `
        SELECT
            h.id,
            h.asistencia_id,
            h.usuario_id,
            COALESCE(up.nombre_completo, u.nombre_completo, 'Usuario ID ' || h.usuario_id::text) AS usuario_nombre,
            h.accion,
            h.estado_anterior,
            h.estado_nuevo,
            h.detalle,
            h.creado_at AS created_at,
            t.nombre_completo AS tecnico_nombre,
            c.nombre_completo AS conductor_nombre,
            r.nombre AS recurso_nombre, a.direccion_tecnico AS direccion_tecnico
        FROM asistencias.historial_asistencias h
        INNER JOIN asistencias.asistencias a ON a.id = h.asistencia_id
        LEFT JOIN asistencias.usuarios u ON u.id = h.usuario_id
        LEFT JOIN asistencias.usuarios_panel up ON up.id = h.usuario_id
        LEFT JOIN asistencias.usuarios t ON t.id = a.tecnico_id
        LEFT JOIN asistencias.usuarios c ON c.id = a.conductor_id
        LEFT JOIN asistencias.recursos r ON r.id = a.recurso_id
        ${condiciones.length ? 'WHERE ' + condiciones.join(' AND ') : ''}
        ORDER BY h.creado_at DESC, h.id DESC
        LIMIT $${valores.length}
    `;

    const registros = await q(sql, valores);
    return registros;
});

// GET_REPORTS_IMPLEMENTATION_V1
function reportDateValid(value: string) {
    return /^\d{4}-\d{2}-\d{2}$/.test(value) &&
        !Number.isNaN(Date.parse(value + 'T00:00:00Z')) &&
        new Date(value + 'T00:00:00Z').toISOString().slice(0, 10) === value;
}

async function buildReportsData(user: any, desde: string, hasta: string, conductorId: string) {
    const globalAdmin = await isGlobalPanelAdmin(user);

    if (!globalAdmin && !user.sedeId) {
        throw Object.assign(new Error('SEDE_NO_ASIGNADA'), { statusCode: 403 });
    }

    const values: any[] = [desde, hasta];
    const conditions = [
        "(COALESCE(a.solicitada_at,a.created_at) AT TIME ZONE 'America/Bogota')::date BETWEEN $1::date AND $2::date"
    ];

    if (!globalAdmin) {
        values.push(user.sedeId);
        conditions.push(`a.sede_id=$${values.length}`);
    }

    if (conductorId) {
        if (!/^\d+$/.test(conductorId)) {
            throw Object.assign(new Error('CONDUCTOR_ID_INVALIDO'), { statusCode: 400 });
        }
        values.push(Number(conductorId));
        conditions.push(`a.conductor_id=$${values.length}`);
    }

    const assistances = await q(`
        SELECT
            a.id,
            a.estado,
            a.sede_id,
            s.nombre AS sede_nombre,
            a.conductor_id,
            c.nombre_completo AS conductor_nombre,
            a.recurso_id,
            r.nombre AS recurso_nombre,
            a.created_at,
            a.solicitada_at,
            COALESCE(a.asignada_at, ev.asignada_at) AS asignada_at,
            COALESCE(a.aceptada_at, ev.aceptada_at) AS aceptada_at,
            COALESCE(a.en_camino_at, ev.en_camino_at) AS en_camino_at,
            COALESCE(a.en_asistencia_at, ev.en_asistencia_at) AS en_asistencia_at,
            COALESCE(a.completada_at, ev.completada_at) AS completada_at
        FROM asistencias.asistencias a
        LEFT JOIN asistencias.sedes s ON s.id=a.sede_id
        LEFT JOIN asistencias.usuarios c ON c.id=a.conductor_id
        LEFT JOIN asistencias.recursos r ON r.id=a.recurso_id
        LEFT JOIN LATERAL (
            SELECT
                MAX(h.creado_at) FILTER (
                    WHERE h.accion IN ('ESCALERA_ASIGNADA','ESCALERA_REASIGNADA')
                    AND CASE
                        WHEN h.detalle->>'conductor_nuevo_id' ~ '^[0-9]+$'
                        THEN (h.detalle->>'conductor_nuevo_id')::bigint
                        ELSE NULL
                    END = a.conductor_id
                ) AS asignada_at,
                MIN(h.creado_at) FILTER (
                    WHERE h.accion IN (
                        'CAMBIO_ESTADO_ACCEPTED',
                        'CONDUCTOR_CAMBIO_ESTADO_ACCEPTED',
                        'CAMBIO_ESTADO_ASIGNADA'
                    )
                ) AS aceptada_at,
                MIN(h.creado_at) FILTER (
                    WHERE h.accion IN (
                        'CAMBIO_ESTADO_EN_CAMINO',
                        'CONDUCTOR_CAMBIO_ESTADO_EN_CAMINO'
                    )
                ) AS en_camino_at,
                MIN(h.creado_at) FILTER (
                    WHERE h.accion IN (
                        'CAMBIO_ESTADO_EN_ASISTENCIA',
                        'CONDUCTOR_CAMBIO_ESTADO_EN_ASISTENCIA'
                    )
                ) AS en_asistencia_at,
                MIN(h.creado_at) FILTER (
                    WHERE h.accion IN (
                        'CAMBIO_ESTADO_COMPLETADA',
                        'CONDUCTOR_CAMBIO_ESTADO_COMPLETADA'
                    )
                ) AS completada_at
            FROM asistencias.historial_asistencias h
            WHERE h.asistencia_id=a.id
        ) ev ON TRUE
        WHERE ${conditions.join(' AND ')}
        ORDER BY COALESCE(a.solicitada_at,a.created_at) DESC
    `, values);

    const gpsValues: any[] = [desde, hasta];
    const gpsConditions = [
        "(gp.registrado_at AT TIME ZONE 'America/Bogota')::date BETWEEN $1::date AND $2::date",
        "u.activo=TRUE",
        "UPPER(r.codigo)='CONDUCTOR'"
    ];

    if (!globalAdmin) {
        gpsValues.push(user.sedeId);
        gpsConditions.push(`u.sede_id=$${gpsValues.length}`);
    }

    if (conductorId) {
        gpsValues.push(Number(conductorId));
        gpsConditions.push(`u.id=$${gpsValues.length}`);
    }

    const gps = await q(`
        SELECT
            u.id AS conductor_id,
            u.nombre_completo AS conductor_nombre,
            gp.latitud,
            gp.longitud,
            gp.precision_metros,
            gp.velocidad_kmh,
            gp.registrado_at
        FROM asistencias.gps_posiciones gp
        INNER JOIN asistencias.usuarios u ON u.id=gp.usuario_id
        INNER JOIN asistencias.roles r ON r.id=u.rol_id
        WHERE ${gpsConditions.join(' AND ')}
        ORDER BY u.id,gp.registrado_at
    `, gpsValues);

    const earthRadius = 6371;
    const radians = (v: number) => v * Math.PI / 180;

    const distanceKm = (a: any, b: any) => {
        const dLat = radians(Number(b.latitud) - Number(a.latitud));
        const dLon = radians(Number(b.longitud) - Number(a.longitud));
        const lat1 = radians(Number(a.latitud));
        const lat2 = radians(Number(b.latitud));
        const h = Math.sin(dLat / 2) ** 2 +
            Math.cos(lat1) * Math.cos(lat2) * Math.sin(dLon / 2) ** 2;
        return 2 * earthRadius * Math.asin(Math.sqrt(Math.min(1, h)));
    };

    const gpsByDriver = new Map<number, any>();

    for (const point of gps) {
        const id = Number(point.conductor_id);
        if (!gpsByDriver.has(id)) {
            gpsByDriver.set(id, {
                conductor_id: id,
                conductor_nombre: point.conductor_nombre,
                registros_gps: 0,
                kilometros_estimados: 0,
                minutos_movimiento: 0,
                ultima_posicion: null
            });
        }

        const driver = gpsByDriver.get(id);
        driver.registros_gps++;
        driver.ultima_posicion = point.registrado_at;
    }

    const previous = new Map<number, any>();

    for (const point of gps) {
        const id = Number(point.conductor_id);
        const current = {
            ...point,
            time: new Date(point.registrado_at).getTime()
        };
        const prev = previous.get(id);
        previous.set(id, current);

        if (!prev || !Number.isFinite(current.time) || !Number.isFinite(prev.time)) continue;

        const seconds = (current.time - prev.time) / 1000;
        if (seconds <= 0 || seconds > 300) continue;

        const lat1 = Number(prev.latitud);
        const lon1 = Number(prev.longitud);
        const lat2 = Number(current.latitud);
        const lon2 = Number(current.longitud);
        const accuracy1 = prev.precision_metros == null ? 101 : Number(prev.precision_metros);
        const accuracy2 = current.precision_metros == null ? 101 : Number(current.precision_metros);

        if (
            ![lat1, lon1, lat2, lon2].every(Number.isFinite) ||
            Math.abs(lat1) > 90 || Math.abs(lat2) > 90 ||
            Math.abs(lon1) > 180 || Math.abs(lon2) > 180 ||
            accuracy1 > 100 || accuracy2 > 100
        ) continue;

        const km = distanceKm(prev, current);
        const speed = km / (seconds / 3600);

        if (!Number.isFinite(speed) || speed > 160) continue;

        const driver = gpsByDriver.get(id);
        driver.kilometros_estimados += km;

        if (speed >= 3) {
            driver.minutos_movimiento += seconds / 60;
        }
    }

    const rows = assistances.map((a: any) => {
        const start = a.solicitada_at || a.created_at;
        const minutes = (from: any, to: any) => {
            if (!from || !to) return null;
            const diff = (new Date(to).getTime() - new Date(from).getTime()) / 60000;
            return Number.isFinite(diff) && diff >= 0 ? Math.round(diff) : null;
        };

        return {
            ...a,
            tiempo_asignacion_min: minutes(a.created_at, a.asignada_at),
            tiempo_respuesta_min: minutes(start, a.en_camino_at),
            tiempo_desplazamiento_min: minutes(a.en_camino_at, a.en_asistencia_at),
            tiempo_atencion_min: minutes(a.en_asistencia_at, a.completada_at),
            duracion_total_min: minutes(start, a.completada_at)
        };
    });

    const count = (state: string) =>
        rows.filter((a: any) => String(a.estado).toUpperCase() === state).length;

    const completed = count('COMPLETADA');
    const cancelled = count('CANCELADA');
    const pending = rows.length - completed - cancelled;

    const driversMap = new Map<number, any>();

    for (const a of rows) {
        if (a.conductor_id == null) continue;
        const id = Number(a.conductor_id);
        if (!driversMap.has(id)) {
            driversMap.set(id, {
                conductor_id: id,
                conductor_nombre: a.conductor_nombre || `Conductor ${id}`,
                asistencias: 0,
                completadas: 0,
                canceladas: 0,
                pendientes: 0,
                tiempos_asignacion: [],
                tiempos_respuesta: [],
                tiempos_atencion: []
            });
        }
        const d = driversMap.get(id);
        d.asistencias++;
        if (a.estado === 'COMPLETADA') d.completadas++;
        else if (a.estado === 'CANCELADA') d.canceladas++;
        else d.pendientes++;
        if (a.tiempo_asignacion_min != null) d.tiempos_asignacion.push(a.tiempo_asignacion_min);
        if (a.tiempo_respuesta_min != null) d.tiempos_respuesta.push(a.tiempo_respuesta_min);
        if (a.tiempo_atencion_min != null) d.tiempos_atencion.push(a.tiempo_atencion_min);
    }

    const average = (values: number[]) =>
        values.length ? Math.round(values.reduce((a, b) => a + b, 0) / values.length) : null;

    const drivers = [...driversMap.values()].map((d: any) => ({
        ...d,
        asignacion_promedio_min: average(d.tiempos_asignacion),
        respuesta_promedio_min: average(d.tiempos_respuesta),
        atencion_promedio_min: average(d.tiempos_atencion),
        cumplimiento_pct: d.asistencias ? Math.round(d.completadas * 100 / d.asistencias) : 0
    }));

    const gpsDrivers = [...gpsByDriver.values()].map((d: any) => ({
        ...d,
        kilometros_estimados: Math.round(d.kilometros_estimados * 100) / 100,
        minutos_movimiento: Math.round(d.minutos_movimiento)
    }));

    return {
        desde,
        hasta,
        summary: {
            total: rows.length,
            completadas: completed,
            canceladas: cancelled,
            pendientes: pending,
            cumplimiento_pct: rows.length ? Math.round(completed * 100 / rows.length) : 0,
            kilometros_gps: Math.round(gpsDrivers.reduce((sum: number, d: any) => sum + d.kilometros_estimados, 0) * 100) / 100,
            conductores_con_gps: gpsDrivers.length
        },
        drivers,
        assistances: rows,
        gpsDrivers,
        gpsPoints: gps
    };
}

app.get('/api/reports/data', { preHandler: auth }, async (req: any, reply) => {
    const user = req.user as any;
    if (user?.scope !== 'PANEL' || String(user?.rol || '').toUpperCase() !== 'ADMIN') {
        return reply.code(403).send({ error: 'SOLO_ADMINISTRADORES_DEL_PANEL' });
    }

    const filters = req.query || {};
    const desde = String(filters.desde || '').trim();
    const hasta = String(filters.hasta || '').trim();
    const conductorId = String(filters.conductorId ?? filters.conductor_id ?? '').trim();

    if (!reportDateValid(desde) || !reportDateValid(hasta) || desde > hasta) {
        return reply.code(400).send({ error: 'RANGO_DE_FECHAS_INVALIDO' });
    }

    try {
        return await buildReportsData(user, desde, hasta, conductorId);
    } catch (e: any) {
        if (e?.statusCode >= 400 && e.statusCode < 500) {
            return reply.code(e.statusCode).send({ error: 'SOLICITUD_INVALIDA' });
        }
        throw e;
    }
});

app.get('/api/reports/export.xlsx', { preHandler: auth }, async (req: any, reply) => {
    const user = req.user as any;
    if (user?.scope !== 'PANEL' || String(user?.rol || '').toUpperCase() !== 'ADMIN') {
        return reply.code(403).send({ error: 'SOLO_ADMINISTRADORES_DEL_PANEL' });
    }

    const filters = req.query || {};
    const desde = String(filters.desde || '').trim();
    const hasta = String(filters.hasta || '').trim();
    const conductorId = String(filters.conductorId ?? filters.conductor_id ?? '').trim();

    if (!reportDateValid(desde) || !reportDateValid(hasta) || desde > hasta) {
        return reply.code(400).send({ error: 'RANGO_DE_FECHAS_INVALIDO' });
    }

    try {
        const data = await buildReportsData(user, desde, hasta, conductorId);
        const workbook = new ExcelJS.Workbook();
        workbook.creator = 'Panel de asistencia';
        workbook.created = new Date();

        const addSheet = (name: string, columns: any[], rows: any[]) => {
            const sheet = workbook.addWorksheet(name);

            const lastCol = columns.length <= 26
                ? String.fromCharCode(64 + columns.length)
                : 'Z';

            sheet.columns = columns.map((column: any) => ({
                key: column.key,
                width: Math.min(38, Math.max(16, String(column.header || '').length + 4))
            }));

            // TÃƒÂ­tulo principal
            sheet.mergeCells(`A1:${lastCol}1`);
            sheet.getCell('A1').value =
                `INFORME OPERATIVO DE ASISTENCIAS - ${name.toUpperCase()}`;

            sheet.getCell('A1').font = {
                name: 'Arial',
                size: 16,
                bold: true,
                color: { argb: 'FFFFFFFF' }
            };

            sheet.getCell('A1').fill = {
                type: 'pattern',
                pattern: 'solid',
                fgColor: { argb: 'FF17365D' }
            };

            sheet.getCell('A1').alignment = {
                vertical: 'middle',
                horizontal: 'left'
            };

            sheet.getRow(1).height = 34;

            // IdentificaciÃƒÂ³n del perÃƒÂ­odo
            sheet.mergeCells(`A2:${lastCol}2`);
            sheet.getCell('A2').value =
                `PerÃƒÂ­odo consultado: ${desde} al ${hasta} | Generado: ${new Date().toLocaleString('es-CO')}`;

            sheet.getCell('A2').font = {
                name: 'Arial',
                size: 10,
                italic: true,
                color: { argb: 'FF44546A' }
            };

            sheet.getRow(2).height = 23;

            // Encabezados
            sheet.addRow(columns.map((column: any) => column.header));

            const headerRow = sheet.getRow(3);
            headerRow.font = {
                name: 'Arial',
                bold: true,
                color: { argb: 'FFFFFFFF' }
            };

            headerRow.fill = {
                type: 'pattern',
                pattern: 'solid',
                fgColor: { argb: 'FF244A73' }
            };

            headerRow.alignment = {
                vertical: 'middle',
                horizontal: 'center',
                wrapText: true
            };

            headerRow.height = 32;

            // Datos
            rows.forEach((item: any) => {
                sheet.addRow(
                    columns.map((column: any) =>
                        item[column.key] ?? 'Sin registro'
                    )
                );
            });

            // PresentaciÃƒÂ³n de filas
            sheet.eachRow((row: any, rowNumber: number) => {
                if (rowNumber >= 4) {
                    row.font = {
                        name: 'Arial',
                        size: 10,
                        color: { argb: 'FF263445' }
                    };

                    row.alignment = {
                        vertical: 'middle',
                        wrapText: true
                    };

                    if (rowNumber % 2 === 0) {
                        row.fill = {
                            type: 'pattern',
                            pattern: 'solid',
                            fgColor: { argb: 'FFF1F5F9' }
                        };
                    }
                }
            });

            // Ajustar columnas al contenido
            sheet.columns.forEach((column: any) => {
                let maxLength = String(column.header || '').length;

                sheet.eachRow((row: any, rowNumber: number) => {
                    if (rowNumber >= 4) {
                        const value = row.getCell(column.number).value;
                        maxLength = Math.max(
                            maxLength,
                            String(value ?? '').length
                        );
                    }
                });

                column.width = Math.min(40, Math.max(16, maxLength + 3));
            });

            // Filtros y encabezados fijos
            if (rows.length > 0) {
                sheet.autoFilter = {
                    from: 'A3',
                    to: `${lastCol}${rows.length + 3}`
                };
            }

            sheet.views = [{
                state: 'frozen',
                ySplit: 3
            }];

            // ConfiguraciÃƒÂ³n de impresiÃƒÂ³n
            sheet.pageSetup = {
                orientation: 'landscape',
                fitToPage: true,
                fitToWidth: 1,
                fitToHeight: 0,
                paperSize: 9
            };

            sheet.pageSetup.margins = {
                left: 0.25,
                right: 0.25,
                top: 0.5,
                bottom: 0.5,
                header: 0.2,
                footer: 0.2
            };

            return sheet;
        };
        addSheet('Resumen', [
            { header: 'Indicador', key: 'indicador' },
            { header: 'Valor', key: 'valor' }
        ], [
            { indicador: 'Desde', valor: desde },
            { indicador: 'Hasta', valor: hasta },
            { indicador: 'Total asistencias', valor: data.summary.total },
            { indicador: 'Completadas', valor: data.summary.completadas },
            { indicador: 'Canceladas', valor: data.summary.canceladas },
            { indicador: 'Pendientes', valor: data.summary.pendientes },
            { indicador: 'Cumplimiento (%)', valor: data.summary.cumplimiento_pct },
            { indicador: 'KilÃƒÂ³metros GPS estimados', valor: data.summary.kilometros_gps },
            { indicador: 'Conductores con GPS', valor: data.summary.conductores_con_gps }
        ]);

        addSheet('Conductores', [
            { header: 'Conductor', key: 'conductor_nombre' },
            { header: 'Asistencias', key: 'asistencias' },
            { header: 'Completadas', key: 'completadas' },
            { header: 'Canceladas', key: 'canceladas' },
            { header: 'Pendientes', key: 'pendientes' },
            { header: 'Cumplimiento (%)', key: 'cumplimiento_pct' },
            { header: 'AsignaciÃƒÂ³n promedio (min)', key: 'asignacion_promedio_min' },
            { header: 'Respuesta promedio (min)', key: 'respuesta_promedio_min' },
            { header: 'AtenciÃƒÂ³n promedio (min)', key: 'atencion_promedio_min' }
        ], data.drivers.map((d: any) => ({
            ...d,
            asignacion_promedio_min: d.asignacion_promedio_min ?? 'Sin registro',
            respuesta_promedio_min: d.respuesta_promedio_min ?? 'Sin registro',
            atencion_promedio_min: d.atencion_promedio_min ?? 'Sin registro'
        })));

        addSheet('Asistencias', [

            { header: 'Sede', key: 'sede_nombre' },
            { header: 'Conductor', key: 'conductor_nombre' },
            { header: 'Recurso', key: 'recurso_nombre' },
            { header: 'Estado', key: 'estado' },
            { header: 'Creada', key: 'created_at' },
            { header: 'Solicitada', key: 'solicitada_at' },
            { header: 'AsignaciÃƒÂ³n (min)', key: 'tiempo_asignacion_min' },
            { header: 'Respuesta (min)', key: 'tiempo_respuesta_min' },
            { header: 'Desplazamiento (min)', key: 'tiempo_desplazamiento_min' },
            { header: 'AtenciÃƒÂ³n (min)', key: 'tiempo_atencion_min' },
            { header: 'DuraciÃƒÂ³n total (min)', key: 'duracion_total_min' }
        ], data.assistances.map((a: any) => ({
            ...a,
            tiempo_asignacion_min: a.tiempo_asignacion_min ?? 'Sin registro',
            tiempo_respuesta_min: a.tiempo_respuesta_min ?? 'Sin registro',
            tiempo_desplazamiento_min: a.tiempo_desplazamiento_min ?? 'Sin registro',
            tiempo_atencion_min: a.tiempo_atencion_min ?? 'Sin registro',
            duracion_total_min: a.duracion_total_min ?? 'Sin registro'
        })));

        addSheet('Recorridos GPS', [
            { header: 'Conductor', key: 'conductor_nombre' },
            { header: 'KilÃƒÂ³metros estimados', key: 'kilometros_estimados' },
            { header: 'Minutos en movimiento', key: 'minutos_movimiento' },
            { header: 'Registros GPS', key: 'registros_gps' },
            { header: 'ÃƒÅ¡ltima posiciÃƒÂ³n', key: 'ultima_posicion' }
        ], data.gpsDrivers);

        
// INICIO DASHBOARD INDICADORES POR CONDUCTOR
        const driverDashboard = workbook.addWorksheet('INDICADORES POR CONDUCTOR');

        const driverCount = data.drivers.length;
        const driverLastRow = driverCount + 3;
        const firstDriver = data.drivers[0] || {};

        driverDashboard.mergeCells('A1:H1');
        driverDashboard.getCell('A1').value = 'INDICADORES INDIVIDUALES POR CONDUCTOR';
        driverDashboard.getCell('A1').font = {
            name: 'Arial',
            size: 16,
            bold: true,
            color: { argb: 'FFFFFFFF' }
        };
        driverDashboard.getCell('A1').fill = {
            type: 'pattern',
            pattern: 'solid',
            fgColor: { argb: 'FF244A73' }
        };
        driverDashboard.getCell('A1').alignment = {
            vertical: 'middle',
            horizontal: 'center'
        };
        driverDashboard.getRow(1).height = 32;

        driverDashboard.mergeCells('A2:H2');
        driverDashboard.getCell('A2').value =
            `PerÃƒÂ­odo consultado: ${desde} al ${hasta} | Seleccione un conductor para consultar sus indicadores`;
        driverDashboard.getCell('A2').font = {
            name: 'Arial',
            size: 10,
            italic: true,
            color: { argb: 'FF526579' }
        };
        driverDashboard.getCell('A2').alignment = {
            vertical: 'middle',
            wrapText: true
        };
        driverDashboard.getRow(2).height = 26;

        driverDashboard.getCell('A4').value = 'SELECCIONAR CONDUCTOR';
        driverDashboard.getCell('A4').font = {
            name: 'Arial',
            bold: true,
            color: { argb: 'FF244A73' }
        };

        driverDashboard.getCell('B4').value =
            firstDriver.conductor_nombre || '';

        driverDashboard.getCell('B4').font = {
            name: 'Arial',
            bold: true,
            color: { argb: 'FF244A73' }
        };
        driverDashboard.getCell('B4').fill = {
            type: 'pattern',
            pattern: 'solid',
            fgColor: { argb: 'FFFFF2CC' }
        };
        driverDashboard.getCell('B4').border = {
            top: { style: 'thin', color: { argb: 'FF244A73' } },
            bottom: { style: 'thin', color: { argb: 'FF244A73' } },
            left: { style: 'thin', color: { argb: 'FF244A73' } },
            right: { style: 'thin', color: { argb: 'FF244A73' } }
        };

        if (driverCount > 0) {
            workbook.definedNames.add(
                `'Conductores'!$A$4:$A$${driverLastRow}`,
                'ListaConductores'
            );

            driverDashboard.getCell('B4').dataValidation = {
                type: 'list',
                allowBlank: false,
                formulae: ['ListaConductores'],
                showErrorMessage: true,
                errorTitle: 'Conductor no vÃƒÂ¡lido',
                error: 'Seleccione un conductor de la lista.'
            };
        }

        driverDashboard.getCell('A6').value = 'INDICADOR';
        driverDashboard.getCell('B6').value = 'RESULTADO';

        ['A6', 'B6'].forEach((address: string) => {
            const cell = driverDashboard.getCell(address);
            cell.font = {
                name: 'Arial',
                bold: true,
                color: { argb: 'FFFFFFFF' }
            };
            cell.fill = {
                type: 'pattern',
                pattern: 'solid',
                fgColor: { argb: 'FF244A73' }
            };
            cell.alignment = {
                horizontal: 'center',
                vertical: 'middle'
            };
        });

        const dashboardMetrics: any[] = [
            { label: 'Total de asistencias', column: 'B', key: 'asistencias', format: '0' },
            { label: 'Asistencias completadas', column: 'C', key: 'completadas', format: '0' },
            { label: 'Asistencias canceladas', column: 'D', key: 'canceladas', format: '0' },
            { label: 'Asistencias pendientes', column: 'E', key: 'pendientes', format: '0' },
            { label: 'Cumplimiento (%)', column: 'F', key: 'cumplimiento_pct', format: '0.0"%"' },
            { label: 'AsignaciÃƒÂ³n promedio (min)', column: 'G', key: 'asignacion_promedio_min', format: '0.0' },
            { label: 'Respuesta promedio (min)', column: 'H', key: 'respuesta_promedio_min', format: '0.0' },
            { label: 'AtenciÃƒÂ³n promedio (min)', column: 'I', key: 'atencion_promedio_min', format: '0.0' }
        ];

        dashboardMetrics.forEach((metric: any, index: number) => {
            const rowNumber = index + 7;

            driverDashboard.getCell(rowNumber, 1).value = metric.label;

            const formula =
                `IFERROR(INDEX('Conductores'!$${metric.column}$4:$${metric.column}$${driverLastRow},MATCH($B$4,'Conductores'!$A$4:$A$${driverLastRow},0)),"Sin registro")`;

            driverDashboard.getCell(rowNumber, 2).value = {
                formula,
                result: firstDriver[metric.key] ?? 'Sin registro'
            };

            driverDashboard.getCell(rowNumber, 1).font = {
                name: 'Arial',
                size: 10,
                bold: true,
                color: { argb: 'FF263445' }
            };

            driverDashboard.getCell(rowNumber, 2).font = {
                name: 'Arial',
                size: 11,
                bold: true,
                color: { argb: 'FF244A73' }
            };

            driverDashboard.getCell(rowNumber, 2).numFmt = metric.format;

            [1, 2].forEach((columnNumber: number) => {
                const cell = driverDashboard.getCell(rowNumber, columnNumber);
                cell.alignment = {
                    vertical: 'middle',
                    wrapText: true
                };
                cell.border = {
                    bottom: {
                        style: 'thin',
                        color: { argb: 'FFD9E2F3' }
                    }
                };

                if (rowNumber % 2 === 0) {
                    cell.fill = {
                        type: 'pattern',
                        pattern: 'solid',
                        fgColor: { argb: 'FFF1F5F9' }
                    };
                }
            });

            driverDashboard.getRow(rowNumber).height = 24;
        });

        driverDashboard.columns = [
            { width: 38 },
            { width: 24 },
            { width: 16 },
            { width: 16 },
            { width: 16 },
            { width: 18 },
            { width: 18 },
            { width: 18 }
        ];

        driverDashboard.views = [{
            state: 'frozen',
            ySplit: 6
        }];

        driverDashboard.pageSetup = {
            orientation: 'landscape',
            fitToPage: true,
            fitToWidth: 1,
            fitToHeight: 1,
            paperSize: 9
        };

        workbook.calcProperties = {
            fullCalcOnLoad: true
        };
        // FIN DASHBOARD INDICADORES POR CONDUCTOR

        const buffer = await workbook.xlsx.writeBuffer();
        const filename = `informe_asistencias_${desde}_${hasta}.xlsx`;

        return reply
            .header('Content-Type', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet')
            .header('Content-Disposition', `attachment; filename="${filename}"`)
            .header('Cache-Control', 'no-store')
            .send(Buffer.from(buffer));
    } catch (e: any) {
        if (e?.statusCode >= 400 && e.statusCode < 500) {
            return reply.code(e.statusCode).send({ error: 'SOLICITUD_INVALIDA' });
        }
        throw e;
    }
});
// FIN GET_REPORTS_IMPLEMENTATION_V1

// CONTROL INDEPENDIENTE DE VERSIONES DE LAS APK TECNICO Y CONDUCTOR.
// Se configura mediante variables de entorno en Railway; no requiere cambios en la base de datos.
app.get('/api/app-updates/:app', async (req: any, reply: any) => {
    const appKey = String(req.params?.app || '').trim().toLowerCase();
    const config = appKey === 'tecnico'
        ? { min: process.env.TECH_MIN_VERSION_CODE, latest: process.env.TECH_LATEST_VERSION_CODE, name: process.env.TECH_LATEST_VERSION_NAME, url: process.env.TECH_APK_URL, required: process.env.TECH_UPDATE_REQUIRED }
        : appKey === 'conductor'
            ? { min: process.env.DRIVER_MIN_VERSION_CODE, latest: process.env.DRIVER_LATEST_VERSION_CODE, name: process.env.DRIVER_LATEST_VERSION_NAME, url: process.env.DRIVER_APK_URL, required: process.env.DRIVER_UPDATE_REQUIRED }
            : null;
    if (!config) return reply.code(404).send({ error: 'APLICACION_NO_RECONOCIDA' });

    const minimumVersionCode = Math.max(1, Number(config.min || (appKey === 'tecnico' ? 17 : 5)) || 1);
    const latestVersionCode = Math.max(minimumVersionCode, Number(config.latest || minimumVersionCode) || minimumVersionCode);
    const latestVersionName = String(config.name || (appKey === 'tecnico' ? '1.0' : '1.4-llegada-gps-automatica'));
    const apkUrl = String(config.url || '').trim();
    const updateRequired = String(config.required || 'true').toLowerCase() !== 'false';
    const installedVersionCode = Math.max(0, Number(req.query?.versionCode) || 0);
    const updateAvailable = installedVersionCode < latestVersionCode;
    const blocked = updateRequired && installedVersionCode < minimumVersionCode;

    return reply.header('Cache-Control', 'no-store').send({
        app: appKey,
        installedVersionCode,
        minimumVersionCode,
        latestVersionCode,
        latestVersionName,
        apkUrl,
        updateAvailable,
        updateRequired: blocked,
        blocked,
        message: blocked ? 'Debes instalar la nueva versión para continuar.' : 'La aplicación está actualizada.'
    });
});

app.setErrorHandler((e, request, reply) => {
    const error = e as Error & {
        statusCode?: number;
        code?: string;
        schema?: string;
        table?: string;
        column?: string;
        routine?: string;
        position?: string;
        severity?: string;
    };
    // Diagnóstico acotado: no registrar cuerpo, coordenadas, tokens ni parámetros SQL.
    app.log.error({
        requestId: request.id,
        route: request.routeOptions.url,
        statusCode: error.statusCode,
        code: error.code,
        message: error.message,
        schema: error.schema,
        table: error.table,
        column: error.column,
        routine: error.routine,
        position: error.position,
        severity: error.severity
    }, 'Error interno');

    if (error.statusCode === 429) {
        return reply.code(429).send({
            error: 'DEMASIADAS_SOLICITUDES',
            message: 'Has superado el lÃƒÂ­mite de intentos. IntÃƒÂ©ntalo nuevamente mÃƒÂ¡s tarde.'
        });
    }

    if (error.statusCode && error.statusCode >= 400 && error.statusCode < 500) {
        return reply.code(error.statusCode).send({
            error: error.code || 'SOLICITUD_INVALIDA'
        });
    }

    return reply.code(500).send({ error: 'ERROR_INTERNO' });
});
app.addHook('onClose', async () => { clearInterval(lunchExpiryTimer); await pool.end(); });
// KIT_MOJIBAKE_DEDUP_MIGRATION_V2
// Consolida los ítems de escalera mal codificados con el canónico por conductor.
// Se transfieren las unidades físicas; los préstamos e historial permanecen ligados
// a sus IDs de unidad. Todo se ejecuta en una transacción.
async function corregirDuplicadosEscaleraKit() {
    const client = await pool.connect();
    try {
        await client.query('BEGIN');
        const candidatos = await client.query(`
            SELECT malo.id AS id_malo, bueno.id AS id_bueno,
                   malo.conductor_id, malo.nombre
            FROM asistencias.conductor_kit_items malo
            INNER JOIN asistencias.conductor_kit_items bueno
                ON bueno.conductor_id = malo.conductor_id
               AND lower(btrim(bueno.nombre)) = lower('Escalera de extensión')
            WHERE lower(btrim(malo.nombre)) LIKE 'escalera de extens%'
              AND malo.id <> bueno.id
            ORDER BY malo.conductor_id, malo.id
        `);
        const duplicados = candidatos.rows.filter((item: any) =>
            /[ÃÂ�]/.test(String(item.nombre || ''))
        );
        for (const item of duplicados) {
            await client.query(`
                WITH base AS (
                    SELECT COALESCE(MAX(numero_unidad), 0)::int AS max_numero
                    FROM asistencias.conductor_kit_unidades
                    WHERE item_id = $2
                ),
                trasladadas AS (
                    SELECT id,
                           ROW_NUMBER() OVER (ORDER BY numero_unidad, id)::int AS posicion
                    FROM asistencias.conductor_kit_unidades
                    WHERE item_id = $1
                )
                UPDATE asistencias.conductor_kit_unidades u
                SET item_id = $2,
                    numero_unidad = base.max_numero + trasladadas.posicion
                FROM base, trasladadas
                WHERE u.id = trasladadas.id
            `, [item.id_malo, item.id_bueno]);
            await client.query(`
                DELETE FROM asistencias.conductor_kit_items
                WHERE id = $1 AND conductor_id = $2
            `, [item.id_malo, item.conductor_id]);
        }
        await client.query('COMMIT');
        app.log.info({ registrosConsolidados: duplicados.length }, 'KIT: duplicados de escalera con codificación dañada consolidados');
    } catch (error: any) {
        await client.query('ROLLBACK').catch(() => undefined);
        app.log.error({ errorMessage: String(error?.message || error), errorCode: error?.code || null }, 'KIT: no se pudieron consolidar duplicados de escalera');
        throw error;
    } finally {
        client.release();
    }
}
corregirDuplicadosEscaleraKit()
    .then(() => app.listen({ port: Number(process.env.PORT || 3000), host: '0.0.0.0' }))
    .catch((error) => {
        app.log.error({ error }, 'No se inicia el backend porque falló la migración de inventario KIT');
        process.exit(1);
    });











