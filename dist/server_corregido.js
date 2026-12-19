import 'dotenv/config';
import Fastify from 'fastify';
import cors from '@fastify/cors';
import jwt from '@fastify/jwt';
import bcrypt from 'bcryptjs';
import pg from 'pg';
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
const app = Fastify({ logger: true });
const pool = new Pool({ connectionString: process.env.DATABASE_URL, max: 10,
    ssl: process.env.DATABASE_URL?.includes('sslmode=require') ? { rejectUnauthorized: false } : undefined });
await app.register(cors, { origin: process.env.CORS_ORIGIN || true });
const jwtSecret = process.env.JWT_SECRET;
if (!jwtSecret) {
    throw new Error('JWT_SECRET es obligatorio');
}
await app.register(jwt, { secret: jwtSecret });
async function auth(req, reply) {
    try {
        await req.jwtVerify();
    }
    catch {
        return reply.code(401).send({ error: 'NO_AUTORIZADO' });
    }
}
function roles(req, a) { return a.includes(req.user.rol); }
async function q(sql, v = []) { return (await pool.query(sql, v)).rows; }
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
const lunchExpiryTimer = setInterval(() => {
    expireLunches().catch((err) => app.log.error({ err }, 'Error al cerrar almuerzos vencidos'));
}, 15000);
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
        const actual = await scryptAsync(password, salt, expected.length, { N, r, p, maxmem: 64 * 1024 * 1024 });
        return actual.length === expected.length && timingSafeEqual(actual, expected);
    }
    catch {
        return false;
    }
}
app.post('/api/panel/auth/login', async (req, reply) => {
    const b = req.body || {};
    const username = String(b.username || '').trim().toLowerCase();
    const password = String(b.password || '');
    if (!username || !password)
        return reply.code(400).send({ error: 'USUARIO_Y_PASSWORD_REQUERIDOS' });
    const rows = await q(`SELECT id,usuario,nombre_completo,password_hash,rol,sede_id,activo
    FROM asistencias.usuarios_panel WHERE usuario=$1 LIMIT 1`, [username]);
    const panelUser = rows[0];
    if (panelUser) {
        if (!panelUser.activo || !panelUser.sede_id || !panelUser.password_hash ||
            !(await verifyPanelPassword(password, panelUser.password_hash)))
            return reply.code(401).send({ error: 'CREDENCIALES_INVALIDAS' });
        await q(`UPDATE asistencias.usuarios_panel SET ultimo_acceso_at=NOW(),actualizado_at=NOW() WHERE id=$1`, [panelUser.id]);
        const user = { id: panelUser.id, cedula: panelUser.usuario, nombre: panelUser.nombre_completo, rol: panelUser.rol, sedeId: panelUser.sede_id, scope: 'PANEL', username: panelUser.usuario };
        return { token: app.jwt.sign(user, { expiresIn: '12h' }), user };
    }
    // Compatibilidad para administradores de sede creados en asistencias.usuarios.
    // Solo permite ADMIN activo con sede asignada; no concede acceso global.
    const generalUsers = await q(`SELECT u.id,u.cedula,u.nombre_completo,u.password_hash,u.activo,
        r.codigo AS rol,u.sede_id
      FROM asistencias.usuarios u
      JOIN asistencias.roles r ON r.id=u.rol_id
      WHERE lower(u.cedula)=$1 AND r.codigo='ADMIN' LIMIT 1`, [username]);
    const generalUser = generalUsers[0];
    if (!generalUser || !generalUser.activo || !generalUser.sede_id || !generalUser.password_hash ||
        !(await bcrypt.compare(password, generalUser.password_hash)))
        return reply.code(401).send({ error: 'CREDENCIALES_INVALIDAS' });
    const user = { id: generalUser.id, cedula: generalUser.cedula, nombre: generalUser.nombre_completo,
        rol: 'ADMIN', sedeId: generalUser.sede_id, scope: 'PANEL', username: generalUser.cedula };
    return { token: app.jwt.sign(user, { expiresIn: '12h' }), user };
});
app.get('/api/panel/auth/me', { preHandler: auth }, async (req, reply) => {
    if (req.user.scope !== 'PANEL')
        return reply.code(403).send({ error: 'TOKEN_PANEL_REQUERIDO' });
    return { user: req.user };
});
app.post('/api/auth/login', async (req, reply) => {
    const b = req.body || {};
    if (!b.cedula || !b.password)
        return reply.code(400).send({ error: 'CEDULA_Y_PASSWORD_REQUERIDOS' });
    const r = await q(`SELECT u.id,u.cedula,u.nombre_completo,u.password_hash,u.activo,r.codigo rol,u.sede_id
    FROM asistencias.usuarios u JOIN asistencias.roles r ON r.id=u.rol_id WHERE u.cedula=$1`, [String(b.cedula).trim()]);
    const u = r[0];
    if (!u || !u.activo || !u.password_hash || !(await bcrypt.compare(String(b.password), u.password_hash)))
        return reply.code(401).send({ error: 'CREDENCIALES_INVALIDAS' });
    const user = { id: u.id, cedula: u.cedula, nombre: u.nombre_completo, rol: u.rol, sedeId: u.sede_id };
    return { token: app.jwt.sign(user, { expiresIn: '12h' }), user };
});
app.get('/api/me', { preHandler: auth }, async (req) => ({ user: req.user }));
// Segunda clave exclusiva para la secciÃƒÆ’Ã‚Â³n Ãƒâ€šÃ‚Â«API y permisosÃƒâ€šÃ‚Â».
// No modifica ni intercepta ninguna ruta operativa existente.
const apiPermissionsPassword = process.env.API_PERMISSIONS_PASSWORD;
const apiPermissionAttempts = new Map();
app.post('/api/panel/auth/api-permissions', { preHandler: auth }, async (req, reply) => {
    const user = req.user;
    if (String(user.rol || '').toUpperCase() !== 'ADMIN')
        return reply.code(403).send({ error: 'SOLO_ADMINISTRADORES' });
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
    if (req.user.scope === 'PANEL') {
        if (!req.user.sedeId)
            return { sedes: [] };
        return { sedes: await q(`SELECT * FROM asistencias.sedes WHERE id=$1 AND activa=true`, [req.user.sedeId]) };
    }
    return { sedes: req.user.rol === 'ADMIN' && !req.user.sedeId
            ? await q(`SELECT * FROM asistencias.sedes ORDER BY nombre`)
            : await q(`SELECT * FROM asistencias.sedes WHERE id=$1 AND activa=true`, [req.user.sedeId]) };
});
app.post('/api/sedes', { preHandler: auth }, async (req, reply) => {
    if (req.user.scope === 'PANEL' || req.user.rol !== 'ADMIN')
        return reply.code(403).send({ error: 'No autorizado' });
    const body = req.body || {};
    const codigo = String(body.codigo || '').trim();
    const nombre = String(body.nombre || '').trim();
    const ciudad = String(body.ciudad || '').trim();
    const departamento = String(body.departamento || 'AtlÃ¡ntico').trim();
    if (!codigo || !nombre || !ciudad || !departamento)
        return reply.code(400).send({ error: 'CÃ³digo, nombre, ciudad y departamento son obligatorios' });
    try {
        const rows = await q(`INSERT INTO asistencias.sedes (codigo,nombre,ciudad,departamento,activa)
       VALUES ($1,$2,$3,$4,TRUE) RETURNING *`, [codigo, nombre, ciudad, departamento]);
        return reply.code(201).send({ sede: rows[0] });
    }
    catch (e) {
        if (e && e.code === '23505')
            return reply.code(409).send({ error: 'Ya existe una sede con ese cÃ³digo' });
        throw e;
    }
});
app.patch('/api/sedes/:id/estado', { preHandler: auth }, async (req, reply) => {
    if (req.user.scope === 'PANEL' || req.user.rol !== 'ADMIN')
        return reply.code(403).send({ error: 'No autorizado' });
    const activa = req.body?.activa;
    if (typeof activa !== 'boolean')
        return reply.code(400).send({ error: 'El campo activa debe ser verdadero o falso' });
    const rows = await q(`UPDATE asistencias.sedes SET activa=$1,updated_at=now()
     WHERE id=$2 RETURNING *`, [activa, req.params.id]);
    if (!rows.length)
        return reply.code(404).send({ error: 'Sede no encontrada' });
    return { sede: rows[0] };
});
app.delete('/api/sedes/:id', { preHandler: auth }, async (req, reply) => {
    if (req.user.scope === 'PANEL' || req.user.rol !== 'ADMIN')
        return reply.code(403).send({ error: 'No autorizado' });
    const id = String(req.params.id || '').trim();
    if (!/^\d+$/.test(id))
        return reply.code(400).send({ error: 'ID de sede invÃ¡lido' });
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
// Ubicaciones de atenciÃ³n configurables por sede. La sede administrativa no cambia.
app.get('/api/assistance-locations', { preHandler: auth }, async (req, reply) => {
    const user = req.user || {};
    if (user.scope === 'PANEL' && String(user.rol || '').toUpperCase() === 'ADMIN' && !user.sedeId)
        return reply.code(403).send({ error: 'SEDE_NO_ASIGNADA' });
    if (!user.sedeId)
        return { locations: [] };
    return { locations: await q(`SELECT id,sede_id,nombre,activa FROM asistencias.ubicaciones_atencion
      WHERE sede_id=$1 AND activa=true ORDER BY nombre`, [user.sedeId]) };
});
app.post('/api/assistance-locations', { preHandler: auth }, async (req, reply) => {
    if (req.user.scope !== 'PANEL' || String(req.user.rol || '').toUpperCase() !== 'ADMIN')
        return reply.code(403).send({ error: 'SOLO_ADMINISTRADORES_DEL_PANEL' });
    const b = req.body || {};
    const sedeId = Number(req.user.sedeId);
    const requestedSedeId = Number(b.sedeId ?? b.sede_id);
    const nombre = String(b.nombre || '').trim();
    if (!Number.isSafeInteger(sedeId) || sedeId <= 0 ||
        (Number.isFinite(requestedSedeId) && requestedSedeId > 0 && requestedSedeId !== sedeId))
        return reply.code(403).send({ error: 'SEDE_NO_AUTORIZADA' });
    if (!Number.isSafeInteger(sedeId) || sedeId <= 0 || !nombre)
        return reply.code(400).send({ error: 'SEDE_Y_NOMBRE_REQUERIDOS' });
    if (nombre.length > 120)
        return reply.code(400).send({ error: 'NOMBRE_DEMASIADO_LARGO' });
    const sede = await q(`SELECT id FROM asistencias.sedes WHERE id=$1 AND activa=true`, [sedeId]);
    if (!sede.length)
        return reply.code(400).send({ error: 'SEDE_NO_ENCONTRADA_O_INACTIVA' });
    try {
        const rows = await q(`INSERT INTO asistencias.ubicaciones_atencion(sede_id,nombre,activa)
          VALUES($1,$2,TRUE) RETURNING id,sede_id,nombre,activa,created_at,updated_at`, [sedeId, nombre]);
        return reply.code(201).send({ location: rows[0] });
    }
    catch (e) {
        if (e && e.code === '23505')
            return reply.code(409).send({ error: 'UBICACION_YA_EXISTE_EN_ESTA_SEDE' });
        throw e;
    }
});
app.patch('/api/assistance-locations/:id/estado', { preHandler: auth }, async (req, reply) => {
    if (req.user.scope !== 'PANEL' || String(req.user.rol || '').toUpperCase() !== 'ADMIN')
        return reply.code(403).send({ error: 'SOLO_ADMINISTRADORES_DEL_PANEL' });
    if (typeof req.body?.activa !== 'boolean')
        return reply.code(400).send({ error: 'EL_CAMPO_ACTIVA_ES_REQUERIDO' });
    const rows = await q(`UPDATE asistencias.ubicaciones_atencion SET activa=$1,updated_at=NOW()
      WHERE id=$2 AND sede_id=$3 RETURNING id,sede_id,nombre,activa,updated_at`, [req.body.activa, req.params.id, req.user.sedeId]);
    if (!rows.length)
        return reply.code(404).send({ error: 'UBICACION_NO_ENCONTRADA' });
    return { location: rows[0] };
});
app.delete('/api/assistance-locations/:id', { preHandler: auth }, async (req, reply) => {
    if (req.user?.scope !== 'PANEL' || String(req.user?.rol || '').toUpperCase() !== 'ADMIN')
        return reply.code(403).send({ error: 'SOLO_ADMINISTRADORES_DEL_PANEL' });
    const id = Number(req.params.id);
    if (!Number.isSafeInteger(id) || id <= 0)
        return reply.code(400).send({ error: 'ID_DE_UBICACION_INVALIDO' });
    try {
        const rows = await q(`DELETE FROM asistencias.ubicaciones_atencion WHERE id=$1 AND sede_id=$2 RETURNING id,nombre`, [id, req.user.sedeId]);
        if (!rows.length)
            return reply.code(404).send({ error: 'UBICACION_NO_ENCONTRADA' });
        return { ok: true, location: rows[0] };
    }
    catch (e) {
        if (e && e.code === '23503')
            return reply.code(409).send({ error: 'UBICACION_VINCULADA_A_ASISTENCIAS_DESACTIVAR_EN_SU_LUGAR' });
        throw e;
    }
});
app.get('/api/resources', { preHandler: auth }, async () => ({ resources: await q(`SELECT id,codigo,nombre,activo FROM asistencias.recursos WHERE activo=true ORDER BY id`) }));
app.post('/api/assistances', { preHandler: auth }, async (req, reply) => {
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
        if (!validLocation.length)
            return reply.code(400).send({ error: 'UBICACION_NO_VALIDA_PARA_ESTA_SEDE' });
        locationId = Number(locationIdRaw);
    }
    else if (activeLocations.length > 0) {
        return reply.code(400).send({ error: 'UBICACION_ATENCION_REQUERIDA' });
    }
    const r = await q(`INSERT INTO asistencias.asistencias
    (tecnico_id,recurso_id,recurso_otro,observacion,direccion_tecnico,latitud,longitud,estado,sede_id,ubicacion_atencion_id)
    VALUES($1,$2,$3,$4,$5,$6,$7,'NUEVA',$8,$9) RETURNING *`, [req.user.id, b.requestedResourceId || null, b.customResourceText || null, null,
        b.technicianAddress || null, b.latitude ?? null, b.longitude ?? null, req.user.sedeId, locationId]);
    return reply.code(201).send({ assistance: r[0] });
});
app.get('/api/assistances/mine', { preHandler: auth }, async (req) => {
    let where = 'TRUE', p = [];
    if (req.user.scope === 'PANEL' || req.user.rol === 'ADMIN') {
        if (!req.user.sedeId)
            return { assistances: [] };
        where = 'a.sede_id=$1';
        p = [req.user.sedeId];
    }
    else if (req.user.rol === 'TECNICO') {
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
app.get('/api/assistances/available', { preHandler: auth }, async (req, reply) => {
    if (!roles(req, ['CONDUCTOR', 'GESTOR', 'ADMIN']))
        return reply.code(403).send({ error: 'PERMISO_DENEGADO' });
    const sede = req.user.sedeId || null;
    if (!sede)
        return reply.code(403).send({ error: 'SEDE_NO_ASIGNADA' });
    return { assistances: await q(`SELECT a.*,r.nombre recurso_nombre,t.nombre_completo tecnico_nombre,t.telefono tecnico_telefono
    FROM asistencias.asistencias a LEFT JOIN asistencias.recursos r ON r.id=a.recurso_id
    LEFT JOIN asistencias.usuarios t ON t.id=a.tecnico_id
    WHERE a.estado='NUEVA' AND ($1::bigint IS NULL OR a.sede_id=$1)
    AND NOT EXISTS(SELECT 1 FROM asistencias.asistencia_asignaciones x WHERE x.asistencia_id=a.id AND x.activo=true)
    ORDER BY a.created_at`, [sede]) };
});
app.post('/api/assistances/:id/accept', { preHandler: auth }, async (req, reply) => {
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
        const busy = await c.query(`SELECT id FROM asistencias.asistencias WHERE conductor_id=$1
      AND estado IN('ASIGNADA','ACCEPTED','EN_CAMINO','EN_ASISTENCIA') LIMIT 1`, [req.user.id]);
        if (busy.rows[0]) {
            await c.query('ROLLBACK');
            return reply.code(409).send({ error: 'CONDUCTOR_CON_ASISTENCIA_ACTIVA' });
        }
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
app.post('/api/assistances/:id/assign', { preHandler: auth }, async (req, reply) => {
    if (!roles(req, ['GESTOR', 'ADMIN']))
        return reply.code(403).send({ error: 'PERMISO_DENEGADO' });
    const id = req.params.id, b = req.body || {}, cid = Number(b.conductorId);
    if (!cid)
        return reply.code(400).send({ error: 'CONDUCTOR_REQUERIDO' });
    const c = await pool.connect();
    try {
        await c.query('BEGIN');
        const a = await c.query('SELECT * FROM asistencias.asistencias WHERE id=$1 FOR UPDATE', [id]);
        if (!a.rows[0]) {
            await c.query('ROLLBACK');
            return reply.code(404).send({ error: 'ASISTENCIA_NO_ENCONTRADA' });
        }
        if ((req.user.scope === 'PANEL' || req.user.rol === 'ADMIN' || req.user.rol === 'GESTOR') &&
            (!req.user.sedeId || Number(a.rows[0].sede_id) !== Number(req.user.sedeId))) {
            await c.query('ROLLBACK');
            return reply.code(403).send({ error: 'ASISTENCIA_FUERA_DE_SU_SEDE' });
        }
        const cv = await c.query(`SELECT u.id FROM asistencias.usuarios u JOIN asistencias.roles r ON r.id=u.rol_id
      WHERE u.id=$1 AND u.activo=true AND r.codigo='CONDUCTOR' AND ($2::bigint IS NULL OR u.sede_id=$2)`, [cid, a.rows[0].sede_id]);
        if (!cv.rows[0]) {
            await c.query('ROLLBACK');
            return reply.code(400).send({ error: 'CONDUCTOR_NO_VALIDO' });
        }
        const actividad = await c.query(`SELECT tipo FROM asistencias.actividades_conductores
           WHERE conductor_id=$1 AND fin_at IS NULL LIMIT 1`, [cid]);
        if (actividad.rows[0] &&
            !['DISPONIBLE', 'ALMUERZO'].includes(actividad.rows[0].tipo)) {
            await c.query('ROLLBACK');
            return reply.code(409).send({
                error: 'CONDUCTOR_EN_ACTIVIDAD',
                actividad: actividad.rows[0].tipo
            });
        }
        await c.query(`UPDATE asistencias.asistencia_asignaciones SET activo=false,updated_at=now()
      WHERE asistencia_id=$1 AND activo=true`, [id]);
        const r = await c.query(`INSERT INTO asistencias.asistencia_asignaciones
      (asistencia_id,conductor_id,asignado_por,observacion) VALUES($1,$2,$3,$4) RETURNING *`, [id, cid, req.user.id, b.observation || null]);
        await c.query(`UPDATE asistencias.asistencias SET conductor_id=$2,estado='ASIGNADA',updated_at=now() WHERE id=$1`, [id, cid]);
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
app.post('/api/assistances/:id/status', { preHandler: auth }, async (req, reply) => {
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
        const ok = (req.user.rol === 'ADMIN' && (!req.user.sedeId || sameId(a.sede_id, req.user.sedeId))) ||
            (req.user.rol === 'CONDUCTOR' && sameId(a.conductor_id, req.user.id)) ||
            (req.user.rol === 'TECNICO' && sameId(a.tecnico_id, req.user.id)) ||
            (req.user.rol === 'GESTOR' && sameId(a.sede_id, req.user.sedeId));
        if (!ok) {
            await c.query('ROLLBACK');
            return reply.code(403).send({ error: 'NO_AUTORIZADO' });
        }
        if (!STATUS_FLOW[a.estado]?.includes(n)) {
            await c.query('ROLLBACK');
            return reply.code(409).send({ error: 'TRANSICION_ESTADO_NO_PERMITIDA', estadoActual: a.estado, estadoSolicitado: n });
        }
        if (req.user.rol === 'TECNICO' && n !== 'CANCELADA') {
            await c.query('ROLLBACK');
            return reply.code(403).send({ error: 'TECNICO_SOLO_PUEDE_CANCELAR' });
        }
        if (req.user.rol === 'CONDUCTOR' && !['ACCEPTED', 'EN_CAMINO', 'EN_ASISTENCIA', 'COMPLETADA', 'CANCELADA'].includes(n)) {
            await c.query('ROLLBACK');
            return reply.code(403).send({ error: 'ESTADO_NO_PERMITIDO_AL_CONDUCTOR' });
        }
        const r = await c.query(`UPDATE asistencias.asistencias SET estado=$2,
      aceptada_at=CASE WHEN $2 IN('ACCEPTED','ASIGNADA') AND aceptada_at IS NULL THEN now() ELSE aceptada_at END,
      en_camino_at=CASE WHEN $2='EN_CAMINO' AND en_camino_at IS NULL THEN now() ELSE en_camino_at END,
      en_asistencia_at=CASE WHEN $2='EN_ASISTENCIA' AND en_asistencia_at IS NULL THEN now() ELSE en_asistencia_at END,
      completada_at=CASE WHEN $2='COMPLETADA' AND completada_at IS NULL THEN now() ELSE completada_at END,
      cancelada_at=CASE WHEN $2='CANCELADA' AND cancelada_at IS NULL THEN now() ELSE cancelada_at END,
      updated_at=now() WHERE id=$1 RETURNING *`, [id, n]);
        if (n === 'COMPLETADA' || n === 'CANCELADA') {
            await c.query(`UPDATE asistencias.asistencia_asignaciones SET activo=false,finalizado_at=now(),updated_at=now()
        WHERE asistencia_id=$1 AND activo=true`, [id]);
        }
        await c.query(`INSERT INTO asistencias.historial_asistencias
      (asistencia_id,usuario_id,accion,estado_anterior,estado_nuevo,detalle)
      VALUES($1,$2,$3,$4,$5,$6::jsonb)`, [id, req.user.id, `CAMBIO_ESTADO_${n}`, a.estado, n, JSON.stringify({ source: 'api' })]);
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
app.post('/api/assistances/:id/cancel', { preHandler: auth }, async (req, reply) => {
    const id = req.params.id;
    const a = (await q('SELECT id,tecnico_id,conductor_id,sede_id,estado FROM asistencias.asistencias WHERE id=$1', [id]))[0];
    if (!a)
        return reply.code(404).send({ error: 'ASISTENCIA_NO_ENCONTRADA' });
    const allowed = (req.user.rol === 'ADMIN' && (!req.user.sedeId || sameId(a.sede_id, req.user.sedeId))) ||
        (req.user.rol === 'TECNICO' && sameId(a.tecnico_id, req.user.id)) ||
        (req.user.rol === 'CONDUCTOR' && sameId(a.conductor_id, req.user.id)) ||
        (req.user.rol === 'GESTOR' && sameId(a.sede_id, req.user.sedeId));
    if (!allowed)
        return reply.code(403).send({ error: 'NO_AUTORIZADO' });
    if (!['NUEVA', 'ASIGNADA', 'ACCEPTED', 'EN_CAMINO', 'EN_ASISTENCIA'].includes(a.estado))
        return reply.code(409).send({ error: 'ASISTENCIA_NO_CANCELABLE', estadoActual: a.estado });
    const c = await pool.connect();
    try {
        await c.query('BEGIN');
        const r = await c.query(`UPDATE asistencias.asistencias SET estado='CANCELADA',cancelada_at=now(),cancelada_por=$2,motivo_cancelacion=$3,updated_at=now() WHERE id=$1 RETURNING *`, [id, req.user.id, req.body?.reason || null]);
        await c.query(`UPDATE asistencias.asistencia_asignaciones SET activo=false,finalizado_at=now(),updated_at=now() WHERE asistencia_id=$1 AND activo=true`, [id]);
        await c.query(`INSERT INTO asistencias.historial_asistencias(asistencia_id,usuario_id,accion,estado_anterior,estado_nuevo,detalle) VALUES($1,$2,'CANCELACION',$3,'CANCELADA',$4::jsonb)`, [id, req.user.id, a.estado, JSON.stringify({ reason: req.body?.reason || null })]);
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
                // El lÃƒÂ­mite de 60 minutos se calcula por dÃƒÂ­a local de Colombia.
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
            // desde la APK. No modifica asistencias ni borra ubicaciones histÃƒÂ³ricas.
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
            const activeActivity = (await client.query(`SELECT id FROM asistencias.actividades_conductores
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
app.post('/api/driver/assistances/:id/status', { preHandler: auth }, async (req, reply) => {
    if (req.user.rol !== 'CONDUCTOR')
        return reply.code(403).send({ error: 'PERMISO_DENEGADO' });
    const id = req.params.id;
    const n = String(req.body?.status || '');
    const allowed = ['ASIGNADA', 'ACCEPTED', 'EN_CAMINO', 'EN_ASISTENCIA', 'COMPLETADA', 'CANCELADA'];
    if (!allowed.includes(n))
        return reply.code(400).send({ error: 'ESTADO_INVALIDO' });
    const a = (await q('SELECT * FROM asistencias.asistencias WHERE id=$1', [id]))[0];
    if (!a || !sameId(a.conductor_id, req.user.id))
        return reply.code(403).send({ error: 'NO_AUTORIZADO' });
    if (!STATUS_FLOW[a.estado]?.includes(n))
        return reply.code(409).send({ error: 'TRANSICION_ESTADO_NO_PERMITIDA', estadoActual: a.estado, estadoSolicitado: n });
    if (n === 'ASIGNADA' || n === 'ACCEPTED')
        return reply.code(409).send({ error: 'ESTADO_INICIAL_NO_APLICA_AL_CONDUCTOR' });
    const c = await pool.connect();
    try {
        await c.query('BEGIN');
        const old = (await c.query('SELECT * FROM asistencias.asistencias WHERE id=$1 FOR UPDATE', [id])).rows[0];
        const r = await c.query(`UPDATE asistencias.asistencias SET estado=$2,
      aceptada_at=CASE WHEN $2 IN('ACCEPTED','ASIGNADA') AND aceptada_at IS NULL THEN now() ELSE aceptada_at END,
      en_camino_at=CASE WHEN $2='EN_CAMINO' AND en_camino_at IS NULL THEN now() ELSE en_camino_at END,
      en_asistencia_at=CASE WHEN $2='EN_ASISTENCIA' AND en_asistencia_at IS NULL THEN now() ELSE en_asistencia_at END,
      completada_at=CASE WHEN $2='COMPLETADA' AND completada_at IS NULL THEN now() ELSE completada_at END,
      cancelada_at=CASE WHEN $2='CANCELADA' AND cancelada_at IS NULL THEN now() ELSE cancelada_at END,
      updated_at=now() WHERE id=$1 RETURNING *`, [id, n]);
        if (n === 'COMPLETADA' || n === 'CANCELADA')
            await c.query(`UPDATE asistencias.asistencia_asignaciones SET activo=false,finalizado_at=now(),updated_at=now() WHERE asistencia_id=$1 AND activo=true`, [id]);
        await c.query(`INSERT INTO asistencias.historial_asistencias(asistencia_id,usuario_id,accion,estado_anterior,estado_nuevo,detalle) VALUES($1,$2,$3,$4,$5,$6::jsonb)`, [id, req.user.id, `CONDUCTOR_CAMBIO_ESTADO_${n}`, old.estado, n, JSON.stringify({ source: 'driver-api', reason: req.body?.reason || null })]);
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
app.post('/api/driver/location', { preHandler: auth }, async (req, reply) => {
    if (req.user.rol !== 'CONDUCTOR')
        return reply.code(403).send({ error: 'PERMISO_DENEGADO' });
    const b = req.body, lat = Number(b?.latitude), lon = Number(b?.longitude);
    if (!Number.isFinite(lat) || !Number.isFinite(lon))
        return reply.code(400).send({ error: 'COORDENADAS_INVALIDAS' });
    const r = await q(`INSERT INTO asistencias.gps_posiciones(usuario_id,asistencia_id,latitud,longitud,precision_metros,velocidad_kmh,rumbo_grados,registrado_at)
    VALUES($1,$2,$3,$4,$5,$6,$7,now()) RETURNING *`, [req.user.id, b.assistance_id || b.assistanceId || null, lat, lon, (b.accuracy_m ?? b.accuracy ?? null), (b.speed_kmh ?? b.speed ?? null), b.heading || null]);
    return { location: r[0] };
});
// Ruta adicional para la APK tÃƒÆ’Ã‚Â©cnica. Se agrega sin alterar las rutas existentes.
app.post('/api/technician/location', { preHandler: auth }, async (req, reply) => {
    if (req.user.rol !== 'TECNICO')
        return reply.code(403).send({ error: 'PERMISO_DENEGADO' });
    const b = req.body;
    const lat = Number(b?.latitude ?? b?.latitud ?? b?.lat);
    const lon = Number(b?.longitude ?? b?.longitud ?? b?.lon ?? b?.lng);
    if (!Number.isFinite(lat) || !Number.isFinite(lon) || lat < -90 || lat > 90 || lon < -180 || lon > 180)
        return reply.code(400).send({ error: 'COORDENADAS_INVALIDAS' });
    const assistanceId = b?.assistanceId ?? b?.assistance_id ?? null;
    if (assistanceId) {
        const a = (await q(`SELECT tecnico_id FROM asistencias.asistencias WHERE id=$1`, [assistanceId]))[0];
        if (!a)
            return reply.code(404).send({ error: 'ASISTENCIA_NO_ENCONTRADA' });
        if (!sameId(a.tecnico_id, req.user.id))
            return reply.code(403).send({ error: 'ASISTENCIA_NO_AUTORIZADA' });
    }
    const accuracy = b?.accuracy_m ?? b?.accuracy ?? b?.precision_metros ?? null;
    const speed = b?.speed_kmh ?? b?.speed ?? b?.velocidad_kmh ?? null;
    const heading = b?.heading ?? b?.rumbo_grados ?? null;
    const r = await q(`INSERT INTO asistencias.gps_posiciones
    (usuario_id,asistencia_id,latitud,longitud,precision_metros,velocidad_kmh,rumbo_grados,registrado_at)
    VALUES($1,$2,$3,$4,$5,$6,$7,now()) RETURNING *`, [req.user.id, assistanceId, lat, lon, accuracy, speed, heading]);
    return reply.code(201).send({ location: r[0] });
});
app.get('/api/driver/dashboard', { preHandler: auth }, async (req, reply) => {
    if (req.user.rol !== 'CONDUCTOR')
        return reply.code(403).send({ error: 'PERMISO_DENEGADO' });
    const mine = await q(`SELECT a.*,r.nombre recurso_nombre,r.nombre resource,t.nombre_completo tecnico_nombre,t.nombre_completo technician_name,
    t.telefono tecnico_telefono,t.telefono technician_phone,a.direccion_tecnico technician_address,
    a.latitud latitude,a.longitud longitude,a.solicitada_at requested_at,a.estado status
    FROM asistencias.asistencias a LEFT JOIN asistencias.recursos r ON r.id=a.recurso_id
    LEFT JOIN asistencias.usuarios t ON t.id=a.tecnico_id
    WHERE a.conductor_id=$1 AND ((a.created_at AT TIME ZONE 'America/Bogota')::date = (now() AT TIME ZONE 'America/Bogota')::date OR a.estado IN ('ASIGNADA','ACCEPTED','EN_CAMINO','EN_ASISTENCIA')) ORDER BY a.created_at DESC`, [req.user.id]);
    const available = await q(`SELECT a.*,r.nombre recurso_nombre,r.nombre resource,t.nombre_completo tecnico_nombre,t.nombre_completo technician_name,
    t.telefono tecnico_telefono,t.telefono technician_phone,a.direccion_tecnico technician_address,
    a.latitud latitude,a.longitud longitude,a.solicitada_at requested_at,a.estado status
    FROM asistencias.asistencias a LEFT JOIN asistencias.recursos r ON r.id=a.recurso_id
    LEFT JOIN asistencias.usuarios t ON t.id=a.tecnico_id
    WHERE a.estado='NUEVA' AND a.sede_id=$1
    AND NOT EXISTS(SELECT 1 FROM asistencias.asistencia_asignaciones x WHERE x.asistencia_id=a.id AND x.activo=true)
    ORDER BY a.created_at`, [req.user.sedeId]);
    const lunch = (await q(`SELECT *,EXTRACT(EPOCH FROM (COALESCE(fin_at,now())-inicio_at))/60 AS minutos_transcurridos
    FROM asistencias.almuerzos WHERE conductor_id=$1 AND (inicio_at AT TIME ZONE 'America/Bogota')::date = (now() AT TIME ZONE 'America/Bogota')::date ORDER BY (fin_at IS NULL) DESC, inicio_at DESC LIMIT 1`, [req.user.id]))[0] || null;
    const driverStatus = (await q('SELECT estado FROM asistencias.estado_conductores WHERE conductor_id=$1 LIMIT 1', [req.user.id]))[0]?.estado || 'NO_INICIADO';
    return { assignments: mine, assistances: mine, available, lunch, driver_status: driverStatus };
});
app.get('/api/locations/drivers/technician', { preHandler: auth }, async (req, reply) => {
    if (req.user.rol !== 'TECNICO')
        return reply.code(403).send({ error: 'NO_AUTORIZADO' });
    // Conductores asignados a asistencias activas del tÃƒÂ©cnico autenticado,
    // incluyendo estado operativo, actividad actual y ÃƒÂºltima ubicaciÃƒÂ³n GPS.
    return { drivers: await q(`SELECT DISTINCT ON (c.id)
      c.id,c.nombre_completo nombre,c.telefono,
      v.placa,
      g.latitud,g.longitud,g.precision_metros,g.velocidad_kmh,
      g.rumbo_grados,g.registrado_at,
      a.id asistencia_id,a.estado asistencia_estado,
      COALESCE(ec.estado,'DISPONIBLE') AS estado,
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
    FROM asistencias.asistencias a
    JOIN asistencias.usuarios c ON c.id=a.conductor_id
    JOIN asistencias.roles rc ON rc.id=c.rol_id AND rc.codigo='CONDUCTOR'
    LEFT JOIN asistencias.estado_conductores ec ON ec.conductor_id=c.id
    LEFT JOIN LATERAL (
      SELECT
        (SELECT x.inicio_at FROM asistencias.almuerzos x
         WHERE x.conductor_id=c.id
           AND (x.inicio_at AT TIME ZONE 'America/Bogota')::date=(now() AT TIME ZONE 'America/Bogota')::date
         ORDER BY (x.fin_at IS NULL) DESC,x.inicio_at DESC LIMIT 1) AS inicio_almuerzo,
        (SELECT x.fin_at FROM asistencias.almuerzos x
         WHERE x.conductor_id=c.id
           AND (x.inicio_at AT TIME ZONE 'America/Bogota')::date=(now() AT TIME ZONE 'America/Bogota')::date
         ORDER BY (x.fin_at IS NULL) DESC,x.inicio_at DESC LIMIT 1) AS fin_almuerzo,
        COALESCE((SELECT SUM(CASE WHEN x.fin_at IS NULL
          THEN GREATEST(0,EXTRACT(EPOCH FROM (now()-x.inicio_at))/60)
          ELSE COALESCE(x.duracion_minutos,0)
          END)
          FROM asistencias.almuerzos x
          WHERE x.conductor_id=c.id
            AND (x.inicio_at AT TIME ZONE 'America/Bogota')::date=(now() AT TIME ZONE 'America/Bogota')::date),0) AS minutos_consumidos_almuerzo,
        EXISTS(SELECT 1 FROM asistencias.almuerzos x
          WHERE x.conductor_id=c.id AND x.fin_at IS NULL
            AND (x.inicio_at AT TIME ZONE 'America/Bogota')::date=(now() AT TIME ZONE 'America/Bogota')::date) AS almuerzo_activo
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
    WHERE a.tecnico_id=$1
      AND a.estado IN ('ASIGNADA','ACCEPTED','EN_CAMINO','EN_ASISTENCIA')
      AND c.activo=true
    ORDER BY c.id,g.registrado_at DESC`, [req.user.id]) };
});
app.get('/api/assistances/:id/route-context', { preHandler: auth }, async (req, reply) => {
    const id = req.params.id;
    const a = (await q(`SELECT a.*,t.nombre_completo tecnico_nombre,c.nombre_completo conductor_nombre,c.telefono conductor_telefono,
      c.id conductor_id,r.nombre recurso_nombre
      FROM asistencias.asistencias a
      LEFT JOIN asistencias.usuarios t ON t.id=a.tecnico_id
      LEFT JOIN asistencias.usuarios c ON c.id=a.conductor_id
      LEFT JOIN asistencias.recursos r ON r.id=a.recurso_id WHERE a.id=$1`, [id]))[0];
    if (!a)
        return reply.code(404).send({ error: 'ASISTENCIA_NO_ENCONTRADA' });
    const visible = (req.user.rol === 'ADMIN' && (!req.user.sedeId || sameId(a.sede_id, req.user.sedeId))) ||
        (req.user.rol === 'TECNICO' && sameId(a.tecnico_id, req.user.id)) ||
        (req.user.rol === 'CONDUCTOR' && sameId(a.conductor_id, req.user.id)) ||
        (req.user.rol === 'GESTOR' && sameId(a.sede_id, req.user.sedeId));
    if (!visible)
        return reply.code(403).send({ error: 'NO_AUTORIZADO' });
    const prior = await q(`SELECT a.id,a.tecnico_id,t.nombre_completo tecnico_nombre,r.nombre recurso_nombre,a.estado
    FROM asistencias.asistencias a JOIN asistencias.usuarios t ON t.id=a.tecnico_id
    LEFT JOIN asistencias.recursos r ON r.id=a.recurso_id
    WHERE a.conductor_id=$1 AND a.id<>$2 AND a.estado IN('ASIGNADA','ACCEPTED','EN_CAMINO','EN_ASISTENCIA')
    ORDER BY a.solicitada_at`, [a.conductor_id, id]);
    const driverGps = a.conductor_id ? (await q(`SELECT latitud latitude,longitud longitude,
      precision_metros precision,velocidad_kmh speed,rumbo_grados heading,registrado_at "recordedAt"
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
app.get('/api/locations/drivers/manager', { preHandler: auth }, async (req, reply) => {
    if (req.user.rol !== 'GESTOR' && req.user.rol !== 'ADMIN')
        return reply.code(403).send({ error: 'NO_AUTORIZADO' });
    const params = [];
    let scope = '';
    if (req.user.rol === 'GESTOR' || req.user.scope === 'PANEL' || (req.user.rol === 'ADMIN' && req.user.sedeId)) {
        if (!req.user.sedeId)
            return reply.code(403).send({ error: 'SEDE_NO_ASIGNADA' });
        params.push(req.user.sedeId);
        scope = 'AND u.sede_id=$1';
    }
    return { drivers: await q(`SELECT u.id,u.nombre_completo nombre,u.telefono,u.sede_id,
      v.placa,g.latitud,g.longitud,g.precision_metros,g.velocidad_kmh,g.rumbo_grados,
      g.registrado_at,COALESCE(ec.estado,'DISPONIBLE') AS estado,
      ac.tipo AS actividad_tipo,ac.descripcion AS actividad_descripcion,
      COALESCE(ac.descripcion,ac.observacion,ac.tipo,
        CASE ec.estado
          WHEN 'EN_ALMUERZO' THEN 'EN_ALMUERZO'
          WHEN 'VEHICULO_VARADO' THEN 'VEHICULO_VARADO'
          WHEN 'OTRA_ACTIVIDAD' THEN 'OTRA_ACTIVIDAD'
          ELSE NULL
        END) AS actividad,
      ec.actualizado_at AS estado_actualizado_at,ec.finalizado_at,
      alm.inicio_almuerzo,alm.fin_almuerzo,
      alm.minutos_consumidos_almuerzo,
      GREATEST(0,60-COALESCE(alm.minutos_consumidos_almuerzo,0)) AS minutos_restantes_almuerzo,
      COALESCE(alm.almuerzo_activo,false) AS almuerzo_activo
    FROM asistencias.usuarios u
    JOIN asistencias.roles r ON r.id=u.rol_id AND r.codigo='CONDUCTOR'
    LEFT JOIN asistencias.estado_conductores ec ON ec.conductor_id=u.id
    LEFT JOIN LATERAL (
      SELECT
        (SELECT x.inicio_at FROM asistencias.almuerzos x
         WHERE x.conductor_id=u.id
           AND (x.inicio_at AT TIME ZONE 'America/Bogota')::date=(now() AT TIME ZONE 'America/Bogota')::date
         ORDER BY (x.fin_at IS NULL) DESC,x.inicio_at DESC LIMIT 1) AS inicio_almuerzo,
        (SELECT x.fin_at FROM asistencias.almuerzos x
         WHERE x.conductor_id=u.id
           AND (x.inicio_at AT TIME ZONE 'America/Bogota')::date=(now() AT TIME ZONE 'America/Bogota')::date
         ORDER BY (x.fin_at IS NULL) DESC,x.inicio_at DESC LIMIT 1) AS fin_almuerzo,
        COALESCE((SELECT SUM(CASE WHEN x.fin_at IS NULL
          THEN GREATEST(0,EXTRACT(EPOCH FROM (now()-x.inicio_at))/60)
          ELSE COALESCE(x.duracion_minutos,0)
          END)
          FROM asistencias.almuerzos x
          WHERE x.conductor_id=u.id
            AND (x.inicio_at AT TIME ZONE 'America/Bogota')::date=(now() AT TIME ZONE 'America/Bogota')::date),0) AS minutos_consumidos_almuerzo,
        EXISTS(SELECT 1 FROM asistencias.almuerzos x
          WHERE x.conductor_id=u.id AND x.fin_at IS NULL
            AND (x.inicio_at AT TIME ZONE 'America/Bogota')::date=(now() AT TIME ZONE 'America/Bogota')::date) AS almuerzo_activo
    ) alm ON true
    LEFT JOIN LATERAL (SELECT gp.* FROM asistencias.gps_posiciones gp
      WHERE gp.usuario_id=u.id ORDER BY gp.registrado_at DESC LIMIT 1) g ON true
    LEFT JOIN LATERAL (SELECT vh.placa FROM asistencias.vehiculo_conductores vc
      JOIN asistencias.vehiculos vh ON vh.id=vc.vehiculo_id
      WHERE vc.conductor_id=u.id AND vc.hasta_at IS NULL LIMIT 1) v ON true
    LEFT JOIN LATERAL (SELECT a.tipo,a.descripcion,a.observacion FROM asistencias.actividades_conductores a
      WHERE a.conductor_id=u.id AND a.fin_at IS NULL
      ORDER BY a.inicio_at DESC LIMIT 1) ac ON true
    WHERE u.activo=true AND COALESCE(ec.estado,'DISPONIBLE') <> 'FINALIZADO' ${scope}
    ORDER BY u.nombre_completo`, params) };
});
app.post('/api/locations', { preHandler: auth }, async (req, reply) => {
    const b = req.body, lat = Number(b?.latitude), lon = Number(b?.longitude);
    if (!Number.isFinite(lat) || !Number.isFinite(lon))
        return reply.code(400).send({ error: 'COORDENADAS_INVALIDAS' });
    if (b.assistanceId) {
        const a = (await q(`SELECT tecnico_id,conductor_id,sede_id FROM asistencias.asistencias WHERE id=$1`, [b.assistanceId]))[0];
        const ok = a && ((req.user.rol === 'ADMIN' && (!req.user.sedeId || sameId(a.sede_id, req.user.sedeId))) || (req.user.rol === 'TECNICO' && sameId(a.tecnico_id, req.user.id)) || (req.user.rol === 'CONDUCTOR' && sameId(a.conductor_id, req.user.id)) || (req.user.rol === 'GESTOR' && sameId(a.sede_id, req.user.sedeId)));
        if (!ok)
            return reply.code(403).send({ error: 'ASISTENCIA_NO_AUTORIZADA' });
    }
    const r = await q(`INSERT INTO asistencias.gps_posiciones
    (usuario_id,asistencia_id,latitud,longitud,precision_metros,velocidad_kmh,rumbo_grados,registrado_at)
    VALUES($1,$2,$3,$4,$5,$6,$7,now()) RETURNING *`, [req.user.id, b.assistanceId || null, lat, lon, b.accuracy ?? null, b.speed ?? null, b.heading ?? null]);
    return { location: r[0] };
});
app.get('/api/locations/assistance/:id', { preHandler: auth }, async (req, reply) => {
    const id = req.params.id, a = (await q('SELECT * FROM asistencias.asistencias WHERE id=$1', [id]))[0];
    if (!a)
        return reply.code(404).send({ error: 'ASISTENCIA_NO_ENCONTRADA' });
    const ok = (req.user.rol === 'ADMIN' && (!req.user.sedeId || sameId(a.sede_id, req.user.sedeId))) || (req.user.rol === 'TECNICO' && sameId(a.tecnico_id, req.user.id)) ||
        (req.user.rol === 'CONDUCTOR' && sameId(a.conductor_id, req.user.id)) || (req.user.rol === 'GESTOR' && sameId(a.sede_id, req.user.sedeId));
    if (!ok)
        return reply.code(403).send({ error: 'NO_AUTORIZADO' });
    return { positions: await q('SELECT * FROM asistencias.gps_posiciones WHERE asistencia_id=$1 ORDER BY registrado_at', [id]) };
});
app.post('/api/lunch/start', { preHandler: auth }, async (req, reply) => {
    if (req.user.rol !== 'CONDUCTOR')
        return reply.code(403).send({ error: 'PERMISO_DENEGADO' });
    const active = (await q(`SELECT id FROM asistencias.almuerzos WHERE conductor_id=$1 AND fin_at IS NULL ORDER BY inicio_at DESC LIMIT 1`, [req.user.id]))[0];
    if (active)
        return reply.code(409).send({ error: 'ALMUERZO_YA_ACTIVO', lunchId: active.id });
    const r = await q(`INSERT INTO asistencias.almuerzos(conductor_id,inicio_at,observacion) VALUES($1,now(),$2) RETURNING *`, [req.user.id, req.body?.observation || null]);
    return { lunch: r[0], maxMinutes: 60 };
});
app.post('/api/lunch/end', { preHandler: auth }, async (req, reply) => {
    if (req.user.rol !== 'CONDUCTOR')
        return reply.code(403).send({ error: 'PERMISO_DENEGADO' });
    const r = await q(`UPDATE asistencias.almuerzos SET fin_at=now() WHERE conductor_id=$1 AND fin_at IS NULL RETURNING *`, [req.user.id]);
    if (!r[0])
        return reply.code(404).send({ error: 'ALMUERZO_NO_ACTIVO' });
    return { lunch: r[0] };
});
app.post('/api/activities/start', { preHandler: auth }, async (req, reply) => {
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
app.post('/api/activities/:id/end', { preHandler: auth }, async (req, reply) => {
    if (req.user.rol !== 'CONDUCTOR')
        return reply.code(403).send({ error: 'PERMISO_DENEGADO' });
    const r = await q(`UPDATE asistencias.actividades_conductores SET fin_at=now(),updated_at=now()
    WHERE id=$1 AND conductor_id=$2 AND fin_at IS NULL RETURNING *`, [req.params.id, req.user.id]);
    if (!r[0])
        return reply.code(404).send({ error: 'ACTIVIDAD_NO_ACTIVA' });
    return { activity: r[0] };
});
app.get('/api/usuarios', { preHandler: auth }, async (req, reply) => {
    const user = req.user;
    if (user.scope !== 'PANEL' || String(user.rol || '').toUpperCase() !== 'ADMIN')
        return reply.code(403).send({ error: 'SOLO_ADMINISTRADORES_DEL_PANEL' });
    if (!user.sedeId)
        return reply.code(403).send({ error: 'SEDE_NO_ASIGNADA' });
    const usuarios = await q(`
    SELECT u.id,u.cedula,u.nombre_completo,u.telefono,u.rol_id,
           r.codigo AS rol_codigo,r.nombre AS rol_nombre,
           u.sede_id,s.nombre AS sede_nombre,u.activo,u.created_at,u.updated_at
    FROM asistencias.usuarios u
    JOIN asistencias.roles r ON r.id=u.rol_id
    LEFT JOIN asistencias.sedes s ON s.id=u.sede_id
    WHERE u.sede_id=$1
    ORDER BY u.nombre_completo
  `, [user.sedeId]);
    return { usuarios };
});
app.post('/api/usuarios', { preHandler: auth }, async (req, reply) => {
    const user = req.user;
    if (user.scope !== 'PANEL' || String(user.rol || '').toUpperCase() !== 'ADMIN')
        return reply.code(403).send({ error: 'SOLO_ADMINISTRADORES_DEL_PANEL' });
    const body = req.body || {};
    const cedula = String(body.cedula || '').trim();
    const nombre = String(body.nombre_completo || '').trim();
    const password = cedula; // ContraseÃ±a inicial igual a la cÃ©dula.
    const telefono = String(body.telefono || '').trim() || null;
    const rolId = Number(body.rol_id);
    const sedeId = Number(user.sedeId);
    if (!Number.isSafeInteger(sedeId) || sedeId <= 0)
        return reply.code(403).send({ error: 'SEDE_NO_ASIGNADA' });
    if (body.sede_id != null && String(body.sede_id).trim() !== '' &&
        Number(body.sede_id) !== sedeId)
        return reply.code(403).send({ error: 'SEDE_NO_AUTORIZADA' });
    if (!cedula || !nombre || !password)
        return reply.code(400).send({ error: 'CEDULA_NOMBRE_Y_PASSWORD_OBLIGATORIOS' });
    if (![1, 3, 4].includes(rolId))
        return reply.code(400).send({ error: 'ROL_INVALIDO' });
    if (sedeId !== null && (!Number.isSafeInteger(sedeId) || sedeId <= 0))
        return reply.code(400).send({ error: 'SEDE_INVALIDA' });
    const rolesActivos = await q(`SELECT id FROM asistencias.roles
     WHERE id=$1 AND activo=TRUE AND codigo IN ('ADMIN','TECNICO','CONDUCTOR')`, [rolId]);
    if (!rolesActivos.length)
        return reply.code(400).send({ error: 'ROL_INACTIVO_O_INVALIDO' });
    if (sedeId !== null) {
        const sedesActivas = await q(`SELECT id FROM asistencias.sedes WHERE id=$1 AND activa=TRUE`, [sedeId]);
        if (!sedesActivas.length)
            return reply.code(400).send({ error: 'SEDE_INACTIVA_O_INEXISTENTE' });
    }
    try {
        const passwordHash = await bcrypt.hash(password, 10);
        const rows = await q(`
      INSERT INTO asistencias.usuarios
        (cedula,nombre_completo,telefono,rol_id,password_hash,activo,created_at,updated_at,sede_id)
      VALUES ($1,$2,$3,$4,$5,TRUE,NOW(),NOW(),$6)
      RETURNING id,cedula,nombre_completo,telefono,rol_id,sede_id,activo,created_at,updated_at
    `, [cedula, nombre, telefono, rolId, passwordHash, sedeId]);
        return reply.code(201).send({ ok: true, usuario: rows[0] });
    }
    catch (e) {
        if (e?.code === '23505')
            return reply.code(409).send({ error: 'CEDULA_YA_EXISTE' });
        throw e;
    }
});
app.delete('/api/usuarios/:id', { preHandler: auth }, async (req, reply) => {
    const user = req.user;
    if (user.scope !== 'PANEL' || String(user.rol || '').toUpperCase() !== 'ADMIN')
        return reply.code(403).send({ error: 'SOLO_ADMINISTRADORES_DEL_PANEL' });
    const id = String(req.params.id || '').trim();
    if (!/^\d+$/.test(id) || Number(id) <= 0)
        return reply.code(400).send({ error: 'ID_USUARIO_INVALIDO' });
    try {
        if (!user.sedeId)
            return reply.code(403).send({ error: 'SEDE_NO_ASIGNADA' });
        const rows = await q(`DELETE FROM asistencias.usuarios WHERE id=$1 AND sede_id=$2 RETURNING id,cedula,nombre_completo`, [id, user.sedeId]);
        if (!rows.length)
            return reply.code(404).send({ error: 'USUARIO_NO_ENCONTRADO' });
        return { ok: true, usuario: rows[0] };
    }
    catch (e) {
        if (e?.code === '23503')
            return reply.code(409).send({ error: 'USUARIO_CON_REGISTROS_RELACIONADOS' });
        throw e;
    }
});
app.setErrorHandler((e, _r, reply) => { app.log.error(e); reply.code(500).send({ error: 'ERROR_INTERNO' }); });
app.addHook('onClose', async () => { clearInterval(lunchExpiryTimer); await pool.end(); });
app.listen({ port: Number(process.env.PORT || 3000), host: '0.0.0.0' });
