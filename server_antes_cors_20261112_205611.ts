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
await app.register(cors, { origin: process.env.CORS_ORIGIN || true });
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

        account = (await q(
            `SELECT u.id,u.usuario,u.rol,u.sede_id,u.activo,
                    s.activa AS sede_activa
             FROM asistencias.usuarios_panel u
             LEFT JOIN asistencias.sedes s ON s.id=u.sede_id
             WHERE u.id=$1 LIMIT 1`,
            [tokenUser.id]
        ))[0];

        if (!account || !account.activo ||
            String(account.rol).toUpperCase() !== String(tokenUser.rol).toUpperCase() ||
            String(account.usuario).toLowerCase() !== String(tokenUser.username || tokenUser.cedula).toLowerCase() ||
            String(account.sede_id ?? '') !== String(tokenUser.sedeId ?? '') ||
            (account.sede_id != null && account.sede_activa !== true)) {
            return reply.code(401).send({ error: 'CUENTA_INACTIVA_O_MODIFICADA' });
        }

    } else if (tokenUser.authSource === 'USUARIOS') {
        account = (await q(
            `SELECT u.id,u.cedula,u.activo,r.codigo AS rol,u.sede_id
             FROM asistencias.usuarios u
             JOIN asistencias.roles r ON r.id=u.rol_id AND r.activo=TRUE
             JOIN asistencias.sedes s ON s.id=u.sede_id AND s.activa=TRUE
             WHERE u.id=$1 LIMIT 1`,
            [tokenUser.id]
        ))[0];

        if (!account || !account.activo ||
            String(account.rol).toUpperCase() !== String(tokenUser.rol).toUpperCase() ||
            String(account.cedula).toLowerCase() !== String(tokenUser.cedula).toLowerCase() ||
            String(account.sede_id ?? '') !== String(tokenUser.sedeId ?? '') ||
            (tokenUser.scope === 'PANEL' && account.rol !== 'ADMIN')) {
            return reply.code(401).send({ error: 'CUENTA_INACTIVA_O_MODIFICADA' });
        }

    } else {
        return reply.code(401).send({ error: 'ORIGEN_DE_SESION_INVALIDO' });
    }
}
function roles(req, a) { return a.includes(req.user.rol); }
async function q(sql, v = []) { return (await pool.query(sql, v)).rows; }
async function isGlobalPanelAdmin(user) {
    if (!user || user.scope !== 'PANEL' || !user.id) return false;
    const rows = await q(`
      SELECT 1
      FROM asistencias.usuarios_panel u
      JOIN asistencias.administradores_globales ag ON ag.usuario_panel_id = u.id
      WHERE u.id = $1 AND u.activo = TRUE AND u.rol = 'ADMIN' AND ag.activo = TRUE
      LIMIT 1
    `, [user.id]);
    return rows.length > 0;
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
        const generalRows = await q(`SELECT u.id,u.cedula,u.nombre_completo,u.password_hash,u.activo,r.codigo AS rol,u.sede_id
          FROM asistencias.usuarios u
          JOIN asistencias.roles r ON r.id=u.rol_id
          JOIN asistencias.sedes s ON s.id=u.sede_id AND s.activa=true
          WHERE LOWER(u.cedula)=LOWER($1) LIMIT 1`, [username]);
        const gu = generalRows[0];
        if (!gu || !gu.activo || gu.rol !== 'ADMIN' || !gu.sede_id ||
            !gu.password_hash || !(await bcrypt.compare(password, gu.password_hash)))
            return reply.code(401).send({ error: 'CREDENCIALES_INVALIDAS' });
        const panelUser = { id: gu.id, cedula: gu.cedula, nombre: gu.nombre_completo,
            rol: 'ADMIN', sedeId: gu.sede_id, scope: 'PANEL', username: gu.cedula, authSource: 'USUARIOS' };
        return { token: app.jwt.sign(panelUser, { expiresIn: '12h' }), user: panelUser };
    }
    if (!u || !u.activo || !u.password_hash || !(await verifyPanelPassword(password, u.password_hash)))
        return reply.code(401).send({ error: 'CREDENCIALES_INVALIDAS' });
    await q(`UPDATE asistencias.usuarios_panel SET ultimo_acceso_at=NOW(),actualizado_at=NOW() WHERE id=$1`, [u.id]);
    const user = { id: u.id, cedula: u.usuario, nombre: u.nombre_completo, rol: u.rol, sedeId: u.sede_id, scope: 'PANEL', username: u.usuario, authSource: 'USUARIOS_PANEL' };
    return { token: app.jwt.sign(user, { expiresIn: '12h' }), user };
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
    const r = await q(`SELECT u.id,u.cedula,u.nombre_completo,u.password_hash,u.activo,r.codigo rol,u.sede_id
    FROM asistencias.usuarios u JOIN asistencias.roles r ON r.id=u.rol_id WHERE u.cedula=$1`, [String(b.cedula).trim()]);
    const u = r[0];
    if (!u || !u.activo || !u.password_hash || !(await bcrypt.compare(String(b.password), u.password_hash)))
        return reply.code(401).send({ error: 'CREDENCIALES_INVALIDAS' });
    const user = { id: u.id, cedula: u.cedula, nombre: u.nombre_completo, rol: u.rol, sedeId: u.sede_id, authSource: 'USUARIOS' };
    return { token: app.jwt.sign(user, { expiresIn: '12h' }), user };
});
app.get('/api/me', { preHandler: auth }, async (req) => ({ user: req.user }));
// Segunda clave exclusiva para la secciÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â³n ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â«API y permisosÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â».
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
    if (await isGlobalPanelAdmin(req.user)) {
        return { sedes: await q(`SELECT * FROM asistencias.sedes ORDER BY nombre`) };
    }
    return { sedes: req.user.sedeId ? await q(`SELECT * FROM asistencias.sedes WHERE id=$1 AND activa=true`, [req.user.sedeId]) : [] };
});
app.post('/api/sedes', { preHandler: auth }, async (req, reply) => {
    if (!(await isGlobalPanelAdmin(req.user)) && (req.user.scope === 'PANEL' || String(req.user.rol || '').toUpperCase() !== 'ADMIN'))
        return reply.code(403).send({ error: 'No autorizado' });
    const body = req.body || {};
    const codigo = String(body.codigo || '').trim();
    const nombre = String(body.nombre || '').trim();
    const ciudad = String(body.ciudad || '').trim();
    const departamento = String(body.departamento || 'AtlÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ntico').trim();
    if (!codigo || !nombre || !ciudad || !departamento)
        return reply.code(400).send({ error: 'CÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â³digo, nombre, ciudad y departamento son obligatorios' });
    try {
        const rows = await q(`INSERT INTO asistencias.sedes (codigo,nombre,ciudad,departamento,activa)
       VALUES ($1,$2,$3,$4,TRUE) RETURNING *`, [codigo, nombre, ciudad, departamento]);
        return reply.code(201).send({ sede: rows[0] });
    }
    catch (e) {
        if (e && e.code === '23505')
            return reply.code(409).send({ error: 'Ya existe una sede con ese cÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â³digo' });
        throw e;
    }
});
app.patch('/api/sedes/:id/estado', { preHandler: auth }, async (req, reply) => {
    const esAdminGlobal = await isGlobalPanelAdmin(req.user);
    const esAdmin = String(req.user.rol || '').toUpperCase() === 'ADMIN';
    const esPropiaSede = req.user.sedeId != null && String(req.user.sedeId) === String(req.params.id);
    if (!esAdminGlobal && !esPropiaSede)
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
    if (!(await isGlobalPanelAdmin(req.user)) && (req.user.scope === 'PANEL' || String(req.user.rol || '').toUpperCase() !== 'ADMIN'))
        return reply.code(403).send({ error: 'No autorizado' });
    const id = String(req.params.id || '').trim();
    if (!/^\d+$/.test(id))
        return reply.code(400).send({ error: 'ID de sede invÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡lido' });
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
// Ubicaciones de atenciÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â³n configurables por sede. La sede administrativa no cambia.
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
    if (req.user.scope !== 'PANEL' || String(req.user.rol || '').toUpperCase() !== 'ADMIN')
        return reply.code(403).send({ error: 'SOLO_ADMINISTRADORES_DEL_PANEL' });
    const b = req.body || {};
    const sedeId = Number(b.sedeId ?? b.sede_id);
    const nombre = String(b.nombre || '').trim();
    if (!Number.isSafeInteger(sedeId) || sedeId <= 0 || !nombre)
        return reply.code(400).send({ error: 'SEDE_Y_NOMBRE_REQUERIDOS' });
    if (Number(req.user.sedeId) !== sedeId) return reply.code(403).send({ error: 'SEDE_NO_AUTORIZADA' });
    if (nombre.length > 120) return reply.code(400).send({ error: 'NOMBRE_DEMASIADO_LARGO' });
    const sede = await q(`SELECT id FROM asistencias.sedes WHERE id=$1 AND activa=true`, [sedeId]);
    if (!sede.length) return reply.code(400).send({ error: 'SEDE_NO_ENCONTRADA_O_INACTIVA' });
    try {
        const rows = await q(`INSERT INTO asistencias.ubicaciones_atencion(sede_id,nombre,activa)
          VALUES($1,$2,TRUE) RETURNING id,sede_id,nombre,activa,created_at,updated_at`, [sedeId,nombre]);
        return reply.code(201).send({ location: rows[0] });
    } catch (e) {
        if (e && e.code === '23505') return reply.code(409).send({ error: 'UBICACION_YA_EXISTE_EN_ESTA_SEDE' });
        throw e;
    }
});
app.patch('/api/assistance-locations/:id/estado', { preHandler: auth }, async (req, reply) => {
    if (req.user.scope !== 'PANEL' || String(req.user.rol || '').toUpperCase() !== 'ADMIN')
        return reply.code(403).send({ error: 'SOLO_ADMINISTRADORES_DEL_PANEL' });
    if (typeof req.body?.activa !== 'boolean') return reply.code(400).send({ error: 'EL_CAMPO_ACTIVA_ES_REQUERIDO' });

    const globalAdmin = await isGlobalPanelAdmin(req.user);
    if (!globalAdmin && !req.user.sedeId)
        return reply.code(403).send({ error: 'SEDE_NO_ASIGNADA' });

    const rows = await q(`UPDATE asistencias.ubicaciones_atencion SET activa=$1,updated_at=NOW()
      WHERE id=$2 AND ($3::bigint IS NULL OR sede_id=$3) RETURNING id,sede_id,nombre,activa,updated_at`,
      [req.body.activa, req.params.id, globalAdmin ? null : req.user.sedeId]);
    if (!rows.length) return reply.code(404).send({ error: 'UBICACION_NO_ENCONTRADA' });
    return { location: rows[0] };
});

app.delete('/api/assistance-locations/:id', { preHandler: auth }, async (req, reply) => {
    if (req.user?.scope !== 'PANEL' || String(req.user?.rol || '').toUpperCase() !== 'ADMIN')
        return reply.code(403).send({ error: 'SOLO_ADMINISTRADORES_DEL_PANEL' });

    const id = Number(req.params.id);
    if (!Number.isSafeInteger(id) || id <= 0)
        return reply.code(400).send({ error: 'ID_DE_UBICACION_INVALIDO' });

    try {
        const globalAdmin = await isGlobalPanelAdmin(req.user);
        if (!globalAdmin && !req.user.sedeId)
            return reply.code(403).send({ error: 'SEDE_NO_ASIGNADA' });

        const rows = await q(
            `WITH ubicacion AS (     SELECT id     FROM asistencias.ubicaciones_atencion     WHERE id=$1 AND ($2::bigint IS NULL OR sede_id=$2) ), eliminadas AS (     DELETE FROM asistencias.asistencias a     USING ubicacion u     WHERE a.ubicacion_atencion_id=u.id     RETURNING a.id ) DELETE FROM asistencias.ubicaciones_atencion ua USING ubicacion u WHERE ua.id=u.id RETURNING ua.id,ua.nombre,(SELECT COUNT(*) FROM eliminadas)::int AS asistencias_eliminadas`,
            [id, globalAdmin ? null : req.user.sedeId]
        );
        if (!rows.length)
            return reply.code(404).send({ error: 'UBICACION_NO_ENCONTRADA' });

        return { ok: true, location: rows[0] };
    } catch (e) {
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
        if (!validLocation.length) return reply.code(400).send({ error: 'UBICACION_NO_VALIDA_PARA_ESTA_SEDE' });
        locationId = Number(locationIdRaw);
    } else if (activeLocations.length > 0) {
        return reply.code(400).send({ error: 'UBICACION_ATENCION_REQUERIDA' });
    }
    const r = await q(`INSERT INTO asistencias.asistencias
    (tecnico_id,recurso_id,recurso_otro,observacion,direccion_tecnico,latitud,longitud,estado,sede_id,ubicacion_atencion_id)
    VALUES($1,$2,$3,$4,$5,$6,$7,'NUEVA',$8,$9) RETURNING *`, [req.user.id, b.requestedResourceId || null, b.customResourceText || null, null,
        b.technicianAddress || null, b.latitude ?? null, b.longitude ?? null, req.user.sedeId, locationId]);
    return reply.code(201).send({ assistance: r[0] });
});
app.get('/api/assistances/mine', { preHandler: auth }, async (req) => {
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
app.get('/api/assistances/available', { preHandler: auth }, async (req, reply) => {
    if (!roles(req, ['CONDUCTOR', 'GESTOR', 'ADMIN']))
        return reply.code(403).send({ error: 'PERMISO_DENEGADO' });
    const sede = req.user.sedeId;
    if (!sede) return reply.code(403).send({ error: 'SEDE_NO_ASIGNADA' });
    return { assistances: await q(`SELECT a.*,r.nombre recurso_nombre,t.nombre_completo tecnico_nombre,t.telefono tecnico_telefono
    FROM asistencias.asistencias a LEFT JOIN asistencias.recursos r ON r.id=a.recurso_id
    LEFT JOIN asistencias.usuarios t ON t.id=a.tecnico_id
    WHERE a.estado='NUEVA' AND ($1::bigint IS NULL OR a.sede_id=$1)
    AND NOT EXISTS(SELECT 1 FROM asistencias.asistencia_asignaciones x WHERE x.asistencia_id=a.id AND x.activo=true)
    AND EXISTS (
        SELECT 1 FROM asistencias.estado_conductores ec
        WHERE ec.conductor_id=$2
          AND ec.ruta_activa=true
          AND ec.ruta_fecha=(now() AT TIME ZONE 'America/Bogota')::date
    )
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

        const actividad = await c.query(`
            SELECT tipo
            FROM asistencias.actividades_conductores
            WHERE conductor_id=$1 AND fin_at IS NULL
            LIMIT 1
        `, [cid]);

        if (actividad.rows[0] &&
            !['DISPONIBLE', 'ALMUERZO'].includes(actividad.rows[0].tipo)) {
            await c.query('ROLLBACK');
            return reply.code(409).send({
                error: 'CONDUCTOR_EN_ACTIVIDAD',
                actividad: actividad.rows[0].tipo
            });
        }

        // Verificar si la escalera ya está asignada a otro conductor.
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

            // Evitar confirmar una reasignación si cambió el conductor
            // mientras el gestor tenía abierto el aviso.
            if (Number(b.expectedCurrentConductorId) !== currentConductorId) {
                await c.query('ROLLBACK');

                return reply.code(409).send({
                    error: 'REASIGNACION_CAMBIO',
                    message: 'La asignación cambió. Actualiza la información e intenta nuevamente.'
                });
            }
        }

        // Cerrar el registro anterior conservando su historial.
        await c.query(`
            UPDATE asistencias.asistencia_asignaciones
            SET activo=false,
                finalizado_at=COALESCE(finalizado_at,now()),
                updated_at=now()
            WHERE asistencia_id=$1 AND activo=true
        `, [id]);

        // Crear el registro de la nueva asignación.
        const r = await c.query(`
            INSERT INTO asistencias.asistencia_asignaciones
                (asistencia_id,conductor_id,asignado_por,observacion)
            VALUES($1,$2,$3,$4)
            RETURNING *
        `, [id, cid, req.user.id, b.observation || null]);

        // Conservar el estado operativo actual.
        // Solo una asistencia NUEVA pasa a ASIGNADA.
        await c.query(`
            UPDATE asistencias.asistencias
            SET conductor_id=$2,
                estado=CASE
                    WHEN estado='NUEVA' THEN 'ASIGNADA'
                    ELSE estado
                END,
                asignada_at=COALESCE(asignada_at,now()),
                updated_at=now()
            WHERE id=$1
        `, [id, cid]);

        // Registrar la asignación o reasignación de la escalera
        // dentro de la misma transacción.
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
        const ok = (req.user.rol === 'ADMIN' && sameId(a.sede_id, req.user.sedeId)) ||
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
        if (req.user.rol === 'TECNICO' && !['CANCELADA', 'COMPLETADA'].includes(n)) {
            await c.query('ROLLBACK');
            return reply.code(403).send({ error: 'TECNICO_SOLO_PUEDE_CANCELAR_O_COMPLETAR' });
        }
        if (req.user.rol === 'CONDUCTOR' && !['ACCEPTED', 'EN_CAMINO', 'EN_ASISTENCIA', 'COMPLETADA', 'CANCELADA'].includes(n)) {
            await c.query('ROLLBACK');
            return reply.code(403).send({ error: 'ESTADO_NO_PERMITIDO_AL_CONDUCTOR' });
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
    const allowed = (req.user.rol === 'ADMIN' && sameId(a.sede_id, req.user.sedeId)) ||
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
            RETURNING ruta_activa AS route_active, ruta_fecha AS route_date
        `, [req.user.id]);
    } else {
        result = await q(`
            UPDATE asistencias.estado_conductores
            SET ruta_activa = false,
                ruta_fecha = NULL,
                updated_at = now()
            WHERE conductor_id = $1
            RETURNING ruta_activa AS route_active, ruta_fecha AS route_date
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
                // El lÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â­mite de 60 minutos se calcula por dÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â­a local de Colombia.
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
            // desde la APK. No modifica asistencias ni borra ubicaciones histÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â³ricas.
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
        const r = await c.query(`UPDATE asistencias.asistencias SET estado=$2::varchar,
      aceptada_at=CASE WHEN $2::varchar IN('ACCEPTED','ASIGNADA') AND aceptada_at IS NULL THEN now() ELSE aceptada_at END,
      en_camino_at=CASE WHEN $2::varchar='EN_CAMINO' AND en_camino_at IS NULL THEN now() ELSE en_camino_at END,
      en_asistencia_at=CASE WHEN $2::varchar='EN_ASISTENCIA' AND en_asistencia_at IS NULL THEN now() ELSE en_asistencia_at END,
      completada_at=CASE WHEN $2::varchar='COMPLETADA' AND completada_at IS NULL THEN now() ELSE completada_at END,
      cancelada_at=CASE WHEN $2::varchar='CANCELADA' AND cancelada_at IS NULL THEN now() ELSE cancelada_at END,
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
// Ruta adicional para la APK tÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©cnica. Se agrega sin alterar las rutas existentes.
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
    AND EXISTS (
        SELECT 1 FROM asistencias.estado_conductores ec
        WHERE ec.conductor_id=$2
          AND ec.ruta_activa=true
          AND ec.ruta_fecha=(now() AT TIME ZONE 'America/Bogota')::date
    )
    ORDER BY a.created_at`, [req.user.sedeId, req.user.id]);
    const lunch = (await q(`SELECT *,EXTRACT(EPOCH FROM (COALESCE(fin_at,now())-inicio_at))/60 AS minutos_transcurridos
    FROM asistencias.almuerzos WHERE conductor_id=$1 AND (inicio_at AT TIME ZONE 'America/Bogota')::date = (now() AT TIME ZONE 'America/Bogota')::date ORDER BY (fin_at IS NULL) DESC, inicio_at DESC LIMIT 1`, [req.user.id]))[0] || null;
    const driverState = (await q(`
        SELECT estado,
        COALESCE(ruta_activa AND ruta_fecha=(now() AT TIME ZONE 'America/Bogota')::date,false) AS route_active
        FROM asistencias.estado_conductores
        WHERE conductor_id=$1 LIMIT 1
    `, [req.user.id]))[0];

    const driverStatus = driverState?.estado || 'NO_INICIADO';
    const routeActive = driverState?.route_active || false;
    return { assignments: mine, assistances: mine, available, lunch, driver_status: driverStatus, route_active: routeActive };
});
app.get('/api/locations/drivers/technician', { preHandler: auth }, async (req, reply) => {
    if (req.user.rol !== 'TECNICO')
        return reply.code(403).send({ error: 'NO_AUTORIZADO' });
    // Conductores asignados a asistencias activas del tÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©cnico autenticado,
    // incluyendo estado operativo, actividad actual y ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Âºltima ubicaciÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â³n GPS.
    return { drivers: await q(`SELECT
      c.id,c.nombre_completo nombre,c.telefono,
      v.placa,
      g.latitud,g.longitud,g.precision_metros,g.velocidad_kmh,
      g.rumbo_grados,g.registrado_at,
      a.id asistencia_id,a.estado asistencia_estado,
      COALESCE(ec.estado,'DISPONIBLE') AS estado,
      (SELECT COUNT(*)::int FROM asistencias.asistencias x
        WHERE x.conductor_id=c.id AND x.estado IN ('ASIGNADA','ACCEPTED')) AS asistencias_pendientes,
      (SELECT COUNT(*)::int FROM asistencias.asistencias x
        WHERE x.conductor_id=c.id AND x.estado='EN_CAMINO') AS asistencias_en_camino,
      (SELECT COUNT(*)::int FROM asistencias.asistencias x
        WHERE x.conductor_id=c.id AND x.estado='EN_ASISTENCIA') AS asistencias_en_asistencia,
      (SELECT COUNT(*)::int FROM asistencias.asistencias x
        WHERE x.conductor_id=c.id
          AND x.estado IN ('ASIGNADA','ACCEPTED','EN_CAMINO','EN_ASISTENCIA')) AS total_asistencias_activas,
      COALESCE(ec.ruta_activa AND ec.ruta_fecha=(now() AT TIME ZONE 'America/Bogota')::date,false) AS route_active,
      ec.ruta_fecha AS route_date,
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
      ORDER BY aa.created_at DESC
      LIMIT 1
    ) a ON true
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
        COALESCE((SELECT SUM(CASE
          WHEN x.fin_at IS NULL THEN GREATEST(0,EXTRACT(EPOCH FROM (now()-x.inicio_at))/60)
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
    WHERE c.sede_id=$2
      AND c.activo=true
    ORDER BY c.id,g.registrado_at DESC`, [req.user.id, req.user.sedeId]) };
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
    const visible = (req.user.rol === 'ADMIN' && sameId(a.sede_id, req.user.sedeId)) ||
        (req.user.rol === 'TECNICO' && sameId(a.tecnico_id, req.user.id)) ||
        (req.user.rol === 'CONDUCTOR' && sameId(a.conductor_id, req.user.id)) ||
        (req.user.rol === 'GESTOR' && sameId(a.sede_id, req.user.sedeId));
    if (!visible)
        return reply.code(403).send({ error: 'NO_AUTORIZADO' });
    const prior = await q(`SELECT a.id,a.tecnico_id,t.nombre_completo tecnico_nombre,r.nombre recurso_nombre,a.estado,a.direccion_tecnico
    FROM asistencias.asistencias a JOIN asistencias.usuarios t ON t.id=a.tecnico_id
    LEFT JOIN asistencias.recursos r ON r.id=a.recurso_id
    WHERE a.conductor_id=$1 AND a.id<>$2 AND a.estado IN('ASIGNADA','ACCEPTED','EN_CAMINO','EN_ASISTENCIA')
    ORDER BY a.solicitada_at`, [a.conductor_id, id]);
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
    return { drivers: await q(`SELECT u.id,u.nombre_completo nombre,u.telefono,u.sede_id,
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
      ec.ruta_fecha AS route_date,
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
    LEFT JOIN LATERAL (SELECT a.id AS actividad_id,a.tipo,a.descripcion,a.observacion,a.inicio_at AS actividad_inicio_at FROM asistencias.actividades_conductores a
      WHERE a.conductor_id=u.id AND a.fin_at IS NULL
      ORDER BY a.inicio_at DESC LIMIT 1) ac ON true
    WHERE u.activo=true AND COALESCE(ec.estado,'DISPONIBLE') <> 'FINALIZADO' ${scope}
    ORDER BY u.nombre_completo`, params) };
});
app.post('/api/driver/route/admin', { preHandler: auth }, async (req, reply) => {
    const user = req.user;
    const globalAdmin = await isGlobalPanelAdmin(user);

    if (user.scope !== 'PANEL' || String(user.rol || '').toUpperCase() !== 'ADMIN')
        return reply.code(403).send({ error: 'SOLO_ADMINISTRADORES_DEL_PANEL' });

    if (!globalAdmin && !user.sedeId)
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
            RETURNING ruta_activa AS route_active, ruta_fecha AS route_date
        `, [conductorId]);
    } else {
        result = await q(`
            UPDATE asistencias.estado_conductores
            SET ruta_activa = false,
                ruta_fecha = NULL,
                updated_at = now()
            WHERE conductor_id = $1
            RETURNING ruta_activa AS route_active, ruta_fecha AS route_date
        `, [conductorId]);
    }

    return result[0] || { route_active: false, route_date: null };
});
app.post('/api/locations', { preHandler: auth }, async (req, reply) => {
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
app.get('/api/locations/assistance/:id', { preHandler: auth }, async (req, reply) => {
    const id = req.params.id, a = (await q('SELECT * FROM asistencias.asistencias WHERE id=$1', [id]))[0];
    if (!a)
        return reply.code(404).send({ error: 'ASISTENCIA_NO_ENCONTRADA' });
    const ok = (req.user.rol === 'ADMIN' && (req.user.scope !== 'PANEL' || sameId(a.sede_id, req.user.sedeId))) || (req.user.rol === 'TECNICO' && a.tecnico_id === req.user.id) ||
        (req.user.rol === 'CONDUCTOR' && a.conductor_id === req.user.id) || (req.user.rol === 'GESTOR' && a.sede_id === req.user.sedeId);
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
app.post('/api/activities/admin/start', { preHandler: auth }, async (req, reply) => {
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

app.post('/api/activities/admin/:id/end', { preHandler: auth }, async (req, reply) => {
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
    const password = cedula; // ContraseÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â±a inicial igual a la cÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©dula.
    const telefono = String(body.telefono || '').trim() || null;
    const rolId = Number(body.rol_id);
    const sedeId = Number(globalAdmin ? body.sede_id : user.sedeId);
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
    const globalAdmin = await isGlobalPanelAdmin(user);

    if (user.scope !== 'PANEL' || !['ADMIN', 'ADMINISTRADOR'].includes(String(user.rol || '').trim().toUpperCase())) {
        return reply.code(403).send({ error: 'SOLO_ADMINISTRADORES_DEL_PANEL' });
    }
    if (!globalAdmin && !user.sedeId) {
        return reply.code(403).send({ error: 'SEDE_NO_ASIGNADA' });
    }

    const id = String(req.params.id || '').trim();
    if (!/^\d+$/.test(id) || !Number.isSafeInteger(Number(id)) || Number(id) <= 0) {
        return reply.code(400).send({ error: 'ID_USUARIO_INVALIDO' });
    }

    const parametros = [id, globalAdmin ? null : user.sedeId];
    const client = await pool.connect();
    const qi = (v) => '"' + String(v).replace(/"/g, '""') + '"';

    try {
        await client.query('BEGIN');

        const objetivo = await client.query(`
            SELECT id FROM asistencias.usuarios
            WHERE id = $1 AND ($2::bigint IS NULL OR sede_id = $2)
            FOR UPDATE
        `, parametros);

        if (!objetivo.rows.length) {
            await client.query('ROLLBACK');
            return reply.code(404).send({ error: 'USUARIO_NO_ENCONTRADO_EN_SEDE' });
        }

        const refs = await client.query(`
            SELECT ns.nspname AS schema_name,
                   tbl.relname AS table_name,
                   att.attname AS column_name,
                   att.attnotnull AS not_null,
                   con.confdeltype AS delete_action,
            EXISTS (
                SELECT 1
                FROM pg_constraint pk
                WHERE pk.conrelid = tbl.oid
                  AND pk.contype = 'p'
                  AND att.attnum = ANY(pk.conkey)
            ) AS is_primary_key
            FROM pg_constraint con
            JOIN pg_class tbl ON tbl.oid = con.conrelid
            JOIN pg_namespace ns ON ns.oid = tbl.relnamespace
            JOIN LATERAL unnest(con.conkey) AS fk(attnum) ON TRUE
            JOIN pg_attribute att ON att.attrelid = tbl.oid AND att.attnum = fk.attnum
            WHERE con.contype = 'f'
              AND con.confrelid = 'asistencias.usuarios'::regclass
            ORDER BY ns.nspname, tbl.relname, att.attname
        `);

        const blockers = [];
        const comprobaciones = [];

        for (let i = 0; i < refs.rows.length; i++) {
            const ref = refs.rows[i];
            comprobaciones.push(
                `SELECT ${i}::int AS ref_index
                 WHERE EXISTS (
                   SELECT 1 FROM ${qi(ref.schema_name)}.${qi(ref.table_name)}
                   WHERE ${qi(ref.column_name)} = $1 LIMIT 1
                 )`
            );
        }

        const referenciasEncontradas = comprobaciones.length
            ? await client.query(comprobaciones.join(" UNION ALL "), [id])
            : { rows: [] };

        const indicesEncontrados = new Set(
            referenciasEncontradas.rows.map(r => Number(r.ref_index))
        );

        for (let i = 0; i < refs.rows.length; i++) {
            const ref = refs.rows[i];
            if (!indicesEncontrados.has(i)) continue;

            if (ref.is_primary_key) {
                if (ref.delete_action !== 'c') {
                    blockers.push(
                        `${ref.schema_name}.${ref.table_name}.${ref.column_name}`
                    );
                }
                continue;
            }

            if (ref.not_null) {
                blockers.push(
                    `${ref.schema_name}.${ref.table_name}.${ref.column_name}`
                );
            }
        }

        if (blockers.length) {
            await client.query('ROLLBACK');
            return reply.code(409).send({
                error: 'REFERENCIAS_NO_PERMITEN_BORRADO',
                detalle: 'Hay referencias obligatorias que impiden eliminar este usuario sin perder datos relacionados.',
                columnas: blockers
            });
        }

        const actualizaciones = refs.rows
            .filter(ref => !ref.is_primary_key && !ref.not_null)
            .map(ref =>
                `UPDATE ${qi(ref.schema_name)}.${qi(ref.table_name)}
                 SET ${qi(ref.column_name)} = NULL
                 WHERE ${qi(ref.column_name)} = $1;`
            );

        for (const actualizacion of actualizaciones) {
            await client.query(actualizacion, [id]);
        }
        const eliminado = await client.query(`
            DELETE FROM asistencias.usuarios
            WHERE id = $1 AND ($2::bigint IS NULL OR sede_id = $2)
            RETURNING id, cedula, nombre_completo, sede_id
        `, parametros);

        if (!eliminado.rows.length) {
            await client.query('ROLLBACK');
            return reply.code(404).send({ error: 'USUARIO_NO_ENCONTRADO_EN_SEDE' });
        }

        await client.query('COMMIT');
        return { ok: true, accion: 'ELIMINADO', usuario: eliminado.rows[0] };
    } catch (e) {
        await client.query('ROLLBACK').catch(() => undefined);
        if (e?.code === '23503') {
            return reply.code(409).send({
                error: 'USUARIO_CON_REGISTROS_RELACIONADOS',
                detalle: 'Hay una referencia que impide el borrado. No se borraron las asistencias ni el historial.'
            });
        }
        req.log.error({ err: e, usuarioId: id }, 'Error al eliminar usuario');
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

            // Título principal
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

            // Identificación del período
            sheet.mergeCells(`A2:${lastCol}2`);
            sheet.getCell('A2').value =
                `Período consultado: ${desde} al ${hasta} | Generado: ${new Date().toLocaleString('es-CO')}`;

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

            // Presentación de filas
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

            // Configuración de impresión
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
            { indicador: 'Kilómetros GPS estimados', valor: data.summary.kilometros_gps },
            { indicador: 'Conductores con GPS', valor: data.summary.conductores_con_gps }
        ]);

        addSheet('Conductores', [
            { header: 'Conductor', key: 'conductor_nombre' },
            { header: 'Asistencias', key: 'asistencias' },
            { header: 'Completadas', key: 'completadas' },
            { header: 'Canceladas', key: 'canceladas' },
            { header: 'Pendientes', key: 'pendientes' },
            { header: 'Cumplimiento (%)', key: 'cumplimiento_pct' },
            { header: 'Asignación promedio (min)', key: 'asignacion_promedio_min' },
            { header: 'Respuesta promedio (min)', key: 'respuesta_promedio_min' },
            { header: 'Atención promedio (min)', key: 'atencion_promedio_min' }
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
            { header: 'Asignación (min)', key: 'tiempo_asignacion_min' },
            { header: 'Respuesta (min)', key: 'tiempo_respuesta_min' },
            { header: 'Desplazamiento (min)', key: 'tiempo_desplazamiento_min' },
            { header: 'Atención (min)', key: 'tiempo_atencion_min' },
            { header: 'Duración total (min)', key: 'duracion_total_min' }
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
            { header: 'Kilómetros estimados', key: 'kilometros_estimados' },
            { header: 'Minutos en movimiento', key: 'minutos_movimiento' },
            { header: 'Registros GPS', key: 'registros_gps' },
            { header: 'Última posición', key: 'ultima_posicion' }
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
            `Período consultado: ${desde} al ${hasta} | Seleccione un conductor para consultar sus indicadores`;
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
                errorTitle: 'Conductor no válido',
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
            { label: 'Asignación promedio (min)', column: 'G', key: 'asignacion_promedio_min', format: '0.0' },
            { label: 'Respuesta promedio (min)', column: 'H', key: 'respuesta_promedio_min', format: '0.0' },
            { label: 'Atención promedio (min)', column: 'I', key: 'atencion_promedio_min', format: '0.0' }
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
        throw e;
    }
});
// FIN GET_REPORTS_IMPLEMENTATION_V1

app.setErrorHandler((e, _r, reply) => {
    app.log.error(e);

    const error = e as Error & { statusCode?: number; code?: string };

    if (error.statusCode === 429) {
        return reply.code(429).send({
            error: 'DEMASIADAS_SOLICITUDES',
            message: 'Has superado el límite de intentos. Inténtalo nuevamente más tarde.'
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
app.listen({ port: Number(process.env.PORT || 3000), host: '0.0.0.0' });







