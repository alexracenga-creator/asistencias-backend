const { Pool } = require('pg');
require('dotenv').config();

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false }
});

(async () => {
  try {
    const result = await pool.query(`
      SELECT
        id,
        tecnico_id,
        asistencia_id,
        sede_id,
        latitud,
        longitud,
        direccion_tecnico,
        activo,
        created_at
      FROM asistencias.marcadores_escalera_no_localizada
      ORDER BY created_at DESC
      LIMIT 10
    `);

    console.table(result.rows);
  } catch (error) {
    console.error('ERROR:', error.message);
  } finally {
    await pool.end();
  }
})();
