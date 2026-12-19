import 'dotenv/config';
import pg from 'pg';

const pool = new pg.Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL?.includes('sslmode=require')
    ? { rejectUnauthorized: false }
    : undefined
});

try {
  const result = await pool.query(`
    SELECT table_schema, table_name, column_name, data_type, udt_name
    FROM information_schema.columns
    WHERE table_schema = 'asistencias'
      AND table_name IN ('usuarios', 'sedes', 'asistencias', 'recursos')
    ORDER BY table_name, ordinal_position
  `);

  console.log(JSON.stringify(result.rows, null, 2));
} catch (error) {
  console.error('ERROR:', error.message);
  process.exitCode = 1;
} finally {
  await pool.end();
}
