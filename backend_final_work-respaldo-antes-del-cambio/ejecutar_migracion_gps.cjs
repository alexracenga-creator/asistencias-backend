const fs = require("fs");
const path = require("path");
const { Pool } = require("pg");
require("dotenv").config();

(async () => {
  if (!process.env.DATABASE_URL) {
    throw new Error("No se encontró DATABASE_URL en el entorno o archivo .env");
  }

  const sqlPath = path.join(
    process.cwd(),
    "migrations",
    "20261126_escalera_no_localizada.sql"
  );

  const sql = fs.readFileSync(sqlPath, "utf8").replace(/^\uFEFF/, "");
  const pool = new Pool({
    connectionString: process.env.DATABASE_URL,
    ssl: process.env.DATABASE_URL.includes("localhost")
      ? false
      : { rejectUnauthorized: false }
  });

  const client = await pool.connect();

  try {
    await client.query("BEGIN");
    await client.query(sql);
    await client.query("COMMIT");

    const result = await client.query(`
      SELECT column_name, data_type
      FROM information_schema.columns
      WHERE table_schema = 'asistencias'
        AND table_name = 'marcadores_escalera_no_localizada'
      ORDER BY ordinal_position
    `);

    const indexes = await client.query(`
      SELECT indexname
      FROM pg_indexes
      WHERE schemaname = 'asistencias'
        AND tablename = 'marcadores_escalera_no_localizada'
      ORDER BY indexname
    `);

    console.log("\nMIGRACIÓN EJECUTADA.");
    console.log("\nCOLUMNAS:");
    console.table(result.rows);
    console.log("\nÍNDICES:");
    console.table(indexes.rows);
  } catch (error) {
    await client.query("ROLLBACK");
    console.error("ERROR. Se revirtió la transacción:", error.message);
    process.exitCode = 1;
  } finally {
    client.release();
    await pool.end();
  }
})().catch(error => {
  console.error(error.message);
  process.exitCode = 1;
});

