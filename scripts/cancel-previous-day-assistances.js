const backendUrl = (process.env.BACKEND_URL || '').replace(/\\/+$/, '');
const token = process.env.DAILY_JOB_TOKEN || '';

if (!backendUrl || !token) {
  console.error('Faltan BACKEND_URL o DAILY_JOB_TOKEN.');
  process.exit(1);
}

const endpoint = backendUrl + '/internal/jobs/cancel-previous-day-assistances';
const maxAttempts = 6;
const retryDelayMs = 10000;

for (let attempt = 1; attempt <= maxAttempts; attempt++) {
  try {
    const response = await fetch(endpoint, {
      method: 'POST',
      headers: {
        accept: 'application/json',
        'x-daily-job-token': token
      },
      signal: AbortSignal.timeout(120000)
    });
    const body = await response.text();
    console.log('Intento ' + attempt + '/' + maxAttempts + ' - HTTP ' + response.status + ': ' + body);

    if (response.ok) {
      process.exitCode = 0;
      break;
    }

    // Al despertar desde sleep, PostgreSQL puede tardar unos segundos en aceptar conexiones.
    // Reintentar solo errores transitorios del servidor; no repetir errores de autenticación/cliente.
    if (![500, 502, 503, 504].includes(response.status) || attempt === maxAttempts) {
      process.exitCode = 1;
      break;
    }
  } catch (error) {
    console.error('Intento ' + attempt + '/' + maxAttempts + ' - No se pudo ejecutar la tarea diaria:', error?.message || error);
    if (attempt === maxAttempts) {
      process.exitCode = 1;
      break;
    }
  }

  await new Promise(resolve => setTimeout(resolve, retryDelayMs));
}
