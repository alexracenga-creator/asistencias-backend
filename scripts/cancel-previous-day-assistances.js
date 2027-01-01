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

    // El backend ya está ejecutando esta tarea: no es un fallo del cron.
    let payload = null;
    try {
      payload = JSON.parse(body);
    } catch {
      // Una respuesta no JSON no se considera una ejecución omitida.
    }
    if (response.status === 409 && payload?.skipped === true && payload?.reason === 'JOB_ALREADY_RUNNING') {
      console.log('La tarea ya está en ejecución en el backend; se considera omitida correctamente.');
      process.exitCode = 0;
      break;
    }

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
