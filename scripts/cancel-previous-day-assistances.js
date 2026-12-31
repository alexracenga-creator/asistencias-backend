const backendUrl = (process.env.BACKEND_URL || '').replace(/\/+$/, '');
const token = process.env.DAILY_JOB_TOKEN || '';

if (!backendUrl || !token) {
  console.error('Faltan BACKEND_URL o DAILY_JOB_TOKEN.');
  process.exit(1);
}

try {
  const response = await fetch(
    backendUrl + '/internal/jobs/cancel-previous-day-assistances',
    {
      method: 'POST',
      headers: {
        accept: 'application/json',
        'x-daily-job-token': token
      },
      signal: AbortSignal.timeout(120000)
    }
  );
  const body = await response.text();
  console.log('HTTP ' + response.status + ': ' + body);
  if (!response.ok) process.exitCode = 1;
} catch (error) {
  console.error('No se pudo ejecutar la tarea diaria:', error?.message || error);
  process.exitCode = 1;
}
