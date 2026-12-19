import http from 'k6/http';
import { check, sleep } from 'k6';
import { Trend, Rate } from 'k6/metrics';

const BASE = 'http://127.0.0.1:3000';
const TOKEN = __ENV.K6_API_TOKEN;

const sedes = new Trend('duracion_sedes', true);
const ubicaciones = new Trend('duracion_ubicaciones', true);
const asistencias = new Trend('duracion_asistencias', true);
const errores = new Rate('errores_api');

export const options = {
    discardResponseBodies: true,
    scenarios: {
        diagnostico: {
            executor: 'shared-iterations',
            vus: 1,
            iterations: 20
        }
    }
};

function consultar(ruta, metrica) {
    const r = http.get(`${BASE}${ruta}`, {
        headers: {
            Authorization: `Bearer ${TOKEN}`,
            Accept: 'application/json'
        },
        timeout: '15s'
    });

    metrica.add(r.timings.duration);
    errores.add(r.status !== 200);

    check(r, {
        [`${ruta} responde HTTP 200`]: x => x.status === 200
    });
}

export default function () {
    consultar('/api/sedes', sedes);
    consultar('/api/assistance-locations', ubicaciones);
    consultar('/api/assistances/mine', asistencias);
    sleep(1);
}
