import http from 'k6/http';
import { check, sleep } from 'k6';
import { Rate } from 'k6/metrics';

const BASE = 'http://127.0.0.1:3000';
const TOKEN = __ENV.K6_API_TOKEN;
const apiErrors = new Rate('api_errors');

export const options = {
    discardResponseBodies: true,

    scenarios: {
        controlled_100: {
            executor: 'ramping-vus',
            startVUs: 0,
            stages: [
                { duration: '10s', target: 10 },
                { duration: '10s', target: 25 },
                { duration: '10s', target: 50 },
                { duration: '15s', target: 100 },
                { duration: '15s', target: 100 },
                { duration: '10s', target: 0 }
            ],
            gracefulRampDown: '10s'
        }
    },

    thresholds: {
        api_errors: [{
            threshold: 'rate<0.02',
            abortOnFail: true,
            delayAbortEval: '10s'
        }],
        http_req_failed: [{
            threshold: 'rate<0.02',
            abortOnFail: true,
            delayAbortEval: '10s'
        }],
        http_req_duration: [{
            threshold: 'p(95)<2500',
            abortOnFail: true,
            delayAbortEval: '15s'
        }]
    }
};

function consultar(ruta) {
    const respuesta = http.get(`${BASE}${ruta}`, {
        headers: {
            Authorization: `Bearer ${TOKEN}`,
            Accept: 'application/json'
        },
        tags: {
            endpoint: ruta,
            name: ruta
        },
        timeout: '15s'
    });

    const correcto = respuesta.status === 200;
    apiErrors.add(!correcto);

    check(respuesta, {
        [`${ruta} responde HTTP 200`]: r => r.status === 200
    });
}

export default function () {
    consultar('/api/sedes');
    consultar('/api/assistance-locations');
    consultar('/api/assistances/mine');

    sleep(5);
}
