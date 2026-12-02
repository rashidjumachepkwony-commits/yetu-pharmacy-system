import assert from 'node:assert/strict';
import {test} from 'node:test';
import worker from '../mpesa-worker/index.js';

const APP_ORIGIN = 'https://yetupharmacare.startechafrica.co.ke';
const WORKER_ORIGIN = 'https://yetu-pharmacy-system.rashidjumachepkwony.workers.dev';
const ADMIN_PASSWORD = 'admin-password-for-tests-123';
const STAFF_PASSWORD = 'staff-password-for-tests-123';
const CREDENTIALS_KEY = 'mpesa:daraja-credentials:v1';

function createPayments() {
    const data = new Map();
    return {
        async get(key, options) {
            const value = data.get(key);
            if (value === undefined) return null;
            return options && options.type === 'json' ? JSON.parse(value) : value;
        },
        async put(key, value) {
            data.set(key, value);
        },
        async delete(key) {
            data.delete(key);
        }
    };
}

function createEnv() {
    return {
        MPESA_ADMIN_PASSWORD: ADMIN_PASSWORD,
        MPESA_STAFF_PASSWORD: STAFF_PASSWORD,
        MPESA_CREDENTIALS_ENCRYPTION_KEY: Buffer.from(
            Uint8Array.from({length: 32}, (_, index) => index + 1)
        ).toString('base64url'),
        MPESA_CALLBACK_SECRET: 'test-callback-secret-with-at-least-32-characters',
        PAYMENTS: createPayments()
    };
}

async function storeEncryptedCredentials(env, credentials) {
    const rawKey = Buffer.from(env.MPESA_CREDENTIALS_ENCRYPTION_KEY, 'base64url');
    const key = await crypto.subtle.importKey('raw', rawKey, {name: 'AES-GCM'}, false, ['encrypt']);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ciphertext = await crypto.subtle.encrypt({
        name: 'AES-GCM',
        iv,
        additionalData: new TextEncoder().encode(CREDENTIALS_KEY)
    }, key, new TextEncoder().encode(JSON.stringify(credentials)));
    await env.PAYMENTS.put(CREDENTIALS_KEY, JSON.stringify({
        version: 1,
        iv: Buffer.from(iv).toString('base64url'),
        ciphertext: Buffer.from(ciphertext).toString('base64url')
    }));
}

function makeRequest(path, method, body, env, cookie, options) {
    const settings = options || {};
    return new Request((settings.host || APP_ORIGIN) + path, {
        method,
        headers: {
            ...(body === undefined ? {} : {'Content-Type': 'application/json'}),
            ...(cookie ? {Cookie: cookie} : {}),
            ...(settings.origin === undefined ? {Origin: APP_ORIGIN} : settings.origin ? {Origin: settings.origin} : {}),
            ...(settings.ip ? {'CF-Connecting-IP': settings.ip} : {})
        },
        ...(body === undefined ? {} : {body: JSON.stringify(body)})
    });
}

async function signIn(env, password, ip) {
    const response = await worker.fetch(
        makeRequest('/api/mpesa/auth/login', 'POST', {password}, env, undefined, {ip: ip || '203.0.113.10'}),
        env
    );
    const cookieHeader = response.headers.get('Set-Cookie') || '';
    return {
        response,
        cookie: cookieHeader.split(';', 1)[0]
    };
}

function mockDaraja() {
    const originalFetch = globalThis.fetch;
    const requests = [];
    const stkPayloads = [];
    globalThis.fetch = async (input, init) => {
        const url = new URL(input);
        requests.push(url);
        if (url.pathname === '/oauth/v1/generate') {
            return Response.json({access_token: 'mock-access-token'});
        }
        if (url.pathname === '/mpesa/stkpush/v1/processrequest') {
            stkPayloads.push(JSON.parse(init.body));
            return Response.json({
                ResponseCode: '0',
                MerchantRequestID: 'merchant-test-id',
                CheckoutRequestID: 'checkout-test-id'
            });
        }
        throw new Error('Unexpected mocked route: ' + url.pathname);
    };
    return {
        requests,
        stkPayloads,
        restore() {
            globalThis.fetch = originalFetch;
        }
    };
}

const darajaCredentials = {
    environment: 'production',
    consumerKey: 'mock-production-consumer-key',
    consumerSecret: 'mock-production-consumer-secret',
    businessShortCode: '5433892',
    storeNumber: '4776548',
    passkey: 'mock-production-passkey'
};

test('rejects protected payment requests without a server session', async () => {
    const env = createEnv();
    const originalFetch = globalThis.fetch;
    let fetchCalls = 0;
    globalThis.fetch = async () => {
        fetchCalls++;
        throw new Error('Unauthenticated requests must not reach external services');
    };
    try {
        const response = await worker.fetch(
            makeRequest('/api/mpesa/stkpush', 'POST', {phoneNumber: '0712345678', amount: 10}, env),
            env
        );
        assert.equal(response.status, 401);
        assert.equal(fetchCalls, 0);
    } finally {
        globalThis.fetch = originalFetch;
    }
});

test('issues an HTTP-only secure session cookie for a valid administrator password', async () => {
    const env = createEnv();
    const {response, cookie} = await signIn(env, ADMIN_PASSWORD);
    const body = await response.json();
    assert.equal(response.status, 200);
    assert.deepEqual(body, {success: true, role: 'admin'});
    assert.match(response.headers.get('Set-Cookie'), /HttpOnly/);
    assert.match(response.headers.get('Set-Cookie'), /Secure/);
    assert.match(response.headers.get('Set-Cookie'), /SameSite=Strict/);
    assert.ok(cookie.startsWith('yetu_mpesa_session='));
    assert.equal(JSON.stringify(body).includes(cookie.split('=')[1]), false);

    const sessionResponse = await worker.fetch(
        makeRequest('/api/mpesa/auth/session', 'GET', undefined, env, cookie),
        env
    );
    assert.deepEqual(await sessionResponse.json(), {success: true, authenticated: true, role: 'admin'});
});

test('rejects incorrect passwords and rate limits repeated login failures', async () => {
    const env = createEnv();
    for (let attempt = 0; attempt < 8; attempt++) {
        const {response} = await signIn(env, 'incorrect-password-for-test', '203.0.113.11');
        assert.equal(response.status, 401);
    }
    const blocked = await signIn(env, 'incorrect-password-for-test', '203.0.113.11');
    assert.equal(blocked.response.status, 429);
});

test('staff sessions cannot save credentials', async () => {
    const env = createEnv();
    const {response: loginResponse, cookie} = await signIn(env, STAFF_PASSWORD);
    assert.equal(loginResponse.status, 200);
    assert.deepEqual(await loginResponse.json(), {success: true, role: 'staff'});

    const mock = mockDaraja();
    try {
        const response = await worker.fetch(
            makeRequest('/api/mpesa/credentials', 'PUT', darajaCredentials, env, cookie),
            env
        );
        assert.equal(response.status, 403);
        assert.equal(mock.requests.length, 0);
        assert.equal(await env.PAYMENTS.get(CREDENTIALS_KEY), null);
    } finally {
        mock.restore();
    }
});

test('requires both Business Shortcode and Buy Goods Till when saving credentials', async () => {
    const env = createEnv();
    const {cookie} = await signIn(env, ADMIN_PASSWORD);
    const mock = mockDaraja();
    try {
        const response = await worker.fetch(
            makeRequest('/api/mpesa/credentials', 'PUT', {
                ...darajaCredentials,
                storeNumber: ''
            }, env, cookie),
            env
        );
        assert.equal(response.status, 400);
        assert.equal(mock.requests.length, 0);
        assert.equal(await env.PAYMENTS.get(CREDENTIALS_KEY), null);
    } finally {
        mock.restore();
    }
});

test('verifies and encrypts credentials without returning secrets', async () => {
    const env = createEnv();
    const {cookie: adminCookie} = await signIn(env, ADMIN_PASSWORD);
    const {cookie: staffCookie} = await signIn(env, STAFF_PASSWORD, '203.0.113.12');
    const mock = mockDaraja();
    try {
        const saveResponse = await worker.fetch(
            makeRequest('/api/mpesa/credentials', 'PUT', darajaCredentials, env, adminCookie),
            env
        );
        const saved = await saveResponse.json();
        assert.equal(saveResponse.status, 200);
        assert.deepEqual(saved, {success: true, configured: true, environment: 'production'});

        const stored = await env.PAYMENTS.get(CREDENTIALS_KEY);
        assert.equal(typeof stored, 'string');
        assert.equal(stored.includes(darajaCredentials.consumerKey), false);
        assert.equal(stored.includes(darajaCredentials.consumerSecret), false);
        assert.equal(stored.includes(darajaCredentials.passkey), false);

        const statusResponse = await worker.fetch(
            makeRequest('/api/mpesa/credentials', 'GET', undefined, env, staffCookie),
            env
        );
        const status = await statusResponse.json();
        assert.deepEqual(status, {success: true, configured: true, environment: 'production'});
        assert.equal(JSON.stringify(status).includes(darajaCredentials.consumerSecret), false);
        assert.ok(mock.requests.some(url => url.origin === 'https://api.safaricom.co.ke' && url.pathname === '/oauth/v1/generate'));
    } finally {
        mock.restore();
    }
});

test('uses production Daraja for authorized STK requests and confirms callbacks', async () => {
    const env = createEnv();
    const {cookie: adminCookie} = await signIn(env, ADMIN_PASSWORD);
    const {cookie: staffCookie} = await signIn(env, STAFF_PASSWORD, '203.0.113.13');
    const mock = mockDaraja();
    try {
        await worker.fetch(
            makeRequest('/api/mpesa/credentials', 'PUT', darajaCredentials, env, adminCookie),
            env
        );
        const start = await worker.fetch(
            makeRequest('/api/mpesa/stkpush', 'POST', {phoneNumber: '0712345678', amount: 85}, env, staffCookie),
            env
        );
        const started = await start.json();
        assert.equal(start.status, 200);
        assert.deepEqual(started, {success: true, paymentId: 'checkout-test-id', status: 'pending'});
        assert.ok(mock.requests.some(url => url.origin === 'https://api.safaricom.co.ke' && url.pathname === '/mpesa/stkpush/v1/processrequest'));
        assert.equal(mock.stkPayloads[0].TransactionType, 'CustomerBuyGoodsOnline');
        assert.equal(mock.stkPayloads[0].BusinessShortCode, darajaCredentials.businessShortCode);
        assert.equal(mock.stkPayloads[0].PartyB, darajaCredentials.storeNumber);
        assert.equal(
            mock.stkPayloads[0].Password,
            Buffer.from(darajaCredentials.businessShortCode + darajaCredentials.passkey + mock.stkPayloads[0].Timestamp).toString('base64')
        );
        assert.equal(mock.requests.some(url => url.origin === 'https://sandbox.safaricom.co.ke'), false);

        const callback = await worker.fetch(
            makeRequest(
                '/api/mpesa/callback?token=' + encodeURIComponent(env.MPESA_CALLBACK_SECRET),
                'POST',
                {
                    Body: {
                        stkCallback: {
                            CheckoutRequestID: 'checkout-test-id',
                            ResultCode: 0,
                            ResultDesc: 'The service request is processed successfully.',
                            CallbackMetadata: {
                                Item: [
                                    {Name: 'Amount', Value: 85},
                                    {Name: 'MpesaReceiptNumber', Value: 'TEST123'},
                                    {Name: 'PhoneNumber', Value: 254712345678}
                                ]
                            }
                        }
                    }
                },
                env,
                undefined,
                {host: WORKER_ORIGIN, origin: null}
            ),
            env
        );
        assert.equal(callback.status, 200);

        const status = await worker.fetch(
            makeRequest('/api/mpesa/status/checkout-test-id', 'GET', undefined, env, staffCookie),
            env
        );
        assert.deepEqual(await status.json(), {
            success: true,
            status: 'successful',
            amount: 85,
            receiptNumber: 'TEST123',
            resultCode: 0,
            resultDescription: 'The service request is processed successfully.'
        });
    } finally {
        mock.restore();
    }
});

test('maps legacy agent/store credentials to the supplied Business Shortcode and PartyB', async () => {
    const env = createEnv();
    const {cookie} = await signIn(env, STAFF_PASSWORD);
    const legacyCredentials = Object.fromEntries(
        Object.entries(darajaCredentials).filter(([name]) => name !== 'businessShortCode')
    );
    await storeEncryptedCredentials(env, {
        ...legacyCredentials,
        agentNumber: '4776548',
        storeNumber: '5433892'
    });
    const mock = mockDaraja();
    try {
        const response = await worker.fetch(
            makeRequest('/api/mpesa/stkpush', 'POST', {phoneNumber: '0712345678', amount: 85}, env, cookie),
            env
        );
        assert.equal(response.status, 200);
        assert.equal(mock.stkPayloads[0].BusinessShortCode, darajaCredentials.businessShortCode);
        assert.equal(mock.stkPayloads[0].PartyB, darajaCredentials.storeNumber);
        assert.equal(
            mock.stkPayloads[0].Password,
            Buffer.from(darajaCredentials.businessShortCode + darajaCredentials.passkey + mock.stkPayloads[0].Timestamp).toString('base64')
        );
    } finally {
        mock.restore();
    }
});

test('returns the Safaricom callback failure code and description to authorized status checks', async () => {
    const env = createEnv();
    const {cookie: adminCookie} = await signIn(env, ADMIN_PASSWORD);
    const {cookie: staffCookie} = await signIn(env, STAFF_PASSWORD, '203.0.113.14');
    const mock = mockDaraja();
    try {
        await worker.fetch(
            makeRequest('/api/mpesa/credentials', 'PUT', darajaCredentials, env, adminCookie),
            env
        );
        const start = await worker.fetch(
            makeRequest('/api/mpesa/stkpush', 'POST', {phoneNumber: '0712345678', amount: 10}, env, staffCookie),
            env
        );
        assert.equal(start.status, 200);

        const callback = await worker.fetch(
            makeRequest(
                '/api/mpesa/callback?token=' + encodeURIComponent(env.MPESA_CALLBACK_SECRET),
                'POST',
                {
                    Body: {
                        stkCallback: {
                            CheckoutRequestID: 'checkout-test-id',
                            ResultCode: 1,
                            ResultDesc: 'The transaction was declined'
                        }
                    }
                },
                env,
                undefined,
                {host: WORKER_ORIGIN, origin: null}
            ),
            env
        );
        assert.equal(callback.status, 200);

        const status = await worker.fetch(
            makeRequest('/api/mpesa/status/checkout-test-id', 'GET', undefined, env, staffCookie),
            env
        );
        assert.deepEqual(await status.json(), {
            success: true,
            status: 'failed',
            amount: 10,
            receiptNumber: '',
            resultCode: 1,
            resultDescription: 'The transaction was declined'
        });
    } finally {
        mock.restore();
    }
});

test('logout invalidates the server session and clears the browser cookie', async () => {
    const env = createEnv();
    const {cookie} = await signIn(env, ADMIN_PASSWORD);
    const logout = await worker.fetch(
        makeRequest('/api/mpesa/auth/logout', 'POST', {}, env, cookie),
        env
    );
    assert.equal(logout.status, 200);
    assert.match(logout.headers.get('Set-Cookie'), /Max-Age=0/);

    const protectedResponse = await worker.fetch(
        makeRequest('/api/mpesa/credentials', 'GET', undefined, env, cookie),
        env
    );
    assert.equal(protectedResponse.status, 401);
});

test('rejects protected M-Pesa routes on the workers.dev host', async () => {
    const env = createEnv();
    const response = await worker.fetch(
        makeRequest('/api/mpesa/auth/session', 'GET', undefined, env, undefined, {
            host: WORKER_ORIGIN,
            origin: null
        }),
        env
    );
    assert.equal(response.status, 403);
});

test('rejects callbacks with an invalid private callback token', async () => {
    const env = createEnv();
    const response = await worker.fetch(
        makeRequest('/api/mpesa/callback?token=wrong-token', 'POST', {
            Body: {stkCallback: {CheckoutRequestID: 'unknown', ResultCode: 0}}
        }, env, undefined, {host: WORKER_ORIGIN, origin: null}),
        env
    );
    assert.equal(response.status, 403);
});

test('fails closed until the administrator password is configured', async () => {
    const env = createEnv();
    env.MPESA_ADMIN_PASSWORD = '';
    const response = await worker.fetch(
        makeRequest('/api/mpesa/auth/login', 'POST', {password: ADMIN_PASSWORD}, env),
        env
    );
    assert.equal(response.status, 503);
    assert.deepEqual(await response.json(), {
        success: false,
        error: 'Server sign-in is not configured'
    });
});
