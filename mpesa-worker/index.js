const WORKER_ORIGIN = 'https://yetu-pharmacy-system.rashidjumachepkwony.workers.dev';
const PAYMENT_TTL_SECONDS = 86400;
const MAX_AMOUNT_KES = 150000;
const CREDENTIALS_KEY = 'mpesa:daraja-credentials:v1';
const SESSION_PREFIX = 'mpesa:session:';
const LOGIN_ATTEMPTS_PREFIX = 'mpesa:login-attempts:';
const SESSION_TTL_SECONDS = 43200;
const LOGIN_ATTEMPTS_TTL_SECONDS = 300;
const MAX_LOGIN_ATTEMPTS = 8;
const SESSION_COOKIE_NAME = 'yetu_mpesa_session';
const PAYMENT_APP_ORIGIN = 'https://yetupharmacare.startechafrica.co.ke';
const ALLOWED_ORIGINS = new Set([PAYMENT_APP_ORIGIN]);

function jsonResponse(data, status, origin, additionalHeaders) {
    const headers = {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store'
    };
    if (origin && ALLOWED_ORIGINS.has(origin)) {
        headers['Access-Control-Allow-Origin'] = origin;
        headers['Access-Control-Allow-Methods'] = 'GET, POST, PUT, DELETE, OPTIONS';
        headers['Access-Control-Allow-Headers'] = 'Content-Type';
        headers.Vary = 'Origin';
    }
    if (additionalHeaders) Object.assign(headers, additionalHeaders);
    return new Response(JSON.stringify(data), {status, headers});
}

function safeDiagnostic(value) {
    if (typeof value !== 'string' && typeof value !== 'number') return '';
    return String(value).replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 240);
}

function base64UrlEncode(bytes) {
    let binary = '';
    for (const byte of bytes) binary += String.fromCharCode(byte);
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function base64UrlDecode(value) {
    const normalized = value.replace(/-/g, '+').replace(/_/g, '/');
    const padded = normalized.padEnd(Math.ceil(normalized.length / 4) * 4, '=');
    return Uint8Array.from(atob(padded), character => character.charCodeAt(0));
}

async function hashValue(value) {
    const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value));
    return base64UrlEncode(new Uint8Array(digest));
}

function getCookie(request, name) {
    const cookies = request.headers.get('Cookie') || '';
    for (const cookie of cookies.split(';')) {
        const separator = cookie.indexOf('=');
        if (separator < 0) continue;
        if (cookie.slice(0, separator).trim() === name) {
            return cookie.slice(separator + 1).trim();
        }
    }
    return '';
}

function sessionCookie(value, maxAge) {
    return SESSION_COOKIE_NAME + '=' + value +
        '; Path=/api/mpesa; Max-Age=' + maxAge +
        '; Secure; HttpOnly; SameSite=Strict';
}

async function getSession(request, env) {
    if (!env.PAYMENTS) return null;
    const token = getCookie(request, SESSION_COOKIE_NAME);
    if (!/^[A-Za-z0-9_-]{40,50}$/.test(token)) return null;
    const tokenHash = await hashValue(token);
    const session = await env.PAYMENTS.get(SESSION_PREFIX + tokenHash, {type: 'json'});
    if (!session || !['admin', 'staff'].includes(session.role)) return null;
    return {role: session.role, tokenHash};
}

async function requireSession(request, env, requiredRole) {
    const session = await getSession(request, env);
    if (!session) return {ok: false, status: 401, error: 'Sign in to M-Pesa in Settings to continue'};
    if (requiredRole === 'admin' && session.role !== 'admin') {
        return {ok: false, status: 403, error: 'Administrator sign-in is required for this action'};
    }
    return {ok: true, role: session.role, tokenHash: session.tokenHash};
}

function accessReturnLocation(url) {
    const defaultLocation = PAYMENT_APP_ORIGIN + '/';
    try {
        const target = new URL(url.searchParams.get('return') || '/', PAYMENT_APP_ORIGIN);
        return target.origin === PAYMENT_APP_ORIGIN ? target.href : defaultLocation;
    } catch {
        return defaultLocation;
    }
}

async function encryptionKey(env) {
    const encodedKey = String(env.MPESA_CREDENTIALS_ENCRYPTION_KEY || '');
    if (!encodedKey) throw new Error('Encrypted credential storage is not configured');
    const rawKey = base64UrlDecode(encodedKey);
    if (rawKey.byteLength !== 32) throw new Error('Credential encryption key must be 32 bytes');
    return crypto.subtle.importKey('raw', rawKey, {name: 'AES-GCM'}, false, ['encrypt', 'decrypt']);
}

async function encryptCredentials(env, credentials) {
    const key = await encryptionKey(env);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const plaintext = new TextEncoder().encode(JSON.stringify(credentials));
    const ciphertext = await crypto.subtle.encrypt({
        name: 'AES-GCM',
        iv,
        additionalData: new TextEncoder().encode(CREDENTIALS_KEY)
    }, key, plaintext);
    return {
        version: 1,
        iv: base64UrlEncode(iv),
        ciphertext: base64UrlEncode(new Uint8Array(ciphertext))
    };
}

async function decryptCredentials(env, encrypted) {
    if (!encrypted || encrypted.version !== 1 || typeof encrypted.iv !== 'string' || typeof encrypted.ciphertext !== 'string') {
        throw new Error('Stored Daraja credentials have an unsupported format');
    }
    const key = await encryptionKey(env);
    const plaintext = await crypto.subtle.decrypt({
        name: 'AES-GCM',
        iv: base64UrlDecode(encrypted.iv),
        additionalData: new TextEncoder().encode(CREDENTIALS_KEY)
    }, key, base64UrlDecode(encrypted.ciphertext));
    return JSON.parse(new TextDecoder().decode(plaintext));
}

async function getStoredCredentials(env) {
    if (!env.PAYMENTS) throw new Error('Payment storage is unavailable');
    const encrypted = await env.PAYMENTS.get(CREDENTIALS_KEY, {type: 'json'});
    if (!encrypted) return null;
    const credentials = await decryptCredentials(env, encrypted);
    if (!credentials.businessShortCode && /^\d{3,10}$/.test(credentials.storeNumber || '')) {
        const legacyAgentNumber = credentials.agentNumber;
        credentials.businessShortCode = credentials.storeNumber;
        if (/^\d{3,10}$/.test(legacyAgentNumber || '')) {
            credentials.storeNumber = legacyAgentNumber;
        }
    }
    return credentials;
}

function normalizePhone(value) {
    const phone = String(value || '').replace(/[^\d+]/g, '');
    if (/^0[17]\d{8}$/.test(phone)) return '254' + phone.slice(1);
    if (/^\+?254[17]\d{8}$/.test(phone)) return phone.replace(/^\+/, '');
    return null;
}

function timestampInNairobi() {
    const parts = new Intl.DateTimeFormat('en-GB', {
        timeZone: 'Africa/Nairobi',
        year: 'numeric',
        month: '2-digit',
        day: '2-digit',
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
        hourCycle: 'h23'
    }).formatToParts(new Date());
    const values = Object.fromEntries(parts.map(part => [part.type, part.value]));
    return values.year + values.month + values.day + values.hour + values.minute + values.second;
}

function paymentOrigin(environment) {
    return environment === 'production' ? 'https://api.safaricom.co.ke' : 'https://sandbox.safaricom.co.ke';
}

async function getAccessToken(credentials) {
    const authorization = btoa(credentials.consumerKey + ':' + credentials.consumerSecret);
    const response = await fetch(paymentOrigin(credentials.environment) + '/oauth/v1/generate?grant_type=client_credentials', {
        headers: {Authorization: 'Basic ' + authorization}
    });
    const result = await response.json().catch(() => null);
    if (!response.ok || !result || !result.access_token) {
        console.error('Daraja OAuth failed with HTTP status', response.status);
        throw new Error('Daraja did not authenticate these credentials');
    }
    return result.access_token;
}

async function readJson(request, maxBytes) {
    let text;
    try {
        text = await request.text();
    } catch {
        return {error: 'Request body could not be read'};
    }
    if (new TextEncoder().encode(text).byteLength > maxBytes) return {error: 'Request is too large'};
    try {
        return {value: JSON.parse(text)};
    } catch {
        return {error: 'Request body must be valid JSON'};
    }
}

function normalizeCredentialInput(value) {
    if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
    const credentials = {
        environment: value.environment,
        consumerKey: typeof value.consumerKey === 'string' ? value.consumerKey.trim() : '',
        consumerSecret: typeof value.consumerSecret === 'string' ? value.consumerSecret.trim() : '',
        businessShortCode: typeof value.businessShortCode === 'string' ? value.businessShortCode.trim() : '',
        storeNumber: typeof value.storeNumber === 'string' ? value.storeNumber.trim() : '',
        passkey: typeof value.passkey === 'string' ? value.passkey.trim() : ''
    };
    if (!['production', 'sandbox'].includes(credentials.environment) ||
        credentials.consumerKey.length < 8 || credentials.consumerKey.length > 512 ||
        credentials.consumerSecret.length < 8 || credentials.consumerSecret.length > 512 ||
        !/^\d{3,10}$/.test(credentials.businessShortCode) ||
        !/^\d{3,10}$/.test(credentials.storeNumber) ||
        credentials.passkey.length < 8 || credentials.passkey.length > 512) {
        return null;
    }
    return credentials;
}

async function handleCredentialStatus(env, origin) {
    try {
        const credentials = await getStoredCredentials(env);
        const configured = Boolean(credentials &&
            /^\d{3,10}$/.test(credentials.businessShortCode || '') &&
            /^\d{3,10}$/.test(credentials.storeNumber || ''));
        return jsonResponse({
            success: true,
            configured,
            environment: credentials ? credentials.environment : null,
            ...(credentials && !configured ? {requiresUpdate: true} : {})
        }, 200, origin);
    } catch (error) {
        console.error('Could not read Daraja credential status:', error.message);
        return jsonResponse({success: false, error: 'Encrypted Daraja credential storage is unavailable'}, 503, origin);
    }
}

async function handleCredentialSave(request, env, origin) {
    if (!env.PAYMENTS) return jsonResponse({success: false, error: 'Payment storage is unavailable'}, 503, origin);
    const parsed = await readJson(request, 8192);
    if (parsed.error) return jsonResponse({success: false, error: parsed.error}, 400, origin);
    const credentials = normalizeCredentialInput(parsed.value);
    if (!credentials) {
        return jsonResponse({success: false, error: 'Enter a valid environment, Consumer Key, Consumer Secret, Business Shortcode, Buy Goods Till, and passkey'}, 400, origin);
    }

    try {
        await getAccessToken(credentials);
        const encrypted = await encryptCredentials(env, credentials);
        await env.PAYMENTS.put(CREDENTIALS_KEY, JSON.stringify(encrypted));
        return jsonResponse({success: true, configured: true, environment: credentials.environment}, 200, origin);
    } catch (error) {
        console.error('Daraja credential validation or storage failed:', error.message);
        const storageError = error.message.includes('credential storage') || error.message.includes('encryption key');
        return jsonResponse({
            success: false,
            error: storageError ? 'Encrypted credential storage is not ready' : 'Daraja rejected these credentials or could not be reached'
        }, storageError ? 503 : 502, origin);
    }
}

async function handleCredentialDelete(env, origin) {
    if (!env.PAYMENTS) return jsonResponse({success: false, error: 'Payment storage is unavailable'}, 503, origin);
    await env.PAYMENTS.delete(CREDENTIALS_KEY);
    return jsonResponse({success: true, configured: false}, 200, origin);
}

async function handleStkPush(request, env, origin) {
    if (!env.PAYMENTS) return jsonResponse({success: false, error: 'Payment storage is unavailable'}, 503, origin);
    const parsed = await readJson(request, 4096);
    if (parsed.error) return jsonResponse({success: false, error: parsed.error}, 400, origin);

    const phoneNumber = normalizePhone(parsed.value.phoneNumber);
    const amount = Number(parsed.value.amount);
    if (!phoneNumber) return jsonResponse({success: false, error: 'Enter a valid Kenyan mobile number'}, 400, origin);
    if (!Number.isSafeInteger(amount) || amount < 1 || amount > MAX_AMOUNT_KES) {
        return jsonResponse({success: false, error: 'Amount must be a whole number between KES 1 and KES 150,000'}, 400, origin);
    }

    try {
        const credentials = await getStoredCredentials(env);
        if (!credentials) return jsonResponse({success: false, error: 'Configure and verify Daraja credentials in Settings first'}, 503, origin);
        if (!/^\d{3,10}$/.test(credentials.businessShortCode || '') ||
            !/^\d{3,10}$/.test(credentials.storeNumber || '')) {
            return jsonResponse({success: false, error: 'Update Daraja settings with the M-Pesa Express Business Shortcode and Buy Goods Till before sending Buy Goods STK'}, 503, origin);
        }
        const callbackSecret = String(env.MPESA_CALLBACK_SECRET || '');
        if (callbackSecret.length < 32) return jsonResponse({success: false, error: 'Payment callback configuration is incomplete'}, 503, origin);

        const accessToken = await getAccessToken(credentials);
        const timestamp = timestampInNairobi();
        const password = btoa(credentials.businessShortCode + credentials.passkey + timestamp);
        const response = await fetch(paymentOrigin(credentials.environment) + '/mpesa/stkpush/v1/processrequest', {
            method: 'POST',
            headers: {
                Authorization: 'Bearer ' + accessToken,
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({
                BusinessShortCode: credentials.businessShortCode,
                Password: password,
                Timestamp: timestamp,
                TransactionType: 'CustomerBuyGoodsOnline',
                Amount: amount,
                PartyA: phoneNumber,
                PartyB: credentials.storeNumber,
                PhoneNumber: phoneNumber,
                CallBackURL: WORKER_ORIGIN + '/api/mpesa/callback?token=' + encodeURIComponent(callbackSecret),
                AccountReference: 'YetuPharmcare',
                TransactionDesc: 'Pharmacy sale'
            })
        });
        const result = await response.json().catch(() => null);
        if (!response.ok || !result || String(result.ResponseCode) !== '0' || !result.CheckoutRequestID) {
            const diagnosticCode = safeDiagnostic(result && (result.errorCode || result.ResponseCode));
            const diagnosticMessage = safeDiagnostic(result && (
                result.errorMessage || result.ResponseDescription || result.errorDescription
            ));
            console.error('Daraja STK request was not accepted with HTTP status', response.status, diagnosticCode || '(no code)');
            return jsonResponse({
                success: false,
                error: 'Daraja did not accept the STK request',
                resultCode: diagnosticCode || null,
                resultDescription: diagnosticMessage
            }, 502, origin);
        }

        const payment = {
            checkoutRequestId: result.CheckoutRequestID,
            merchantRequestId: result.MerchantRequestID || '',
            phoneNumber,
            amount,
            status: 'pending',
            createdAt: new Date().toISOString()
        };
        await env.PAYMENTS.put('payment:' + payment.checkoutRequestId, JSON.stringify(payment), {
            expirationTtl: PAYMENT_TTL_SECONDS
        });
        return jsonResponse({success: true, paymentId: payment.checkoutRequestId, status: payment.status}, 200, origin);
    } catch (error) {
        console.error('Daraja STK request failed:', error.message);
        return jsonResponse({success: false, error: error.message || 'Daraja STK request failed'}, 502, origin);
    }
}

async function handleCallback(request, env, url) {
    const expectedSecret = String(env.MPESA_CALLBACK_SECRET || '');
    const suppliedSecret = url.searchParams.get('token') || '';
    if (!expectedSecret || !constantTimeEqual(suppliedSecret, expectedSecret)) {
        return jsonResponse({success: false, error: 'Invalid callback token'}, 403);
    }

    const parsed = await readJson(request, 4096);
    if (parsed.error) return jsonResponse({success: false, error: parsed.error}, 400);
    const callback = parsed.value && parsed.value.Body && parsed.value.Body.stkCallback;
    if (!callback || !callback.CheckoutRequestID) {
        return jsonResponse({success: false, error: 'Invalid Daraja callback'}, 400);
    }
    if (!env.PAYMENTS) return jsonResponse({success: false, error: 'Payment storage is unavailable'}, 503);

    const key = 'payment:' + callback.CheckoutRequestID;
    const payment = await env.PAYMENTS.get(key, {type: 'json'});
    if (!payment) return jsonResponse({success: false, error: 'Payment request not found'}, 404);
    if (payment.status !== 'pending') return jsonResponse({success: true, status: payment.status}, 200);

    const parsedResultCode = Number(callback.ResultCode);
    const resultCode = Number.isFinite(parsedResultCode) ? parsedResultCode : null;
    let resultDescription = safeDiagnostic(callback.ResultDesc);
    let status = resultCode === 1032 ? 'cancelled' : 'failed';
    let receiptNumber = '';
    if (resultCode === 0) {
        const items = callback.CallbackMetadata && callback.CallbackMetadata.Item;
        const itemValue = name => Array.isArray(items) ? items.find(item => item.Name === name)?.Value : undefined;
        const callbackAmount = Number(itemValue('Amount'));
        const callbackPhone = normalizePhone(itemValue('PhoneNumber'));
        receiptNumber = String(itemValue('MpesaReceiptNumber') || '');
        if (callbackAmount === payment.amount && callbackPhone === payment.phoneNumber && receiptNumber) {
            status = 'successful';
        } else if (!resultDescription) {
            resultDescription = 'Safaricom reported success, but the callback amount, phone number, or receipt did not match the request.';
        }
    }

    payment.status = status;
    payment.receiptNumber = status === 'successful' ? receiptNumber : '';
    payment.resultCode = resultCode;
    payment.resultDescription = resultDescription;
    payment.completedAt = new Date().toISOString();
    await env.PAYMENTS.put(key, JSON.stringify(payment), {expirationTtl: PAYMENT_TTL_SECONDS});
    return jsonResponse({success: true, status}, 200);
}

function constantTimeEqual(left, right) {
    if (typeof left !== 'string' || typeof right !== 'string' || left.length !== right.length) return false;
    let difference = 0;
    for (let index = 0; index < left.length; index++) {
        difference |= left.charCodeAt(index) ^ right.charCodeAt(index);
    }
    return difference === 0;
}

async function recordLoginAttempt(request, env) {
    const ipAddress = request.headers.get('CF-Connecting-IP') || 'unknown';
    const key = LOGIN_ATTEMPTS_PREFIX + await hashValue(ipAddress);
    const current = await env.PAYMENTS.get(key, {type: 'json'});
    const count = current && Number.isSafeInteger(current.count) ? current.count : 0;
    if (count >= MAX_LOGIN_ATTEMPTS) return {blocked: true, key};
    await env.PAYMENTS.put(key, JSON.stringify({count: count + 1}), {
        expirationTtl: LOGIN_ATTEMPTS_TTL_SECONDS
    });
    return {blocked: false, key};
}

async function handleLogin(request, env, origin) {
    if (!env.PAYMENTS) return jsonResponse({success: false, error: 'Payment storage is unavailable'}, 503, origin);
    const adminPassword = String(env.MPESA_ADMIN_PASSWORD || '');
    const staffPassword = String(env.MPESA_STAFF_PASSWORD || '');
    if (adminPassword.length < 16 || (staffPassword && staffPassword.length < 16)) {
        return jsonResponse({success: false, error: 'Server sign-in is not configured'}, 503, origin);
    }

    const attempt = await recordLoginAttempt(request, env);
    if (attempt.blocked) {
        return jsonResponse({success: false, error: 'Too many sign-in attempts. Try again in five minutes.'}, 429, origin);
    }
    const parsed = await readJson(request, 2048);
    if (parsed.error || !parsed.value || typeof parsed.value.password !== 'string' ||
        parsed.value.password.length < 16 || parsed.value.password.length > 512) {
        return jsonResponse({success: false, error: 'Enter your server sign-in password'}, 400, origin);
    }

    const password = parsed.value.password;
    const isAdmin = constantTimeEqual(password, adminPassword);
    const isStaff = staffPassword ? constantTimeEqual(password, staffPassword) : false;
    if (!isAdmin && !isStaff) {
        return jsonResponse({success: false, error: 'The server sign-in password is incorrect'}, 401, origin);
    }

    const role = isAdmin ? 'admin' : 'staff';
    const token = base64UrlEncode(crypto.getRandomValues(new Uint8Array(32)));
    const tokenHash = await hashValue(token);
    await env.PAYMENTS.put(SESSION_PREFIX + tokenHash, JSON.stringify({
        role,
        createdAt: new Date().toISOString()
    }), {expirationTtl: SESSION_TTL_SECONDS});
    await env.PAYMENTS.delete(attempt.key);

    return jsonResponse({success: true, role}, 200, origin, {
        'Set-Cookie': sessionCookie(token, SESSION_TTL_SECONDS)
    });
}

async function handleSessionStatus(request, env, origin) {
    if (!env.PAYMENTS) return jsonResponse({success: false, error: 'Payment storage is unavailable'}, 503, origin);
    const session = await getSession(request, env);
    if (!session) return jsonResponse({success: false, authenticated: false}, 401, origin);
    return jsonResponse({success: true, authenticated: true, role: session.role}, 200, origin);
}

async function handleLogout(request, env, origin) {
    if (!env.PAYMENTS) return jsonResponse({success: false, error: 'Payment storage is unavailable'}, 503, origin);
    const session = await getSession(request, env);
    if (session) await env.PAYMENTS.delete(SESSION_PREFIX + session.tokenHash);
    return jsonResponse({success: true}, 200, origin, {
        'Set-Cookie': sessionCookie('', 0)
    });
}

async function handlePaymentStatus(url, env, origin) {
    if (!env.PAYMENTS) return jsonResponse({success: false, error: 'Payment storage is unavailable'}, 503, origin);
    const paymentId = decodeURIComponent(url.pathname.slice('/api/mpesa/status/'.length));
    if (!paymentId || paymentId.length > 200 || paymentId.includes('/')) {
        return jsonResponse({success: false, error: 'Invalid payment identifier'}, 400, origin);
    }

    const payment = await env.PAYMENTS.get('payment:' + paymentId, {type: 'json'});
    if (!payment) return jsonResponse({success: false, error: 'Payment request not found'}, 404, origin);
    return jsonResponse({
        success: true,
        status: payment.status,
        amount: payment.amount,
        receiptNumber: payment.receiptNumber || '',
        resultCode: Number.isFinite(payment.resultCode) ? payment.resultCode : null,
        resultDescription: payment.resultDescription || ''
    }, 200, origin);
}

async function handleHealth(env, origin) {
    try {
        const credentials = await getStoredCredentials(env);
        if (!credentials) {
            return jsonResponse({success: false, environment: null, configured: false, authenticated: false}, 503, origin);
        }
        await getAccessToken(credentials);
        return jsonResponse({
            success: true,
            environment: credentials.environment,
            configured: true,
            authenticated: true
        }, 200, origin);
    } catch (error) {
        console.error('Daraja health check failed:', error.message);
        return jsonResponse({success: false, configured: true, authenticated: false}, 503, origin);
    }
}

export default {
    async fetch(request, env) {
        const url = new URL(request.url);
        const origin = request.headers.get('Origin');
        if (origin && !ALLOWED_ORIGINS.has(origin)) {
            return jsonResponse({success: false, error: 'Origin is not allowed'}, 403);
        }

        if (!url.pathname.startsWith('/api/')) return env.ASSETS.fetch(request);

        if (request.method === 'OPTIONS') {
            return new Response(null, {
                status: 204,
                headers: {
                    'Access-Control-Allow-Origin': origin || '',
                    'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
                    'Access-Control-Allow-Headers': 'Content-Type',
                    'Access-Control-Max-Age': '600',
                    Vary: 'Origin'
                }
            });
        }

        if (url.pathname === '/api/mpesa/callback' && request.method === 'POST') {
            return handleCallback(request, env, url);
        }

        if (url.pathname.startsWith('/api/mpesa/') && url.origin !== PAYMENT_APP_ORIGIN) {
            return jsonResponse({success: false, error: 'Use the Yetu Pharmcare custom domain for M-Pesa'}, 403, origin);
        }

        if (url.pathname === '/api/mpesa/auth/login' && request.method === 'POST') {
            return handleLogin(request, env, origin);
        }
        if (url.pathname === '/api/mpesa/auth/session' && request.method === 'GET') {
            return handleSessionStatus(request, env, origin);
        }
        if (url.pathname === '/api/mpesa/auth/logout' && request.method === 'POST') {
            return handleLogout(request, env, origin);
        }

        const route = url.pathname === '/api/mpesa/credentials' &&
            (request.method === 'GET' || request.method === 'PUT' || request.method === 'DELETE');
        const protectedRoute = route ||
            (url.pathname === '/api/mpesa/config' && request.method === 'GET') ||
            (url.pathname === '/api/mpesa/health' && request.method === 'GET') ||
            (url.pathname === '/api/mpesa/stkpush' && request.method === 'POST') ||
            (url.pathname.startsWith('/api/mpesa/status/') && request.method === 'GET');
        if (!protectedRoute) {
            return jsonResponse({success: false, error: 'API route not found'}, 404, origin);
        }

        const role = url.pathname === '/api/mpesa/credentials' && request.method !== 'GET' ? 'admin' : 'staff';
        const session = await requireSession(request, env, role);
        if (!session.ok) return jsonResponse({success: false, error: session.error}, session.status, origin);

        if (url.pathname === '/api/mpesa/config') {
            try {
                const credentials = await getStoredCredentials(env);
                return jsonResponse({
                    success: true,
                    environment: credentials ? credentials.environment : null,
                    configured: Boolean(credentials),
                    livePaymentsEnabled: Boolean(credentials && credentials.environment === 'production')
                }, 200, origin);
            } catch (error) {
                console.error('Daraja configuration status failed:', error.message);
                return jsonResponse({success: false, error: 'Credential storage is unavailable'}, 503, origin);
            }
        }
        if (url.pathname === '/api/mpesa/credentials' && request.method === 'GET') {
            return handleCredentialStatus(env, origin);
        }
        if (url.pathname === '/api/mpesa/credentials' && request.method === 'PUT') {
            return handleCredentialSave(request, env, origin);
        }
        if (url.pathname === '/api/mpesa/credentials' && request.method === 'DELETE') {
            return handleCredentialDelete(env, origin);
        }
        if (url.pathname === '/api/mpesa/health') return handleHealth(env, origin);
        if (url.pathname === '/api/mpesa/stkpush') return handleStkPush(request, env, origin);
        if (url.pathname.startsWith('/api/mpesa/status/')) return handlePaymentStatus(url, env, origin);
        return jsonResponse({success: false, error: 'API route not found'}, 404, origin);
    }
};
