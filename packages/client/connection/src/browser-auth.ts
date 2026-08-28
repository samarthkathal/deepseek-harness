/** Browser-session authentication for the Host Connection carrier. */

import { createHash, createHmac, randomBytes, scrypt, timingSafeEqual } from 'node:crypto'
import { promisify } from 'node:util'
import { credentialKey } from '@deepseek-ai/dsh-credentials'
import type { CredentialProvider, CredentialRecord } from '@deepseek-ai/dsh-credentials'
import type {
  ConnectionIndexRequest,
  ConnectionIndexResponse,
  ConnectionTrustRequest,
} from './rpc.ts'

const AUTH_RECORD_KEY = credentialKey('client-connection', 'browser-session')
/** Password verifier, stored beside the signing secret in the same 0600 document. */
const AUTH_PASSWORD_KEY = credentialKey('client-connection', 'browser-password')
const DAY_MILLISECONDS = 24 * 60 * 60 * 1000
const SECRET_BYTES = 32
const PASSWORD_SALT_BYTES = 16
const PASSWORD_HASH_BYTES = 64
const PASSWORD_PAYLOAD_VERSION = 1
/**
 * Fixed cost for every password attempt, whether or not one is configured.
 * A launch token is 32 random bytes and unguessable; a human password is not,
 * so this surface is the one an attacker can actually work at.
 */
const LOGIN_ATTEMPT_DELAY_MS = 750
/** Exact route owning the login form's submission. */
export const LOGIN_PATH = '/auth/login'
const TOKEN_QUERY = 'token'
const COOKIE_PREFIX = 'dsh-auth-'
const COOKIE_PAYLOAD_VERSION = 1
const STORED_SECRET_VERSION = 1
const BASE64URL_PATTERN = /^[A-Za-z0-9_-]*$/
const PROCESS_LAUNCH_TOKENS = new WeakMap<object, string>()

interface StoredSecretPayload {
  readonly version: typeof STORED_SECRET_VERSION
  readonly secret: string
}

interface StoredPasswordPayload {
  readonly version: typeof PASSWORD_PAYLOAD_VERSION
  readonly salt: string
  readonly hash: string
}

interface BrowserCookiePayload {
  readonly version: typeof COOKIE_PAYLOAD_VERSION
  readonly authority: string
  readonly issuedAt: number
  readonly expiresAt: number
}

function escapeHtml(value: string): string {
  return value.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function encodeBase64Url(value: Uint8Array): string {
  return Buffer.from(value).toString('base64')
    .replaceAll('+', '-')
    .replaceAll('/', '_')
    .replace(/=+$/u, '')
}

function decodeBase64Url(value: string): Buffer | undefined {
  if (!BASE64URL_PATTERN.test(value) || value.length % 4 === 1) return undefined
  const padding = '='.repeat((4 - value.length % 4) % 4)
  const decoded = Buffer.from(value.replaceAll('-', '+').replaceAll('_', '/') + padding, 'base64')
  return encodeBase64Url(decoded) === value ? decoded : undefined
}

function processLaunchToken(owner: object): string {
  const existing = PROCESS_LAUNCH_TOKENS.get(owner)
  if (existing !== undefined) return existing
  const created = encodeBase64Url(randomBytes(SECRET_BYTES))
  PROCESS_LAUNCH_TOKENS.set(owner, created)
  return created
}

function header(
  headers: ConnectionTrustRequest['headers'],
  name: string,
): string | undefined {
  if (headers instanceof Headers) return headers.get(name) ?? undefined
  const value = headers[name]
  return typeof value === 'string' ? value : undefined
}

/** Canonical request authority used as the cookie name and signed audience. */
function requestAuthority(headers: ConnectionTrustRequest['headers']): string | undefined {
  const host = header(headers, 'host')
  if (host === undefined) return undefined
  try {
    return new URL(`http://${host}`).host
  } catch {
    return undefined
  }
}

function canonicalSecret(value: unknown): Buffer | undefined {
  if (typeof value !== 'string') return undefined
  const decoded = decodeBase64Url(value)
  if (decoded === undefined || decoded.byteLength !== SECRET_BYTES) return undefined
  return decoded
}

function storedSecret(record: CredentialRecord | undefined): Buffer | undefined {
  if (record === undefined) return undefined
  if (record.kind !== 'grant' || !isRecord(record.payload)
    || record.payload.version !== STORED_SECRET_VERSION) {
    throw new Error('client-connection: browser-session credential record has an unsupported format')
  }
  const secret = canonicalSecret(record.payload.secret)
  if (secret === undefined) {
    throw new Error('client-connection: browser-session credential record has an invalid secret')
  }
  return secret
}

function tokenMatches(actual: string, expected: string): boolean {
  const actualBytes = Buffer.from(actual, 'utf8')
  const expectedBytes = Buffer.from(expected, 'utf8')
  return actualBytes.byteLength === expectedBytes.byteLength && timingSafeEqual(actualBytes, expectedBytes)
}

function cookieName(authority: string): string {
  return COOKIE_PREFIX + encodeBase64Url(createHash('sha256').update(authority).digest())
}

/** Read the exact generated cookie without implementing general Cookie decoding. */
function cookieValue(headerValue: string, name: string): string | undefined {
  for (const segment of headerValue.split(';')) {
    const at = segment.indexOf('=')
    if (at === -1 || segment.slice(0, at).trim() !== name) continue
    return segment.slice(at + 1).trim()
  }
  return undefined
}

/** Serialize the fixed browser-session attributes; generated names and values are cookie-safe base64url. */
function sessionCookie(name: string, value: string, expiresAt: number, maxAgeSeconds: number): string {
  return `${name}=${value}; Max-Age=${String(maxAgeSeconds)}; Path=/; Expires=${new Date(expiresAt).toUTCString()}; HttpOnly; SameSite=Strict`
}

function signature(secret: Buffer, body: string): Buffer {
  return createHmac('sha256', secret).update(body).digest()
}

function encodeCookie(payload: BrowserCookiePayload, secret: Buffer): string {
  const body = encodeBase64Url(Buffer.from(JSON.stringify(payload), 'utf8'))
  return `v1.${body}.${encodeBase64Url(signature(secret, body))}`
}

function decodeCookie(value: string, secret: Buffer): BrowserCookiePayload | undefined {
  const parts = value.split('.')
  const [version, body, encodedSignature] = parts
  if (parts.length !== 3 || version !== 'v1' || body === undefined || encodedSignature === undefined) {
    return undefined
  }
  const actualSignature = decodeBase64Url(encodedSignature)
  if (actualSignature === undefined) return undefined
  const expectedSignature = signature(secret, body)
  if (actualSignature.byteLength !== expectedSignature.byteLength
    || !timingSafeEqual(actualSignature, expectedSignature)) return undefined
  let decoded: unknown
  try {
    const bodyBytes = decodeBase64Url(body)
    if (bodyBytes === undefined) return undefined
    decoded = JSON.parse(bodyBytes.toString('utf8'))
  } catch {
    return undefined
  }
  if (!isRecord(decoded)
    || decoded.version !== COOKIE_PAYLOAD_VERSION
    || typeof decoded.authority !== 'string'
    || !Number.isSafeInteger(decoded.issuedAt)
    || !Number.isSafeInteger(decoded.expiresAt)) return undefined
  return decoded as unknown as BrowserCookiePayload
}

const scryptAsync = promisify(scrypt) as (
  password: string, salt: Buffer, keylen: number,
) => Promise<Buffer>

/** Sleep a fixed interval so a wrong password costs the same as an unconfigured one. */
function delay(milliseconds: number): Promise<void> {
  return new Promise((resolve) => { setTimeout(resolve, milliseconds) })
}

/**
 * Read the stored verifier, or undefined when no usable one is present.
 *
 * Unlike the signing secret, an unreadable record here degrades rather than
 * throws: password login simply stays unavailable and the launch token still
 * works. Refusing to boot over a malformed verifier would lock the operator
 * out of the very surface they would fix it from.
 * @param record - the credential record, if any.
 * @returns the parsed verifier, or undefined when absent or unrecognized.
 */
function storedPassword(record: CredentialRecord | undefined): StoredPasswordPayload | undefined {
  if (record === undefined || record.kind !== 'grant' || !isRecord(record.payload)
    || record.payload.version !== PASSWORD_PAYLOAD_VERSION
    || typeof record.payload.salt !== 'string' || typeof record.payload.hash !== 'string') {
    return undefined
  }
  return record.payload as unknown as StoredPasswordPayload
}

/**
 * Set (or replace) the Web GUI login password for this Harness home. The
 * verifier is scrypt over a fresh per-install salt; the password itself is
 * never stored.
 * @param credentials - persistent credential provider for the Web profile.
 * @param password - the new plaintext password, non-empty.
 */
export async function setBrowserPassword(
  credentials: CredentialProvider,
  password: string,
): Promise<void> {
  if (password.length === 0) throw new Error('client-connection: password must not be empty')
  const salt = randomBytes(PASSWORD_SALT_BYTES)
  const hash = await scryptAsync(password.normalize('NFKC'), salt, PASSWORD_HASH_BYTES)
  const payload: StoredPasswordPayload = {
    version: PASSWORD_PAYLOAD_VERSION,
    salt: encodeBase64Url(salt),
    hash: encodeBase64Url(hash),
  }
  await credentials.modifyRecord(AUTH_PASSWORD_KEY, () =>
    Promise.resolve({ kind: 'grant', payload }))
}

async function loadPassword(
  credentials: CredentialProvider,
): Promise<StoredPasswordPayload | undefined> {
  return storedPassword(await credentials.readRecord(AUTH_PASSWORD_KEY))
}

async function initializeSecret(credentials: CredentialProvider): Promise<Buffer> {
  const generated: StoredSecretPayload = {
    version: STORED_SECRET_VERSION,
    secret: encodeBase64Url(randomBytes(SECRET_BYTES)),
  }
  const record = await credentials.modifyRecord(AUTH_RECORD_KEY, (current) => {
    if (current !== undefined) {
      storedSecret(current)
      return Promise.resolve(undefined)
    }
    return Promise.resolve({ kind: 'grant', payload: generated })
  })
  const secret = storedSecret(record)
  if (secret === undefined) {
    throw new Error('client-connection: browser-session credential record was not created')
  }
  return secret
}

/**
 * Process launch-token exchange and persistent signed-cookie verification.
 * Connection loads the credential provider's signing secret during activation
 * and retains it for synchronous request authentication.
 */
export class BrowserAuth {
  private readonly launchToken: string
  private readonly maxAgeMilliseconds: number

  private constructor(
    processOwner: object,
    private readonly secret: Buffer,
    maxAgeDays: number,
    private readonly password: StoredPasswordPayload | undefined,
  ) {
    this.launchToken = processLaunchToken(processOwner)
    this.maxAgeMilliseconds = maxAgeDays * DAY_MILLISECONDS
    if (!Number.isSafeInteger(this.maxAgeMilliseconds)
      || !Number.isSafeInteger(Date.now() + this.maxAgeMilliseconds)) {
      throw new Error('client-connection: cookieMaxAgeDays exceeds the safe timestamp range')
    }
  }

  /**
   * Initialize browser authentication and create its durable signing secret
   * when this Harness home has none.
   * @param processOwner - root application context retaining one token across Connection reloads.
   * @param credentials - persistent credential provider for the Web profile.
   * @param maxAgeDays - positive absolute browser-cookie lifetime in days.
   * @returns initialized authentication owner with the process owner's launch token.
   */
  static async create(
    processOwner: object,
    credentials: CredentialProvider,
    maxAgeDays: number,
  ): Promise<BrowserAuth> {
    return new BrowserAuth(
      processOwner,
      await initializeSecret(credentials),
      maxAgeDays,
      await loadPassword(credentials),
    )
  }

  /** Whether a login password is configured for this Harness home. */
  get passwordConfigured(): boolean {
    return this.password !== undefined
  }

  /**
   * Verify a submitted password in constant time against the stored verifier.
   * Every attempt pays {@link LOGIN_ATTEMPT_DELAY_MS}, including one made
   * before any password is set, so neither outcome is distinguishable by timing.
   * @param submitted - the plaintext password from the login form.
   * @returns true only when a password is configured and the submission matches.
   */
  async verifyPassword(submitted: string): Promise<boolean> {
    await delay(LOGIN_ATTEMPT_DELAY_MS)
    if (this.password === undefined) return false
    const salt = decodeBase64Url(this.password.salt)
    const expected = decodeBase64Url(this.password.hash)
    if (salt === undefined || expected === undefined) return false
    const actual = await scryptAsync(submitted.normalize('NFKC'), salt, expected.byteLength)
    return actual.byteLength === expected.byteLength && timingSafeEqual(actual, expected)
  }

  /**
   * Mint the authority-bound session cookie and 303 to a clean `/`. The one
   * place a browser session is issued: the launch-token exchange and the
   * password login both land here, so both produce an identical cookie.
   * @param authority - the request's Host authority, bound into the payload.
   * @param res - response completed by this call.
   */
  private issueSession(authority: string, res: ConnectionIndexResponse): void {
    const issuedAt = Date.now()
    const expiresAt = issuedAt + this.maxAgeMilliseconds
    const value = encodeCookie({
      version: COOKIE_PAYLOAD_VERSION,
      authority,
      issuedAt,
      expiresAt,
    }, this.secret)
    res.writeHead(303, {
      'cache-control': 'no-store',
      'location': '/',
      'referrer-policy': 'no-referrer',
      'set-cookie': sessionCookie(
        cookieName(authority), value, expiresAt, Math.floor(this.maxAgeMilliseconds / 1000),
      ),
    })
    res.end()
  }

  /**
   * Handle a login submission. A correct password mints the same session
   * cookie the launch token would; anything else re-renders the form.
   * @param req - the POST request, for its Host authority.
   * @param res - response completed by this call.
   * @param submitted - the `password` field, absent when the body carried none.
   */
  async authorizeLogin(
    req: ConnectionIndexRequest,
    res: ConnectionIndexResponse,
    submitted: string | undefined,
  ): Promise<void> {
    const authority = requestAuthority(req.headers)
    if (authority === undefined) {
      this.writeUnauthorized(req, res)
      return
    }
    if (submitted !== undefined && await this.verifyPassword(submitted)) {
      this.issueSession(authority, res)
      return
    }
    this.writeLoginForm(res, 401, 'Incorrect password.')
  }

  /**
   * Add this process's launch token to the ordinary application root URL.
   * @param baseUrl - canonical browser origin without credentials.
   * @returns root URL carrying the process token as its sole authentication input.
   */
  authenticatedUrl(baseUrl: string): string {
    const url = new URL(baseUrl)
    url.pathname = '/'
    url.search = ''
    url.hash = ''
    url.searchParams.set(TOKEN_QUERY, this.launchToken)
    return url.href
  }

  /**
   * Authenticate an index request. A valid root query token mints the cookie
   * and redirects to clean `/`; a valid cookie lets the caller serve the
   * index; every other request receives the same minimal 401 response.
   * @param req - incoming root or configured-index request.
   * @param res - response owned when this method returns false.
   * @returns true only when the caller may serve index.html.
   */
  authorizeIndex(req: ConnectionIndexRequest, res: ConnectionIndexResponse): boolean {
    /* v8 ignore next -- node:http always supplies url on server requests. */
    const url = new URL(req.url ?? '/', 'http://dsh.invalid')
    const tokens = url.searchParams.getAll(TOKEN_QUERY)
    if (tokens.length > 0) {
      const authority = requestAuthority(req.headers)
      if (req.method === 'GET' && url.pathname === '/' && tokens.length === 1
        && authority !== undefined && tokenMatches(tokens.join(''), this.launchToken)) {
        this.issueSession(authority, res)
        return false
      }
      if (req.method === 'GET' && url.pathname === '/' && this.isAuthenticated(req)) {
        res.writeHead(303, {
          'cache-control': 'no-store',
          'location': '/',
          'referrer-policy': 'no-referrer',
        })
        res.end()
        return false
      }
      this.writeUnauthorized(req, res)
      return false
    }
    if (this.isAuthenticated(req)) return true
    this.writeUnauthorized(req, res)
    return false
  }

  /**
   * Verify the authority-bound browser cookie on a Host request.
   * @param request - request headers carrying Host and Cookie.
   * @returns true only for an unexpired cookie signed by this activation's loaded secret.
   */
  isAuthenticated(request: ConnectionTrustRequest): boolean {
    const authority = requestAuthority(request.headers)
    const rawCookie = header(request.headers, 'cookie')
    if (authority === undefined || rawCookie === undefined) return false
    const value = cookieValue(rawCookie, cookieName(authority))
    if (value === undefined) return false
    const payload = decodeCookie(value, this.secret)
    if (payload === undefined || payload.authority !== authority) return false
    const now = Date.now()
    return payload.issuedAt <= now
      && payload.expiresAt > now
      && payload.expiresAt > payload.issuedAt
      && payload.expiresAt - payload.issuedAt <= this.maxAgeMilliseconds
  }

  private writeUnauthorized(req: ConnectionIndexRequest, res: ConnectionIndexResponse): void {
    // With a password set, an unauthenticated browser gets something it can act
    // on. The form is served from here rather than the app bundle because this
    // gate runs before index.html is ever read.
    if (this.passwordConfigured && req.method !== 'HEAD') {
      this.writeLoginForm(res, 401)
      return
    }
    res.writeHead(401, {
      'cache-control': 'no-store',
      'content-type': 'text/plain; charset=utf-8',
    })
    res.end(req.method === 'HEAD'
      ? undefined
      : 'dsh web authentication required; reopen the URL printed by dsh web.\n')
  }

  /**
   * Render the password form. Self-contained HTML with no script and no
   * external reference, so it renders before any app asset is authorized.
   * @param res - response completed by this call.
   * @param status - HTTP status to report.
   * @param message - optional failure line shown above the field.
   */
  private writeLoginForm(
    res: ConnectionIndexResponse,
    status: number,
    message?: string,
  ): void {
    const notice = message === undefined
      ? ''
      : `<p class="error">${escapeHtml(message)}</p>`
    res.writeHead(status, {
      'cache-control': 'no-store',
      'content-type': 'text/html; charset=utf-8',
      'referrer-policy': 'no-referrer',
    })
    res.end(`<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>dsh web — sign in</title>
<style>
:root{color-scheme:light dark}
body{min-height:100vh;margin:0;display:grid;place-items:center;
font:16px/1.5 system-ui,sans-serif;background:Canvas;color:CanvasText}
form{display:grid;gap:.75rem;width:min(20rem,90vw)}
h1{margin:0;font-size:1.125rem}
input,button{font:inherit;padding:.55rem .7rem;border-radius:.4rem;
border:1px solid color-mix(in srgb,CanvasText 35%,transparent);background:Canvas;color:inherit}
button{cursor:pointer;border-color:transparent;background:AccentColor;color:AccentColorText}
.error{margin:0;color:#c0392b;font-size:.875rem}
</style></head>
<body><form method="post" action="${LOGIN_PATH}">
<h1>dsh web</h1>${notice}
<input type="password" name="password" autocomplete="current-password"
aria-label="Password" autofocus required>
<button type="submit">Sign in</button>
</form></body></html>
`)
  }
}
