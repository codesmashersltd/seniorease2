import argon2 from "argon2";
import crypto from "crypto";
import { and, eq, gt, lt, ne } from "drizzle-orm";
import { db, schema } from "./db/index.js";
// Point 1: Argon2id parameters
export const ARGON2_OPTIONS = {
    type: argon2.argon2id,
    memoryCost: 19456,
    timeCost: 2,
    parallelism: 1,
};
export const SESSION_COOKIE_NAME = "se_session";
export const SESSION_MAX_AGE_MS = 60 * 60 * 1000; // 1 hour
export const PASSWORD_RESET_TTL_MS = 30 * 60 * 1000; // 30 minutes
export const GENERIC_LOGIN_ERROR = "Invalid credentials. Please check your details and try again.";
let dummyHashPromise = null;
function getDummyHash() {
    if (!dummyHashPromise) {
        dummyHashPromise = argon2.hash(crypto.randomBytes(24).toString("base64url"), ARGON2_OPTIONS);
    }
    return dummyHashPromise;
}
export async function hashPassword(plain) {
    return argon2.hash(plain, ARGON2_OPTIONS);
}
export async function verifyPassword(hash, plain) {
    try {
        if (!hash) {
            await argon2.verify(await getDummyHash(), plain);
            return false;
        }
        return await argon2.verify(hash, plain);
    }
    catch {
        return false;
    }
}
export function generateOpaqueToken(bytes = 32) {
    return crypto.randomBytes(bytes).toString("base64url");
}
export function sha256Hex(value) {
    return crypto.createHash("sha256").update(value, "utf8").digest("hex");
}
export function generateTemporaryPassword() {
    return crypto.randomBytes(9).toString("base64url");
}
export function getSessionCookieOptions() {
    return {
        httpOnly: true,
        secure: true,
        sameSite: "lax",
        maxAge: SESSION_MAX_AGE_MS,
        path: "/",
    };
}
export function setSessionCookie(res, rawToken) {
    res.cookie(SESSION_COOKIE_NAME, rawToken, getSessionCookieOptions());
}
export function clearSessionCookie(res) {
    res.clearCookie(SESSION_COOKIE_NAME, {
        httpOnly: true,
        secure: true,
        sameSite: "lax",
        path: "/",
    });
}
export function toPublicUser(row) {
    return {
        id: row.id,
        customerId: row.customerId,
        email: row.email,
        name: row.name,
        phone: row.phone,
        address: row.address,
        city: row.city,
        postcode: row.postcode,
        role: row.role,
        plan: row.plan,
        price: row.price,
        status: row.status,
        mustChangePassword: Boolean(row.mustChangePassword),
    };
}
export function createSession(userId) {
    const now = Date.now();
    const rawToken = generateOpaqueToken(32);
    const idHash = sha256Hex(rawToken);
    const csrfToken = generateOpaqueToken(24);
    const expiresAt = now + SESSION_MAX_AGE_MS;
    // Opportunistic expired session cleanup
    db.delete(schema.sessions).where(lt(schema.sessions.expiresAt, now)).run();
    db.insert(schema.sessions)
        .values({
        idHash,
        userId,
        csrfToken,
        expiresAt,
        createdAt: now,
        lastRefreshedAt: now,
    })
        .run();
    return { rawToken, csrfToken, expiresAt };
}
export function revokeSession(idHash) {
    db.delete(schema.sessions).where(eq(schema.sessions.idHash, idHash)).run();
}
export function revokeUserSessions(userId, exceptIdHash) {
    if (exceptIdHash) {
        db.delete(schema.sessions)
            .where(and(eq(schema.sessions.userId, userId), ne(schema.sessions.idHash, exceptIdHash)))
            .run();
    }
    else {
        db.delete(schema.sessions).where(eq(schema.sessions.userId, userId)).run();
    }
}
export function recordAuditLog(params) {
    try {
        db.insert(schema.auditLogs)
            .values({
            id: crypto.randomUUID(),
            actorUserId: params.actorUserId || null,
            event: params.event.slice(0, 240),
            targetId: params.targetId || null,
            ip: params.ip || null,
            createdAt: Date.now(),
        })
            .run();
    }
    catch (err) {
        console.error("[AuditLog Error]", err instanceof Error ? err.message : "unknown");
    }
}
function timingSafeEquals(a, b) {
    const bufA = Buffer.from(a, "utf8");
    const bufB = Buffer.from(b, "utf8");
    if (bufA.length !== bufB.length)
        return false;
    return crypto.timingSafeEqual(bufA, bufB);
}
// Point 2: authenticate middleware verifies server-side session cookie
export function authenticate(req, res, next) {
    const rawToken = req.cookies?.[SESSION_COOKIE_NAME];
    if (typeof rawToken !== "string" || rawToken.length < 16) {
        res.status(401).json({ error: "Authentication required." });
        return;
    }
    const now = Date.now();
    const idHash = sha256Hex(rawToken);
    const row = db
        .select({
        session: schema.sessions,
        user: schema.users,
    })
        .from(schema.sessions)
        .innerJoin(schema.users, eq(schema.sessions.userId, schema.users.id))
        .where(and(eq(schema.sessions.idHash, idHash), gt(schema.sessions.expiresAt, now)))
        .get();
    if (!row) {
        clearSessionCookie(res);
        res.status(401).json({ error: "Session expired or invalid. Please sign in again." });
        return;
    }
    if (row.user.status === "Suspended" || row.user.status === "Deactivated") {
        revokeSession(idHash);
        clearSessionCookie(res);
        res.status(403).json({ error: "Account is unavailable. Please contact support." });
        return;
    }
    req.user = toPublicUser(row.user);
    req.authSession = {
        idHash: row.session.idHash,
        csrfToken: row.session.csrfToken,
        expiresAt: row.session.expiresAt,
    };
    next();
}
// Point 2: requireRole middleware — deny by default, always verifies DB-backed server role
export function requireRole(...allowedRoles) {
    return (req, res, next) => {
        if (!req.user) {
            res.status(401).json({ error: "Authentication required." });
            return;
        }
        if (!allowedRoles.length || !allowedRoles.includes(req.user.role)) {
            res.status(403).json({ error: "Forbidden: insufficient permissions." });
            return;
        }
        next();
    };
}
// Point 2: Ownership verification helper
export function canAccessRecord(user, ownerId, customerId) {
    if (user.role === "admin" || user.role === "staff") {
        return true;
    }
    return ownerId === user.id || Boolean(customerId && customerId === user.customerId);
}
function isSameOrigin(req) {
    const originHeader = req.headers.origin;
    const refererHeader = req.headers.referer;
    const forwardedHost = req.headers["x-forwarded-host"]?.split(",")[0]?.trim();
    const host = (forwardedHost || req.headers.host || "").toLowerCase();
    if (!host)
        return false;
    const candidate = originHeader || refererHeader;
    if (!candidate) {
        // Allow non-browser or same-origin callers that explicitly send the custom header
        return true;
    }
    try {
        const parsed = new URL(candidate);
        return parsed.host.toLowerCase() === host;
    }
    catch {
        return false;
    }
}
// Point 5: CSRF protection for pre-auth state-changing requests (requires custom header + same-origin check)
export function requireCustomHeaderCsrf(req, res, next) {
    const method = req.method.toUpperCase();
    if (["GET", "HEAD", "OPTIONS"].includes(method)) {
        next();
        return;
    }
    const requestedWith = req.headers["x-requested-with"];
    if (!requestedWith || typeof requestedWith !== "string") {
        res.status(403).json({ error: "Missing required CSRF header (X-Requested-With)." });
        return;
    }
    if (!isSameOrigin(req)) {
        res.status(403).json({ error: "Cross-origin request denied." });
        return;
    }
    next();
}
// Point 5: CSRF protection for authenticated state-changing requests (session-bound token + same-origin)
export function requireSessionCsrf(req, res, next) {
    const method = req.method.toUpperCase();
    if (["GET", "HEAD", "OPTIONS"].includes(method)) {
        next();
        return;
    }
    if (!req.authSession) {
        res.status(401).json({ error: "Authentication required." });
        return;
    }
    if (!isSameOrigin(req)) {
        res.status(403).json({ error: "Cross-origin request denied." });
        return;
    }
    const headerToken = req.headers["x-csrf-token"];
    if (typeof headerToken !== "string" || !timingSafeEquals(headerToken, req.authSession.csrfToken)) {
        res.status(403).json({ error: "Invalid or missing CSRF token." });
        return;
    }
    next();
}
export async function bootstrapEnvAdminIfConfigured() {
    const bootstrapPassword = (process.env.ADMIN_BOOTSTRAP_PASSWORD || "").trim();
    if (!bootstrapPassword)
        return;
    const bootstrapEmail = (process.env.ADMIN_BOOTSTRAP_EMAIL || "yashkumars@gmail.com").trim().toLowerCase();
    const existing = db.select().from(schema.users).where(eq(schema.users.email, bootstrapEmail)).get();
    const now = Date.now();
    const passwordHash = await hashPassword(bootstrapPassword);
    if (existing) {
        db.update(schema.users)
            .set({
            passwordHash,
            role: "admin",
            status: "Active",
            updatedAt: now,
        })
            .where(eq(schema.users.id, existing.id))
            .run();
        console.log("[Auth] Synced configured bootstrap admin credentials (Argon2id).");
    }
    else {
        db.insert(schema.users)
            .values({
            id: crypto.randomUUID(),
            customerId: "ADMIN-0001",
            email: bootstrapEmail,
            name: "Administrator",
            passwordHash,
            role: "admin",
            plan: "Admin",
            price: "£0.00",
            status: "Active",
            mustChangePassword: false,
            createdAt: now,
            updatedAt: now,
        })
            .run();
        console.log("[Auth] Created bootstrap admin account (Argon2id).");
    }
}
