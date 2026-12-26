export type UserRole = 'admin' | 'staff' | 'user';

export interface AuthUser {
  id: string;
  customerId: string;
  email: string;
  name: string;
  phone: string;
  address: string;
  city: string;
  postcode: string;
  role: UserRole;
  plan: string;
  price: string;
  status: string;
  mustChangePassword: boolean;
}

export interface AuthSessionResponse {
  user: AuthUser;
  csrfToken: string;
  expiresAt: number;
}

// Keep CSRF token ONLY in JavaScript memory (never localStorage or sessionStorage)
let inMemoryCsrfToken: string | null = null;

export function setCsrfToken(token: string | null): void {
  inMemoryCsrfToken = token;
}

export function getCsrfToken(): string | null {
  return inMemoryCsrfToken;
}

export async function apiFetch(url: string, options: RequestInit = {}): Promise<Response> {
  const method = (options.method || 'GET').toUpperCase();
  const headers = new Headers(options.headers || {});

  if (options.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }

  if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(method)) {
    headers.set('X-Requested-With', 'XMLHttpRequest');
    if (inMemoryCsrfToken) {
      headers.set('X-CSRF-Token', inMemoryCsrfToken);
    }
  }

  return fetch(url, {
    ...options,
    method,
    headers,
    credentials: 'include',
  });
}

export async function fetchSession(): Promise<AuthSessionResponse | null> {
  try {
    const res = await apiFetch('/api/auth/me');
    if (!res.ok) {
      setCsrfToken(null);
      return null;
    }
    const data = (await res.json()) as AuthSessionResponse;
    setCsrfToken(data.csrfToken || null);
    return data;
  } catch {
    setCsrfToken(null);
    return null;
  }
}

export async function loginRequest(identifier: string, password: string): Promise<{ ok: boolean; data?: AuthSessionResponse; error?: string }> {
  const res = await apiFetch('/api/login', {
    method: 'POST',
    body: JSON.stringify({ identifier, password }),
  });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    return { ok: false, error: payload.error || 'Invalid credentials. Please check your details and try again.' };
  }
  setCsrfToken(payload.csrfToken || null);
  return { ok: true, data: payload as AuthSessionResponse };
}

export async function signupRequest(input: {
  name: string;
  email: string;
  password: string;
  phone?: string;
  address?: string;
  city?: string;
  postcode?: string;
  plan?: string;
  price?: string;
}): Promise<{ ok: boolean; data?: AuthSessionResponse; error?: string }> {
  const res = await apiFetch('/api/signup', {
    method: 'POST',
    body: JSON.stringify(input),
  });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    return { ok: false, error: payload.error || 'Could not create account.' };
  }
  setCsrfToken(payload.csrfToken || null);
  return { ok: true, data: payload as AuthSessionResponse };
}

export async function logoutRequest(): Promise<void> {
  try {
    await apiFetch('/api/auth/logout', { method: 'POST' });
  } finally {
    setCsrfToken(null);
  }
}

export async function refreshSessionRequest(): Promise<AuthSessionResponse | null> {
  try {
    const res = await apiFetch('/api/auth/refresh', { method: 'POST' });
    if (!res.ok) {
      setCsrfToken(null);
      return null;
    }
    const data = (await res.json()) as AuthSessionResponse;
    setCsrfToken(data.csrfToken || null);
    return data;
  } catch {
    setCsrfToken(null);
    return null;
  }
}
