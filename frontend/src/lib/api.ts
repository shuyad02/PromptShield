export const API_BASE =
  process.env.NEXT_PUBLIC_API_URL?.replace(/\/$/, "") || "http://localhost:8000";

const TOKEN_STORAGE_KEY = "ps_access_token";
const USER_STORAGE_KEY = "ps_user";

export function getStoredToken(): string | null {
  if (typeof window === "undefined") return null;
  return window.localStorage.getItem(TOKEN_STORAGE_KEY);
}

export function setSession(token: string, user: unknown): void {
  if (typeof window === "undefined") return;
  window.localStorage.setItem(TOKEN_STORAGE_KEY, token);
  window.localStorage.setItem(USER_STORAGE_KEY, JSON.stringify(user));
}

export function clearSession(): void {
  if (typeof window === "undefined") return;
  window.localStorage.removeItem(TOKEN_STORAGE_KEY);
  window.localStorage.removeItem(USER_STORAGE_KEY);
}

export function getStoredUser<T>(): T | null {
  if (typeof window === "undefined") return null;
  const raw = window.localStorage.getItem(USER_STORAGE_KEY);
  if (!raw) return null;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return null;
  }
}

export async function apiFetch<T>(
  path: string,
  options: RequestInit = {}
): Promise<T> {
  const token = getStoredToken();
  const headers = new Headers(options.headers);
  if (!headers.has("Content-Type") && options.body) {
    headers.set("Content-Type", "application/json");
  }
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }

  let resp = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers,
    credentials: "include",
  });

  if (resp.status === 401 && path !== "/api/v1/auth/login" && path !== "/api/v1/auth/refresh") {
    // Attempt silent refresh using HttpOnly cookie
    const refreshResp = await fetch(`${API_BASE}/api/v1/auth/refresh`, {
      method: "POST",
      credentials: "include",
    });
    if (refreshResp.ok) {
      const data = await refreshResp.json();
      setSession(data.access_token, data.user);
      headers.set("Authorization", `Bearer ${data.access_token}`);
      resp = await fetch(`${API_BASE}${path}`, {
        ...options,
        headers,
        credentials: "include",
      });
    } else {
      clearSession();
    }
  }

  if (!resp.ok) {
    let message = `Request failed (${resp.status})`;
    try {
      const errBody = await resp.json();
      message = errBody?.error?.message || errBody?.detail || message;
    } catch {
      // keep default message
    }
    throw new Error(message);
  }

  if (resp.status === 204) {
    return undefined as T;
  }
  return resp.json() as Promise<T>;
}

export function actionBadgeClasses(action: string): string {
  switch (action) {
    case "BLOCK":
      return "bg-rose-500/15 text-rose-400 border border-rose-500/30";
    case "REDACT":
      return "bg-amber-500/15 text-amber-300 border border-amber-500/30";
    case "WARN_AND_LOG":
      return "bg-sky-500/15 text-sky-300 border border-sky-500/30";
    default:
      return "bg-emerald-500/15 text-emerald-300 border border-emerald-500/30";
  }
}
