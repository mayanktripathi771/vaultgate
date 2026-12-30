import type {
  AuditEvent,
  CreateSharePayload,
  Principal,
  PublicShareView,
  Share,
} from "../types";

const API_BASE = (import.meta.env.VITE_API_BASE_URL ?? "http://localhost:8080").replace(/\/$/, "");
const TOKEN_KEY = "vaultgate_jwt";

export function getStoredToken(): string | null {
  return localStorage.getItem(TOKEN_KEY);
}

export function setStoredToken(token: string | null): void {
  if (token) {
    localStorage.setItem(TOKEN_KEY, token);
  } else {
    localStorage.removeItem(TOKEN_KEY);
  }
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const token = getStoredToken();
  const headers = new Headers(init.headers);
  if (init.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  if (token && !headers.has("Authorization")) {
    headers.set("Authorization", `Bearer ${token}`);
  }

  const res = await fetch(`${API_BASE}${path}`, { ...init, headers });
  if (res.status === 204) {
    return undefined as T;
  }
  const body = (await res.json().catch(() => ({}))) as Record<string, unknown>;
  if (!res.ok) {
    throw new Error(typeof body.error === "string" ? body.error : `Request failed (${res.status})`);
  }
  return body as T;
}

export async function devLogin(email: string, name: string): Promise<{ token: string; user: Principal }> {
  return request("/api/v1/auth/dev-login", {
    method: "POST",
    body: JSON.stringify({ email, name }),
  });
}

export async function fetchMe(): Promise<Principal> {
  return request("/api/v1/auth/me");
}

export async function listShares(): Promise<Share[]> {
  const data = await request<{ shares: Share[] }>("/api/v1/shares");
  return data.shares ?? [];
}

export async function getShare(shareId: string): Promise<Share> {
  return request(`/api/v1/shares/${encodeURIComponent(shareId)}`);
}

export async function listAudit(shareId: string): Promise<AuditEvent[]> {
  const data = await request<{ events: AuditEvent[] }>(
    `/api/v1/shares/${encodeURIComponent(shareId)}/audit`
  );
  return data.events ?? [];
}

export async function revokeShare(shareId: string): Promise<void> {
  return request(`/api/v1/shares/${encodeURIComponent(shareId)}`, { method: "DELETE" });
}

export async function uploadAndCreateShare(payload: CreateSharePayload): Promise<Share> {
  const contentType = payload.file.type || "application/octet-stream";

  // 1. Reserve metadata record and obtain a short-lived presigned S3 PUT URL.
  const created = await request<{ share: Share; upload_url: string }>("/api/v1/shares", {
    method: "POST",
    body: JSON.stringify({
      file_name: payload.file.name,
      content_type: contentType,
      size_bytes: payload.file.size,
      ttl_seconds: payload.ttl_seconds,
      max_downloads: payload.max_downloads,
      dlp_action: payload.dlp_action,
      password: payload.password,
    }),
  });

  // 2. Upload object directly to S3 / LocalStack (API server never buffers file bytes).
  const uploadRes = await fetch(created.upload_url, {
    method: "PUT",
    headers: { "Content-Type": contentType },
    body: payload.file,
  });
  if (!uploadRes.ok) {
    throw new Error(`Direct S3 upload failed (${uploadRes.status})`);
  }

  // 3. Finalize upload to enqueue the async Python DLP scan job.
  return request<Share>(`/api/v1/shares/${encodeURIComponent(created.share.share_id)}/finalize`, {
    method: "POST",
  });
}

export function subscribeShareEvents(
  shareId: string,
  onUpdate: (share: Share) => void,
  onClose?: () => void
): () => void {
  const token = getStoredToken();
  const qs = token ? `?token=${encodeURIComponent(token)}` : "";
  const es = new EventSource(`${API_BASE}/api/v1/shares/${encodeURIComponent(shareId)}/events${qs}`);

  es.addEventListener("update", (event) => {
    try {
      const share = JSON.parse((event as MessageEvent<string>).data) as Share;
      onUpdate(share);
    } catch {
      // ignore malformed SSE chunk
    }
  });
  es.addEventListener("error", () => {
    es.close();
    onClose?.();
  });

  return () => es.close();
}

export async function fetchPublicMeta(shareId: string): Promise<PublicShareView> {
  return request(`/api/v1/public/${encodeURIComponent(shareId)}`);
}

export async function requestPublicDownload(
  shareId: string,
  password: string
): Promise<{ download_url: string; file_name: string; downloads_remaining: number }> {
  return request(`/api/v1/public/${encodeURIComponent(shareId)}/download`, {
    method: "POST",
    body: JSON.stringify({ password }),
  });
}
