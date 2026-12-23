const DEFAULT_API =
  typeof window !== "undefined"
    ? `${window.location.protocol}//${window.location.hostname}:8000`
    : "";

export const API_BASE: string = import.meta.env.VITE_WASPA_API_URL || DEFAULT_API;
export const API_KEY: string = import.meta.env.VITE_WASPA_API_KEY || "";

export function authHeaders(includeJson = true): Record<string, string> {
  const headers: Record<string, string> = {};
  if (includeJson) {
    headers["Content-Type"] = "application/json";
  }
  if (API_KEY) {
    headers["X-API-Key"] = API_KEY;
  }
  return headers;
}

export async function readJsonSafe<T = Record<string, unknown>>(response: Response): Promise<T> {
  const text = await response.text();
  let data: Record<string, unknown> = {};
  try {
    data = text ? (JSON.parse(text) as Record<string, unknown>) : {};
  } catch {
    data = {};
  }
  if (!response.ok) {
    const rawDetail = data.detail;
    const detail = Array.isArray(rawDetail)
      ? rawDetail
          .map((item) =>
            typeof item === "object" && item && "msg" in item
              ? String((item as { msg: unknown }).msg)
              : JSON.stringify(item)
          )
          .join("; ")
      : typeof rawDetail === "string"
        ? rawDetail
        : "";
    throw new Error(detail || text || `Request failed (HTTP ${response.status})`);
  }
  return data as T;
}
